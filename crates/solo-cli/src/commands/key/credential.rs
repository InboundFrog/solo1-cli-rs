use crate::commands::key::common;
use crate::error::{Result, SoloError};
use solo_ctap2::cbor::{cbor_bytes, cbor_int, find_int_key, find_text_key, find_text_str, find_uint, int_map};
use solo_ctap2::{
    check_ctap_status, ctap2_call, extract_cbor_text_responses, get_info_client_pin_set, parse_cbor_map_response,
    parse_cbor_map_response_allow_empty, pin_uv_auth,
};
use solo_ctaphid::{CTAPHID_CBOR, HidDevice};

/// Show device and credential-slot info using CTAP2 authenticatorGetInfo (0x04).
///
/// # Errors
/// Returns an error if the getInfo request fails or its response is not a valid
/// CBOR map, or if printing JSON output fails.
pub fn cmd_credential_info(hid: &impl HidDevice, json: bool, mut out: impl std::io::Write) -> Result<()> {
    use crate::output::{CredentialInfoOutput, write_json};
    use ciborium::value::Value;
    use std::collections::HashMap;

    // CTAP2 getInfo
    let cbor_get_info = vec![0x04u8];
    let response = hid.send_recv(CTAPHID_CBOR, &cbor_get_info)?;

    let pairs = parse_cbor_map_response(&response, "getInfo")?;

    let versions: Vec<String> = if let Some(Value::Array(v)) = find_int_key(&pairs, 0x01) {
        extract_cbor_text_responses(v)
            .into_iter()
            .map(std::string::ToString::to_string)
            .collect()
    } else {
        Vec::new()
    };

    let extensions: Vec<String> = if let Some(Value::Array(e)) = find_int_key(&pairs, 0x02) {
        extract_cbor_text_responses(e)
            .into_iter()
            .map(std::string::ToString::to_string)
            .collect()
    } else {
        Vec::new()
    };

    let aaguid = if let Some(Value::Bytes(b)) = find_int_key(&pairs, 0x03) {
        hex::encode(b)
    } else {
        String::new()
    };

    let mut options = HashMap::new();
    if let Some(Value::Map(m)) = find_int_key(&pairs, 0x04) {
        for (k, v) in m {
            if let (Value::Text(name), Value::Bool(b)) = (k, v) {
                options.insert(name.clone(), *b);
            }
        }
    }

    let max_msg_size = find_uint(&pairs, 0x05);

    let mut pin_uv_auth_protocols = Vec::new();
    if let Some(Value::Array(protos)) = find_int_key(&pairs, 0x06) {
        for v in protos {
            if let Value::Integer(i) = v
                && let Ok(n) = (*i).try_into()
            {
                pin_uv_auth_protocols.push(n);
            }
        }
    }

    let max_credential_count_in_list = find_uint(&pairs, 0x07);

    let max_credential_id_length = find_uint(&pairs, 0x08);

    let remaining_discoverable_credentials = find_uint(&pairs, 0x0A);

    if json {
        return write_json(
            out,
            &CredentialInfoOutput {
                versions,
                extensions,
                aaguid,
                options,
                max_msg_size,
                pin_uv_auth_protocols,
                max_credential_count_in_list,
                max_credential_id_length,
                remaining_discoverable_credentials,
            },
        );
    }

    outln!(out, "CTAP2 authenticatorGetInfo");
    outln!(out, "{}", "=".repeat(40));
    outln!(out, "Versions:                       {}", versions.join(", "));
    if !extensions.is_empty() {
        outln!(out, "Extensions:                     {}", extensions.join(", "));
    }
    outln!(out, "AAGUID:                         {aaguid}");
    if !options.is_empty() {
        let mut opt_strs: Vec<String> = options.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        opt_strs.sort();
        outln!(out, "Options:                        {}", opt_strs.join(", "));
    }
    if let Some(size) = max_msg_size {
        outln!(out, "Max message size:               {size}");
    }
    if !pin_uv_auth_protocols.is_empty() {
        let proto_strs: Vec<String> = pin_uv_auth_protocols
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        outln!(out, "PIN/UV auth protocols:          {}", proto_strs.join(", "));
    }
    if let Some(c) = max_credential_count_in_list {
        outln!(out, "Max credential count in list:   {c}");
    }
    if let Some(l) = max_credential_id_length {
        outln!(out, "Max credential ID length:       {l}");
    }
    if let Some(r) = remaining_discoverable_credentials {
        outln!(out, "Remaining discoverable creds:   {r}");
    } else {
        outln!(out, "Remaining discoverable creds:   (not reported by device)");
    }

    Ok(())
}

/// Send a credMgmt (0x0A) subcommand with a pinUvAuthParam.
///
/// The request is a CBOR map with these keys: subCommand (0x01),
/// subCommandParams (0x02, optional), pinUvAuthProtocol (0x03) and
/// pinUvAuthParam (0x04). The function sends it over HID.
fn send_cred_mgmt(
    hid: &impl HidDevice,
    subcommand: u8,
    params: Option<ciborium::value::Value>,
    pin_uv: Vec<u8>,
) -> Result<Vec<u8>> {
    let mut entries: Vec<(i64, ciborium::value::Value)> = vec![
        (0x01, cbor_int(i64::from(subcommand))), // subCommand
    ];
    if let Some(p) = params {
        entries.push((0x02, p)); // subCommandParams
    }
    entries.push((0x03, cbor_int(1))); // pinUvAuthProtocol = 1
    entries.push((0x04, cbor_bytes(pin_uv))); // pinUvAuthParam

    let cm_cbor = int_map(entries);
    Ok(ctap2_call(hid, 0x0A, &cm_cbor)?) // authenticatorCredentialManagement
}

/// Send a credMgmt (0x0A) subcommand with no authentication parameters.
///
/// Use it for the *`GetNext`* subcommands: 0x03 (enumerateRPsGetNextRP) and
/// 0x05 (enumerateCredentialsGetNextCredential). They have no pinUvAuthParam.
fn send_cred_mgmt_next(hid: &impl HidDevice, subcommand: u8) -> Result<Vec<u8>> {
    let cm_cbor = int_map([(0x01i64, cbor_int(i64::from(subcommand)))]);
    Ok(ctap2_call(hid, 0x0A, &cm_cbor)?) // authenticatorCredentialManagement
}

/// Send enumerateRPsBegin (subcommand 0x02), then enumerateRPsGetNextRP
/// (subcommand 0x03) for each remaining RP.
///
/// Returns `(rp_id, rp_id_hash)` pairs for every relying party that has at
/// least one resident credential.
fn enumerate_rps(hid: &impl HidDevice, pin_token: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    use ciborium::value::Value;

    // enumerateRPsBegin: pinUvAuthParam = HMAC-SHA-256(pinToken, [0x02])[0..16]
    let rp_begin_auth = pin_uv_auth(pin_token, &[0x02u8])?;
    let rp_begin_resp = send_cred_mgmt(hid, 0x02, None, rp_begin_auth)?;
    let rp_begin_pairs = parse_cbor_map_response_allow_empty(&rp_begin_resp, "enumerateRPsBegin")?;

    if rp_begin_pairs.is_empty() {
        return Ok(vec![]);
    }

    // totalRPs (key 0x05). It can be missing when the device has only one RP.
    let total_rps: usize = find_uint(&rp_begin_pairs, 0x05)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);

    let mut rp_responses: Vec<Vec<(Value, Value)>> = vec![rp_begin_pairs];
    for _ in 1..total_rps {
        let next_resp = send_cred_mgmt_next(hid, 0x03)?;
        let next_pairs = parse_cbor_map_response_allow_empty(&next_resp, "enumerateRPsGetNextRP")?;
        rp_responses.push(next_pairs);
    }

    let mut result = Vec::new();
    for rp_pairs in rp_responses {
        // rp map at key 0x03 — extract the "id" text field
        let rp_id: String = find_int_key(&rp_pairs, 0x03)
            .and_then(|v| {
                if let Value::Map(m) = v {
                    find_text_str(m, "id").map(str::to_string)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "<unknown>".into());

        // rpIdHash at key 0x04 (32 bytes)
        let rp_id_hash: Vec<u8> = find_int_key(&rp_pairs, 0x04)
            .and_then(|v| if let Value::Bytes(b) = v { Some(b.clone()) } else { None })
            .ok_or_else(|| SoloError::MalformedResponse(format!("rpIdHash (0x04) missing for RP '{rp_id}'")))?;

        if rp_id_hash.len() != 32 {
            return Err(SoloError::MalformedResponse(format!(
                "rpIdHash for '{}' is {} bytes, expected 32",
                rp_id,
                rp_id_hash.len()
            )));
        }

        result.push((rp_id, rp_id_hash));
    }

    Ok(result)
}

/// One credential of a relying party, as read from the key.
#[derive(Debug)]
struct RpCredential {
    user_name: String,
    /// The raw credential ID bytes.
    id: Vec<u8>,
    /// The value at key 0x08 as the key sent it (a `COSE_Key`). `None` if the answer has no key 0x08.
    public_key: Option<ciborium::value::Value>,
}

/// Convert the public key of a credential to PEM text for `credential ls`.
///
/// The key is extra data. A key that cannot be converted gives a warning on stderr and
/// `None`, so that it does not hide the rest of the list.
fn public_key_pem_or_warn(cred: &RpCredential, rp_id: &str) -> Option<String> {
    use ciborium::value::Value;
    let result = match cred.public_key.as_ref()? {
        Value::Map(pairs) => solo_ctap2::cose_pairs_to_pem(pairs).map_err(|e| e.to_string()),
        _ => Err("it is not a CBOR map".into()),
    };
    result
        .map_err(|e| {
            crate::errln!(
                "Warning: public key of user '{}' at '{rp_id}' not read: {e}",
                cred.user_name
            );
        })
        .ok()
}

/// Send enumerateCredentialsBegin (subcommand 0x04) for the given RP hash,
/// then enumerateCredentialsGetNextCredential (subcommand 0x05) for each
/// remaining credential.
///
/// Returns one [`RpCredential`] for each credential.
///
/// The request always uses PIN protocol 1 (see `send_cred_mgmt`).
fn enumerate_credentials_for_rp(
    hid: &impl HidDevice,
    pin_token: &[u8],
    rp_id_hash: &[u8],
) -> Result<Vec<RpCredential>> {
    use ciborium::value::Value;

    // subCommandParams = CBOR({0x01: rpIdHash})
    // pinUvAuthParam   = HMAC-SHA-256(pinToken, [0x04] || subCommandParamsCbor)[0..16]
    let rk_begin_params = int_map([(0x01i64, cbor_bytes(rp_id_hash.to_vec()))]);
    let mut rk_params_cbor: Vec<u8> = Vec::new();
    ciborium::ser::into_writer(&rk_begin_params, &mut rk_params_cbor)?;

    let mut rk_auth_msg = vec![0x04u8];
    rk_auth_msg.extend_from_slice(&rk_params_cbor);
    let rk_begin_auth = pin_uv_auth(pin_token, &rk_auth_msg)?;

    let rk_begin_resp = send_cred_mgmt(hid, 0x04, Some(rk_begin_params), rk_begin_auth)?;
    let rk_begin_pairs = parse_cbor_map_response_allow_empty(&rk_begin_resp, "enumerateCredentialsBegin")?;

    if rk_begin_pairs.is_empty() {
        return Ok(vec![]);
    }

    let total_creds: usize = find_uint(&rk_begin_pairs, 0x09)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);

    let mut cred_responses = vec![rk_begin_pairs];
    for _ in 1..total_creds {
        let next_resp = send_cred_mgmt_next(hid, 0x05)?;
        let next_pairs = parse_cbor_map_response_allow_empty(&next_resp, "enumerateCredentialsGetNextCredential")?;
        cred_responses.push(next_pairs);
    }

    let mut result = Vec::new();
    for cred_pairs in cred_responses {
        // The user map is at key 0x06. It has "name" or "displayName".
        let username: String = find_int_key(&cred_pairs, 0x06)
            .and_then(|v| {
                if let Value::Map(m) = v {
                    // prefer "name", fall back to "displayName", then "id" as hex
                    let text_field = |key: &str| find_text_str(m, key).map(str::to_string);
                    text_field("name")
                        .or_else(|| text_field("displayName"))
                        .or_else(|| match find_text_key(m, "id") {
                            Some(Value::Text(t)) => Some(t.clone()),
                            Some(Value::Bytes(b)) => Some(hex::encode(b)),
                            _ => None,
                        })
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "<unknown>".into());

        // credentialId: key 0x07 → descriptor map with "id" (bytes); keep the raw bytes.
        // A key that sends no usable id gives an error: an empty id cannot be used
        // with `credential rm` or `sign-file`.
        let cred_id: Vec<u8> = match find_int_key(&cred_pairs, 0x07) {
            Some(Value::Map(m)) => match find_text_key(m, "id") {
                Some(Value::Bytes(b)) if !b.is_empty() => Some(b.clone()),
                _ => None,
            },
            _ => None,
        }
        .ok_or_else(|| {
            SoloError::MalformedResponse(format!(
                "credentialId (0x07) missing, or without a non-empty byte-string id, for user '{username}'"
            ))
        })?;

        result.push(RpCredential {
            user_name: username,
            id: cred_id,
            public_key: find_int_key(&cred_pairs, 0x08).cloned(),
        });
    }

    Ok(result)
}

/// List resident credentials via CTAP2 authenticatorCredentialManagement (0x0A).
///
/// Protocol:
///   1. Prompt for PIN, derive PIN token via clientPIN (0x06):
///      a. getKeyAgreement (subcommand 0x02) → device COSE key
///      b. Generate ephemeral P-256 keypair, ECDH → `shared_secret` = SHA-256(x)
///      c. pinHashEnc = AES-256-CBC(shared_secret, IV=0, SHA-256(pin)[0..16])
///      d. getPINToken (subcommand 0x05) → decrypt response → pinToken (32 bytes)
///   2. enumerateRPsBegin (credMgmt 0x0A subcommand 0x02):
///      pinUvAuthParam = HMAC-SHA-256(pinToken, [0x02])[0..16]
///      Response: {0x03: rp, 0x04: rpIdHash, 0x05: totalRPs}
///   3. enumerateRPsGetNextRP (subcommand 0x03) for the remaining RPs
///   4. For each RP, enumerateCredentialsBegin (subcommand 0x04):
///      pinUvAuthParam = HMAC-SHA-256(pinToken, [0x04] || CBOR({0x01: rpIdHash}))[0..16]
///      Response: {0x06: user, 0x07: credentialId, 0x08: publicKey, 0x09: totalCredentials}
///   5. enumerateCredentialsGetNextCredential (subcommand 0x05) for the remaining credentials
///
/// # Errors
/// Returns an error if no PIN is set on the device, if acquiring a PIN token
/// fails, if any credential-management request fails, or if a response is
/// malformed.
pub fn cmd_credential_ls(hid: &impl HidDevice, json: bool, out: impl std::io::Write) -> Result<()> {
    // ── Pre-check: ensure a PIN has been set on the device ──────────────
    if !get_info_client_pin_set(hid)? {
        return Err(SoloError::ProtocolError(
            "Credential management requires a PIN. Please set a PIN first with 'solo key set-pin'.".into(),
        ));
    }

    // ── Step 0: get PIN token ────────────────────────────────────────────
    let pin_token = common::prompt_and_get_pin_token(hid)?;
    list_credentials(hid, pin_token.as_slice(), json, out)
}

/// Steps 1 and 2 of `credential ls`: enumerate the relying parties and their
/// credentials with `pin_token`, and write the list to `out`.
fn list_credentials(hid: &impl HidDevice, pin_token: &[u8], json: bool, mut out: impl std::io::Write) -> Result<()> {
    use crate::output::{CredentialEntry, CredentialListOutput, write_json};
    use base64::Engine as _;

    // ── Step 1: enumerate all relying parties ────────────────────────────
    let rps = enumerate_rps(hid, pin_token)?;

    if rps.is_empty() {
        if json {
            return write_json(&mut out, &CredentialListOutput { credentials: vec![] });
        }
        outln!(out, "No resident credentials on this device.");
        return Ok(());
    }

    // ── Step 2: for each RP, enumerate credentials ───────────────────────
    let mut entries = Vec::new();
    for (rp_id, rp_id_hash) in &rps {
        let credentials = enumerate_credentials_for_rp(hid, pin_token, rp_id_hash)?;
        for cred in credentials {
            entries.push(CredentialEntry {
                rp_id: rp_id.clone(),
                public_key_pem: public_key_pem_or_warn(&cred, rp_id),
                user_name: cred.user_name,
                credential_id: base64::engine::general_purpose::STANDARD.encode(&cred.id),
            });
        }
    }

    if json {
        return write_json(&mut out, &CredentialListOutput { credentials: entries });
    }

    outln!(out, "{:<32} {:<24} Credential ID (base64)", "Relying Party", "Username");
    outln!(out, "{}", "-".repeat(90));
    for entry in &entries {
        outln!(
            out,
            "{:<32} {:<24} {}",
            entry.rp_id,
            entry.user_name,
            entry.credential_id
        );
    }

    Ok(())
}

/// Remove a credential.
///
/// Takes either a `credential_id` (already decoded to bytes) or a `host`+`user` pair. With
/// `host` and `user`, the function lists the credentials to find the matching credential ID.
/// Exactly one match is required.
///
/// Implements CTAP2 authenticatorCredentialManagement (0x0A) deleteCredential (subcommand 0x06).
///
/// # Errors
/// Returns an error if no PIN is set on the device, if acquiring a PIN token
/// fails, if neither `credential_id` nor a `host`+`user` pair is supplied, if no credential
/// matches or more than one matches, if reading the confirmation prompt fails, or if the
/// deleteCredential command is rejected by the device.
pub fn cmd_credential_rm(
    hid: &impl HidDevice,
    credential_id: Option<&[u8]>,
    host: Option<&str>,
    user: Option<&str>,
) -> Result<()> {
    use base64::Engine as _;

    // ── Pre-check: ensure a PIN has been set on the device ──────────────
    if !get_info_client_pin_set(hid)? {
        return Err(SoloError::ProtocolError(
            "Credential management requires a PIN. Please set a PIN first with 'solo key set-pin'.".into(),
        ));
    }

    // ── Step 0: get PIN token ────────────────────────────────────────────
    let pin_token = common::prompt_and_get_pin_token(hid)?;
    let pin_token = pin_token.as_slice();

    // ── Resolve credential ID bytes ──────────────────────────────────────
    let (cred_id_bytes, display_label): (Vec<u8>, String) = if let Some(id) = credential_id {
        // The label is the base64 form, the same text that `credential ls` prints.
        (id.to_vec(), base64::engine::general_purpose::STANDARD.encode(id))
    } else {
        let host = host.ok_or_else(|| SoloError::ProtocolError("host required when credential_id is absent".into()))?;
        let user = user.ok_or_else(|| SoloError::ProtocolError("user required when credential_id is absent".into()))?;

        let rps = enumerate_rps(hid, pin_token)?;
        let matching_rp = rps.iter().find(|(rp_id, _)| rp_id == host);
        let (_, rp_id_hash) =
            matching_rp.ok_or_else(|| SoloError::ProtocolError(format!("No credentials found for host '{host}'")))?;

        let credentials = enumerate_credentials_for_rp(hid, pin_token, rp_id_hash)?;
        let mut matches: Vec<Vec<u8>> = credentials
            .into_iter()
            .filter_map(|c| (c.user_name == user).then_some(c.id))
            .collect();

        if matches.is_empty() {
            return Err(SoloError::ProtocolError(format!(
                "No credential found for host '{host}' and user '{user}'"
            )));
        }
        if matches.len() > 1 {
            return Err(SoloError::ProtocolError(format!(
                "Multiple credentials found for host '{host}' and user '{user}'; delete by credential ID instead"
            )));
        }
        (matches.remove(0), format!("{host} / {user}"))
    };

    // Confirmation prompt
    if !common::confirm(&format!("Delete credential {display_label}?\nType 'yes' to confirm:"))? {
        outln!("Aborted.");
        return Ok(());
    }

    // ── Step 1: deleteCredential (subcommand 0x06) ───────────────────────
    // subCommandParams = CBOR({0x02: PublicKeyCredentialDescriptor})
    // Key 0x01 (CM_subCommandRpId) holds the rpIdHash in enumerateCredentials.
    // Key 0x02 (CM_subCommandCred) holds the credential descriptor in deleteCredential.
    // PublicKeyCredentialDescriptor = {"type": "public-key", "id": <bytes>}
    let cred_descriptor = ciborium::value::Value::Map(vec![
        (
            ciborium::value::Value::Text("type".into()),
            ciborium::value::Value::Text("public-key".into()),
        ),
        (ciborium::value::Value::Text("id".into()), cbor_bytes(cred_id_bytes)),
    ]);
    let del_params = int_map([(0x02i64, cred_descriptor)]);
    let mut del_params_cbor: Vec<u8> = Vec::new();
    ciborium::ser::into_writer(&del_params, &mut del_params_cbor)?;

    // pinUvAuthParam = HMAC-SHA-256(pinToken, [0x06] || subCommandParamsCbor)[0..16]
    let mut del_auth_msg = vec![0x06u8];
    del_auth_msg.extend_from_slice(&del_params_cbor);
    let del_pin_uv_auth = pin_uv_auth(pin_token, &del_auth_msg)?;

    // Send: authenticatorCredentialManagement CBOR =
    //   {0x01: 6, 0x02: {0x02: {"type": "public-key", "id": cred_id_bytes}}, 0x03: 1, 0x04: pinUvAuthParam}
    let del_cbor = int_map([
        (0x01, cbor_int(6)),                 // subCommand = deleteCredential
        (0x02, del_params),                  // subCommandParams
        (0x03, cbor_int(1)),                 // pinUvAuthProtocol = 1
        (0x04, cbor_bytes(del_pin_uv_auth)), // pinUvAuthParam
    ]);
    // authenticatorCredentialManagement (0x0A)
    let del_resp = ctap2_call(hid, 0x0A, &del_cbor)?;
    check_ctap_status(&del_resp, "deleteCredential")?;

    outln!("Credential deleted.");
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::cast_possible_truncation
    )]
    use super::{enumerate_credentials_for_rp, list_credentials};
    use crate::error::SoloError;
    use base64::Engine as _;
    use ciborium::value::Value;
    use solo_ctaphid::mock::MockDevice;

    /// Build a credMgmt answer: status byte 0x00 and a CBOR map with int keys.
    fn answer(entries: Vec<(i64, Value)>) -> Vec<u8> {
        let mut out = vec![0x00u8];
        ciborium::ser::into_writer(&solo_ctap2::cbor::int_map(entries), &mut out).unwrap();
        out
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn user(name: Option<&str>) -> Value {
        let mut m = vec![(text("id"), Value::Bytes(vec![1, 2]))];
        if let Some(n) = name {
            m.push((text("name"), text(n)));
        }
        Value::Map(m)
    }

    fn descriptor(id: Value) -> Value {
        Value::Map(vec![(text("type"), text("public-key")), (text("id"), id)])
    }

    fn enumerate(answer: Vec<u8>) -> crate::error::Result<Vec<super::RpCredential>> {
        let pin_token: [u8; 32] = rand::random();
        let rp_id_hash: [u8; 32] = rand::random();
        enumerate_credentials_for_rp(&MockDevice::new(vec![Ok(answer)]), &pin_token, &rp_id_hash)
    }

    #[test]
    fn enumerate_credentials_returns_id_and_name() {
        let r = enumerate(answer(vec![
            (0x06, user(Some("alice"))),
            (0x07, descriptor(Value::Bytes(vec![9, 8]))),
        ]))
        .unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].user_name.as_str(), r[0].id.as_slice()), ("alice", &[9u8, 8][..]));
        assert_eq!(r[0].public_key, None);
    }

    #[test]
    fn enumerate_credentials_missing_credential_id_is_malformed() {
        let r = enumerate(answer(vec![(0x06, user(Some("alice")))]));
        let Err(SoloError::MalformedResponse(msg)) = r else {
            panic!("expected MalformedResponse, got {r:?}")
        };
        assert!(msg.contains("alice"));
    }

    #[test]
    fn enumerate_credentials_descriptor_without_id_is_malformed() {
        let d = Value::Map(vec![(text("type"), text("public-key"))]);
        let r = enumerate(answer(vec![(0x06, user(Some("alice"))), (0x07, d)]));
        assert!(matches!(r, Err(SoloError::MalformedResponse(_))), "{r:?}");
    }

    #[test]
    fn enumerate_credentials_wrong_type_credential_id_is_malformed() {
        for bad in [text("abc"), Value::Integer(5.into())] {
            let r = enumerate(answer(vec![(0x06, user(Some("alice"))), (0x07, descriptor(bad))]));
            assert!(matches!(r, Err(SoloError::MalformedResponse(_))), "{r:?}");
        }
        let r = enumerate(answer(vec![(0x06, user(Some("alice"))), (0x07, text("not a map"))]));
        assert!(matches!(r, Err(SoloError::MalformedResponse(_))), "{r:?}");
    }

    #[test]
    fn enumerate_credentials_empty_credential_id_is_malformed() {
        let r = enumerate(answer(vec![
            (0x06, user(Some("alice"))),
            (0x07, descriptor(Value::Bytes(vec![]))),
        ]));
        assert!(matches!(r, Err(SoloError::MalformedResponse(_))), "{r:?}");
    }

    fn cose_key(pub_key: &p256::PublicKey) -> Value {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let point = pub_key.to_sec1_point(false);
        Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(3.into()), Value::Integer((-7).into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (Value::Integer((-2).into()), Value::Bytes(point.x().unwrap().to_vec())),
            (Value::Integer((-3).into()), Value::Bytes(point.y().unwrap().to_vec())),
        ])
    }

    /// Key 0x08 is read and gives the PEM of the same key.
    #[test]
    fn enumerate_credentials_reads_public_key() {
        use p256::pkcs8::DecodePublicKey;
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        let r = enumerate(answer(vec![
            (0x06, user(Some("alice"))),
            (0x07, descriptor(Value::Bytes(vec![9]))),
            (0x08, cose_key(&pub_key)),
        ]))
        .unwrap();
        let pem = super::public_key_pem_or_warn(&r[0], "example.com").unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert_eq!(p256::PublicKey::from_public_key_pem(&pem).unwrap(), pub_key);
    }

    /// No key 0x08 is fine: the key is None and the credential is listed.
    #[test]
    fn credential_without_public_key_has_no_pem() {
        let r = enumerate(answer(vec![
            (0x06, user(Some("alice"))),
            (0x07, descriptor(Value::Bytes(vec![9]))),
        ]))
        .unwrap();
        assert_eq!(super::public_key_pem_or_warn(&r[0], "example.com"), None);
    }

    /// A key 0x08 that cannot be converted gives None, not an error.
    #[test]
    fn credential_with_bad_public_key_has_no_pem() {
        for bad in [
            text("x"),
            Value::Map(vec![]),
            Value::Map(vec![(Value::Integer((-2).into()), Value::Bytes(vec![1]))]),
            // The shape the firmware sends for an EdDSA credential: OKP, Ed25519, only x.
            Value::Map(vec![
                (Value::Integer(1.into()), Value::Integer(1.into())),
                (Value::Integer((-1).into()), Value::Integer(6.into())),
                (Value::Integer((-2).into()), Value::Bytes(vec![0; 32])),
            ]),
        ] {
            let r = enumerate(answer(vec![
                (0x06, user(Some("alice"))),
                (0x07, descriptor(Value::Bytes(vec![9]))),
                (0x08, bad),
            ]))
            .unwrap();
            assert_eq!(super::public_key_pem_or_warn(&r[0], "example.com"), None);
        }
    }

    /// The user `name` is optional, so a credential without it is still listed.
    #[test]
    fn enumerate_credentials_without_user_name_is_still_listed() {
        let u = Value::Map(vec![]);
        let r = enumerate(answer(vec![(0x06, u), (0x07, descriptor(Value::Bytes(vec![7])))])).unwrap();
        assert_eq!(r[0].user_name, "<unknown>");
        let r = enumerate(answer(vec![
            (0x06, user(None)),
            (0x07, descriptor(Value::Bytes(vec![7]))),
        ]))
        .unwrap();
        assert_eq!(r[0].user_name, "0102");
    }

    /// Credential IDs are displayed and accepted as standard base64, not hex.
    #[test]
    fn credential_id_decodes_from_base64() {
        let b64 = "6T35dsdagAWH0ly+ogGh/TUM8cq3GbuYX9JAuUsDrRVTsRrEkdnTcSxj97jWz634bQV9CZ04Ikbb6ch/Ez7RZ4gbaA8AAA==";
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        assert_eq!(bytes.len(), 70); // Solo1 CredentialId is 70 bytes
        assert!(hex::decode(b64).is_err(), "credential ID is not valid hex");
    }

    /// deleteCredential subCommandParams must use key 0x02 (`CM_subCommandCred`)
    /// for the credential descriptor, not key 0x01 (`CM_subCommandRpId`).
    /// Key 0x01 with a map value causes the Solo1 firmware CBOR iterator to hang.
    #[test]
    fn delete_sub_command_params_uses_key_0x02() {
        use ciborium::value::Value;
        use solo_ctap2::cbor::{cbor_bytes, int_map};

        let cred_id_bytes = vec![0u8; 70];
        let cred_descriptor = Value::Map(vec![
            (Value::Text("type".into()), Value::Text("public-key".into())),
            (Value::Text("id".into()), cbor_bytes(cred_id_bytes)),
        ]);
        let del_params = int_map([(0x02i64, cred_descriptor)]);

        // Serialise and deserialise. Check that key 0x02 is present and 0x01 is not.
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&del_params, &mut buf).unwrap();
        let roundtrip: Value = ciborium::de::from_reader(buf.as_slice()).unwrap();

        let Value::Map(pairs) = roundtrip else {
            panic!("expected map")
        };
        assert_eq!(pairs.len(), 1);
        assert_eq!(
            pairs[0].0,
            Value::Integer(2i64.into()),
            "key must be 0x02 (CM_subCommandCred)"
        );

        // The value must be a descriptor map, not raw bytes.
        let Value::Map(descriptor) = &pairs[0].1 else {
            panic!("value must be a map (PublicKeyCredentialDescriptor), not raw bytes")
        };
        let keys: Vec<&str> = descriptor
            .iter()
            .filter_map(|(k, _)| if let Value::Text(s) = k { Some(s.as_str()) } else { None })
            .collect();
        assert!(keys.contains(&"type"), "descriptor must have 'type' field");
        assert!(keys.contains(&"id"), "descriptor must have 'id' field");
    }

    /// A getInfo response: status 0, then a CBOR map.
    fn get_info_response() -> Vec<u8> {
        use ciborium::value::Value;
        let int = |n: i64| Value::Integer(n.into());
        let map = Value::Map(vec![
            (int(1), Value::Array(vec![Value::Text("FIDO_2_0".into())])),
            (int(3), Value::Bytes(vec![0xAB; 16])),
            (int(4), Value::Map(vec![(Value::Text("rk".into()), Value::Bool(true))])),
            (int(5), int(1200)),
            (int(6), Value::Array(vec![int(1)])),
        ]);
        let mut response = vec![0u8];
        ciborium::ser::into_writer(&map, &mut response).unwrap();
        response
    }

    #[test]
    fn credential_info_text() {
        let device = solo_ctaphid::mock::MockDevice::new(vec![Ok(get_info_response())]);
        let mut out = Vec::new();
        super::cmd_credential_info(&device, false, &mut out).unwrap();
        let expected = format!(
            "CTAP2 authenticatorGetInfo\n{}\n\
             Versions:                       FIDO_2_0\n\
             AAGUID:                         {}\n\
             Options:                        rk: true\n\
             Max message size:               1200\n\
             PIN/UV auth protocols:          1\n\
             Remaining discoverable creds:   (not reported by device)\n",
            "=".repeat(40),
            "ab".repeat(16)
        );
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }

    #[test]
    fn credential_info_json() {
        let device = solo_ctaphid::mock::MockDevice::new(vec![Ok(get_info_response())]);
        let mut out = Vec::new();
        super::cmd_credential_info(&device, true, &mut out).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["versions"], serde_json::json!(["FIDO_2_0"]));
        assert_eq!(v["extensions"], serde_json::json!([]));
        assert_eq!(v["aaguid"], "ab".repeat(16));
        assert_eq!(v["options"], serde_json::json!({"rk": true}));
        assert_eq!(v["max_msg_size"], 1200);
        assert_eq!(v["pin_uv_auth_protocols"], serde_json::json!([1]));
        assert_eq!(v["remaining_discoverable_credentials"], serde_json::Value::Null);
        assert_eq!(out.last(), Some(&b'\n'));
    }

    /// Runs `list_credentials` on a device that answers `answers` in order.
    fn list(answers: Vec<Vec<u8>>, json: bool) -> String {
        let pin_token: [u8; 32] = rand::random();
        let device = MockDevice::new(answers.into_iter().map(Ok).collect());
        let mut out = Vec::new();
        list_credentials(&device, &pin_token, json, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// One RP "example.com" with one credential for "alice" and id [0xfb, 0xff].
    fn one_credential() -> Vec<Vec<u8>> {
        vec![
            answer(vec![
                (0x03, Value::Map(vec![(text("id"), text("example.com"))])),
                (0x04, Value::Bytes(vec![0x55; 32])),
                (0x05, Value::Integer(1u64.into())),
            ]),
            answer(vec![
                (0x06, user(Some("alice"))),
                (0x07, descriptor(Value::Bytes(vec![0xfb, 0xff]))),
            ]),
        ]
    }

    #[test]
    fn credential_ls_empty_text_and_json() {
        assert_eq!(
            list(vec![vec![0x00]], false),
            "No resident credentials on this device.\n"
        );
        let out = list(vec![vec![0x00]], true);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v, serde_json::json!({ "credentials": [] }));
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn credential_ls_text_table() {
        let expected = format!(
            "{:<32} {:<24} Credential ID (base64)\n{}\n{:<32} {:<24} +/8=\n",
            "Relying Party",
            "Username",
            "-".repeat(90),
            "example.com",
            "alice"
        );
        assert_eq!(list(one_credential(), false), expected);
    }

    #[test]
    fn credential_ls_json_entry() {
        let v: serde_json::Value = serde_json::from_str(&list(one_credential(), true)).unwrap();
        let e = &v["credentials"][0];
        assert_eq!(v["credentials"].as_array().unwrap().len(), 1);
        assert_eq!(e["rp_id"], "example.com");
        assert_eq!(e["user_name"], "alice");
        assert_eq!(e["credential_id"], "+/8=");
    }
}
