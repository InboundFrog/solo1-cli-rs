use crate::commands::key::common;
use crate::error::{Result, SoloError};
use ctap2::credential_management::{RpCredential, delete_credential, enumerate_credentials_for_rp, enumerate_rps};
use ctap2::{get_device_info, get_info_client_pin_set};
use solo_ctaphid::HidDevice;

/// Show device and credential-slot info using CTAP2 authenticatorGetInfo (0x04).
///
/// # Errors
/// Returns an error if the getInfo request fails or its response is not a valid
/// CBOR map, or if printing JSON output fails.
pub fn cmd_credential_info(hid: &impl HidDevice, json: bool, mut out: impl std::io::Write) -> Result<()> {
    use crate::output::{CredentialInfoOutput, write_json};

    let ctap2::DeviceInfo {
        versions,
        extensions,
        aaguid,
        options,
        max_msg_size,
        pin_uv_auth_protocols,
        max_credential_count_in_list,
        max_credential_id_length,
        remaining_discoverable_credentials,
    } = get_device_info(hid)?;
    let aaguid = hex::encode(aaguid);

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

/// Convert the public key of a credential to PEM text for `credential ls`.
///
/// The key is extra data. A key that cannot be converted gives a warning on stderr and
/// `None`, so that it does not hide the rest of the list.
fn public_key_pem_or_warn(cred: &RpCredential, rp_id: &str) -> Option<String> {
    use ciborium::value::Value;
    let result = match cred.public_key.as_ref()? {
        Value::Map(pairs) => ctap2::cose_pairs_to_pem(pairs).map_err(|e| e.to_string()),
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

/// List resident credentials via CTAP2 authenticatorCredentialManagement (0x0A).
///
/// Protocol:
///   1. Prompt for PIN, derive PIN token via clientPIN (0x06):
///      a. getKeyAgreement (subcommand 0x02) → device COSE key
///      b. Generate ephemeral P-256 keypair, ECDH → `shared_secret` = SHA-256(x)
///      c. pinHashEnc = AES-256-CBC(shared_secret, IV=0, SHA-256(pin)[0..16])
///      d. getPINToken (subcommand 0x05) → decrypt response → pinToken (32 bytes)
///   2. enumerateRPsBegin (credMgmt 0x0A subcommand 0x02):
///      pinUvAuthParam = `HMAC-SHA-256(pinToken, [0x02])[0..16]`
///      Response: {0x03: rp, 0x04: rpIdHash, 0x05: totalRPs}
///   3. enumerateRPsGetNextRP (subcommand 0x03) for the remaining RPs
///   4. For each RP, enumerateCredentialsBegin (subcommand 0x04):
///      pinUvAuthParam = `HMAC-SHA-256(pinToken, [0x04] || CBOR({0x01: rpIdHash}))[0..16]`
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
    for ctap2::credential_management::Rp { id: rp_id, id_hash } in &rps {
        let credentials = enumerate_credentials_for_rp(hid, pin_token, id_hash)?;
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
        let matching_rp = rps.iter().find(|rp| rp.id == host);
        let ctap2::credential_management::Rp { id_hash, .. } =
            matching_rp.ok_or_else(|| SoloError::ProtocolError(format!("No credentials found for host '{host}'")))?;

        let credentials = enumerate_credentials_for_rp(hid, pin_token, id_hash)?;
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
    delete_credential(hid, pin_token, cred_id_bytes)?;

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
    use super::{RpCredential, enumerate_credentials_for_rp, list_credentials};
    use base64::Engine as _;
    use ciborium::value::Value;
    use solo_ctaphid::mock::MockDevice;

    /// Build a credMgmt answer: status byte 0x00 and a CBOR map with int keys.
    fn answer(entries: Vec<(i64, Value)>) -> Vec<u8> {
        let mut out = vec![0x00u8];
        ciborium::ser::into_writer(&ctap2::cbor::int_map(entries), &mut out).unwrap();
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

    fn enumerate(answer: Vec<u8>) -> ctap2::Result<Vec<RpCredential>> {
        let pin_token: [u8; 32] = rand::random();
        let rp_id_hash: [u8; 32] = rand::random();
        enumerate_credentials_for_rp(&MockDevice::new(vec![Ok(answer)]), &pin_token, &rp_id_hash)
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

    /// Credential IDs are displayed and accepted as standard base64, not hex.
    #[test]
    fn credential_id_decodes_from_base64() {
        let b64 = "6T35dsdagAWH0ly+ogGh/TUM8cq3GbuYX9JAuUsDrRVTsRrEkdnTcSxj97jWz634bQV9CZ04Ikbb6ch/Ez7RZ4gbaA8AAA==";
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        assert_eq!(bytes.len(), 70); // Solo1 CredentialId is 70 bytes
        assert!(hex::decode(b64).is_err(), "credential ID is not valid hex");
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
