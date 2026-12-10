//! authenticatorCredentialManagement (0x0A): enumerate and delete resident credentials.
//!
//! The functions return data and print nothing. The PIN token comes from the caller. All
//! requests use PIN protocol 1.
use ciborium::value::Value;
use ctaphid::HidDevice;

use crate::cbor::{
    cbor_bytes, cbor_int, credential_descriptor, find_int_key, find_text_key, find_text_str, find_uint, int_map,
};
use crate::{Error, Result, check_ctap_status, ctap2_call, parse_cbor_map_response_allow_empty, pin_uv_auth};

/// One relying party that has at least one resident credential.
#[derive(Debug)]
pub struct Rp {
    pub id: String,
    /// SHA-256 of the RP ID (32 bytes).
    pub id_hash: Vec<u8>,
}

/// One credential of a relying party, as read from the key.
#[derive(Debug)]
pub struct RpCredential {
    pub user_name: String,
    /// The raw credential ID bytes.
    pub id: Vec<u8>,
    /// The value at key 0x08 as the key sent it (a `COSE_Key`). `None` if the answer has no key 0x08.
    pub public_key: Option<Value>,
}

/// Send a credMgmt (0x0A) subcommand with a pinUvAuthParam.
///
/// The request is a CBOR map with these keys: subCommand (0x01),
/// subCommandParams (0x02, optional), pinUvAuthProtocol (0x03) and
/// pinUvAuthParam (0x04). The function sends it over HID.
fn send_cred_mgmt(hid: &impl HidDevice, subcommand: u8, params: Option<Value>, pin_uv: Vec<u8>) -> Result<Vec<u8>> {
    let mut entries: Vec<(i64, Value)> = vec![
        (0x01, cbor_int(i64::from(subcommand))), // subCommand
    ];
    if let Some(p) = params {
        entries.push((0x02, p)); // subCommandParams
    }
    entries.push((0x03, cbor_int(1))); // pinUvAuthProtocol = 1
    entries.push((0x04, cbor_bytes(pin_uv))); // pinUvAuthParam

    let cm_cbor = int_map(entries);
    ctap2_call(hid, 0x0A, &cm_cbor) // authenticatorCredentialManagement
}

/// Send a credMgmt (0x0A) subcommand with no authentication parameters.
///
/// Use it for the *`GetNext`* subcommands: 0x03 (enumerateRPsGetNextRP) and
/// 0x05 (enumerateCredentialsGetNextCredential). They have no pinUvAuthParam.
fn send_cred_mgmt_next(hid: &impl HidDevice, subcommand: u8) -> Result<Vec<u8>> {
    let cm_cbor = int_map([(0x01i64, cbor_int(i64::from(subcommand)))]);
    ctap2_call(hid, 0x0A, &cm_cbor) // authenticatorCredentialManagement
}

/// Most RPs or credentials a key may report. Real keys hold far fewer; the cap stops a faulty
/// or hostile key from keeping `credential ls`/`rm` sending `GetNext` requests almost forever.
const MAX_DEVICE_COUNT: u64 = 1000;

/// Read a device-reported count (totalRPs / totalCredentials) at `key`. Missing means 1.
fn device_count(pairs: &[(Value, Value)], key: i64, what: &str) -> Result<usize> {
    let n = find_uint(pairs, key).unwrap_or(1);
    if n > MAX_DEVICE_COUNT {
        return Err(Error::MalformedResponse(format!(
            "{what} is {n}, more than {MAX_DEVICE_COUNT}"
        )));
    }
    usize::try_from(n).map_err(|_| Error::MalformedResponse(format!("{what} {n} does not fit usize")))
}

/// Send enumerateRPsBegin (subcommand 0x02), then enumerateRPsGetNextRP
/// (subcommand 0x03) for each remaining RP.
///
/// Returns every relying party that has at least one resident credential.
///
/// # Errors
/// Returns an error if a request fails or a response is malformed.
pub fn enumerate_rps(hid: &impl HidDevice, pin_token: &[u8]) -> Result<Vec<Rp>> {
    // enumerateRPsBegin: pinUvAuthParam = HMAC-SHA-256(pinToken, [0x02])[0..16]
    let rp_begin_auth = pin_uv_auth(pin_token, &[0x02u8])?;
    let rp_begin_resp = send_cred_mgmt(hid, 0x02, None, rp_begin_auth)?;
    let rp_begin_pairs = parse_cbor_map_response_allow_empty(&rp_begin_resp, "enumerateRPsBegin")?;

    if rp_begin_pairs.is_empty() {
        return Ok(vec![]);
    }

    // totalRPs (key 0x05). It can be missing when the device has only one RP.
    let total_rps = device_count(&rp_begin_pairs, 0x05, "totalRPs")?;

    let mut rp_responses: Vec<Vec<(Value, Value)>> = vec![rp_begin_pairs];
    for _ in 1..total_rps {
        let next_resp = send_cred_mgmt_next(hid, 0x03)?;
        let next_pairs = parse_cbor_map_response_allow_empty(&next_resp, "enumerateRPsGetNextRP")?;
        rp_responses.push(next_pairs);
    }

    let mut result = Vec::new();
    for rp_pairs in rp_responses {
        // rp map at key 0x03 — extract the "id" text field
        let id: String = find_int_key(&rp_pairs, 0x03)
            .and_then(|v| {
                if let Value::Map(m) = v {
                    find_text_str(m, "id").map(str::to_string)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "<unknown>".into());

        // rpIdHash at key 0x04 (32 bytes)
        let id_hash: Vec<u8> = find_int_key(&rp_pairs, 0x04)
            .and_then(|v| if let Value::Bytes(b) = v { Some(b.clone()) } else { None })
            .ok_or_else(|| Error::MalformedResponse(format!("rpIdHash (0x04) missing for RP '{id}'")))?;

        if id_hash.len() != 32 {
            return Err(Error::MalformedResponse(format!(
                "rpIdHash for '{}' is {} bytes, expected 32",
                id,
                id_hash.len()
            )));
        }

        result.push(Rp { id, id_hash });
    }

    Ok(result)
}

/// Send enumerateCredentialsBegin (subcommand 0x04) for the given RP hash,
/// then enumerateCredentialsGetNextCredential (subcommand 0x05) for each
/// remaining credential.
///
/// Returns one [`RpCredential`] for each credential.
///
/// # Errors
/// Returns an error if a request fails or a response is malformed.
pub fn enumerate_credentials_for_rp(
    hid: &impl HidDevice,
    pin_token: &[u8],
    rp_id_hash: &[u8],
) -> Result<Vec<RpCredential>> {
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

    let total_creds = device_count(&rk_begin_pairs, 0x09, "totalCredentials")?;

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
            Error::MalformedResponse(format!(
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

/// Send deleteCredential (subcommand 0x06) for the credential with ID `credential_id`.
///
/// # Errors
/// Returns an error if the request fails or the key answers with a non-zero status.
pub fn delete_credential(hid: &impl HidDevice, pin_token: &[u8], credential_id: Vec<u8>) -> Result<()> {
    let del_params = delete_params(credential_id);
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
    let del_resp = ctap2_call(hid, 0x0A, &del_cbor)?;
    check_ctap_status(&del_resp, "deleteCredential")
}

/// subCommandParams = CBOR({0x02: `PublicKeyCredentialDescriptor`})
/// Key 0x01 (`CM_subCommandRpId`) holds the rpIdHash in enumerateCredentials.
/// Key 0x02 (`CM_subCommandCred`) holds the credential descriptor in deleteCredential.
/// `PublicKeyCredentialDescriptor` = {"type": "public-key", "id": <bytes>}
fn delete_params(credential_id: Vec<u8>) -> Value {
    int_map([(0x02i64, credential_descriptor(credential_id))])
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
    use super::*;
    use ctaphid::CTAPHID_CBOR;
    use ctaphid::mock::MockDevice;

    /// Build a credMgmt answer: status byte 0x00 and a CBOR map with int keys.
    fn answer(entries: Vec<(i64, Value)>) -> Vec<u8> {
        let mut out = vec![0x00u8];
        ciborium::ser::into_writer(&int_map(entries), &mut out).unwrap();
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

    fn enumerate(answer: Vec<u8>) -> Result<Vec<RpCredential>> {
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
        let Err(Error::MalformedResponse(msg)) = r else {
            panic!("expected MalformedResponse, got {r:?}")
        };
        assert!(msg.contains("alice"));
    }

    #[test]
    fn enumerate_credentials_descriptor_without_id_is_malformed() {
        let d = Value::Map(vec![(text("type"), text("public-key"))]);
        let r = enumerate(answer(vec![(0x06, user(Some("alice"))), (0x07, d)]));
        assert!(matches!(r, Err(Error::MalformedResponse(_))), "{r:?}");
    }

    #[test]
    fn enumerate_credentials_wrong_type_credential_id_is_malformed() {
        for bad in [text("abc"), Value::Integer(5.into())] {
            let r = enumerate(answer(vec![(0x06, user(Some("alice"))), (0x07, descriptor(bad))]));
            assert!(matches!(r, Err(Error::MalformedResponse(_))), "{r:?}");
        }
        let r = enumerate(answer(vec![(0x06, user(Some("alice"))), (0x07, text("not a map"))]));
        assert!(matches!(r, Err(Error::MalformedResponse(_))), "{r:?}");
    }

    #[test]
    fn enumerate_credentials_empty_credential_id_is_malformed() {
        let r = enumerate(answer(vec![
            (0x06, user(Some("alice"))),
            (0x07, descriptor(Value::Bytes(vec![]))),
        ]));
        assert!(matches!(r, Err(Error::MalformedResponse(_))), "{r:?}");
    }

    /// Key 0x08 is passed on as the key sent it; a missing key is None.
    #[test]
    fn enumerate_credentials_keeps_public_key() {
        let key = Value::Map(vec![(Value::Integer(1.into()), Value::Integer(2.into()))]);
        let r = enumerate(answer(vec![
            (0x06, user(Some("alice"))),
            (0x07, descriptor(Value::Bytes(vec![9]))),
            (0x08, key.clone()),
        ]))
        .unwrap();
        assert_eq!(r[0].public_key, Some(key));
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

    /// deleteCredential subCommandParams must use key 0x02 (`CM_subCommandCred`)
    /// for the credential descriptor, not key 0x01 (`CM_subCommandRpId`).
    /// Key 0x01 with a map value causes the Solo1 firmware CBOR iterator to hang.
    #[test]
    fn delete_sub_command_params_uses_key_0x02() {
        let del_params = delete_params(vec![0u8; 70]);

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

    #[test]
    fn delete_credential_checks_status() {
        let pin_token: [u8; 32] = rand::random();
        assert!(delete_credential(&MockDevice::new(vec![Ok(vec![0x00])]), &pin_token, vec![1]).is_ok());
        let r = delete_credential(&MockDevice::new(vec![Ok(vec![0x2E])]), &pin_token, vec![1]);
        assert!(matches!(r, Err(Error::Authenticator { code: 0x2E, .. })), "{r:?}");
    }

    #[test]
    fn enumerate_rps_empty_and_hash_length() {
        let pin_token: [u8; 32] = rand::random();
        let rps = enumerate_rps(&MockDevice::new(vec![Ok(vec![0x00])]), &pin_token).unwrap();
        assert!(rps.is_empty());

        let bad = answer(vec![
            (0x03, Value::Map(vec![(text("id"), text("example.com"))])),
            (0x04, Value::Bytes(vec![0x55; 31])),
        ]);
        let r = enumerate_rps(&MockDevice::new(vec![Ok(bad)]), &pin_token);
        assert!(matches!(r, Err(Error::MalformedResponse(_))), "{r:?}");
    }

    /// `[0x0A]` then the CBOR of an int-keyed map: the bytes of a credMgmt request.
    fn request(entries: Vec<(i64, Value)>) -> (u8, Vec<u8>) {
        let mut data = vec![0x0Au8];
        ciborium::ser::into_writer(&int_map(entries), &mut data).unwrap();
        (CTAPHID_CBOR, data)
    }

    /// `HMAC-SHA-256(token, msg)[0..16]`, computed here and not with `pin_uv_auth`.
    fn auth(token: &[u8], msg: &[u8]) -> Value {
        use hmac::{Hmac, KeyInit as _, Mac as _};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(token).unwrap();
        mac.update(msg);
        Value::Bytes(mac.finalize().into_bytes()[..16].to_vec())
    }

    fn rp_answer(id: &str, total: Option<u64>) -> Vec<u8> {
        let mut e = vec![
            (0x03, Value::Map(vec![(text("id"), text(id))])),
            (0x04, Value::Bytes(vec![0x55; 32])),
        ];
        if let Some(t) = total {
            e.push((0x05, Value::Integer(t.into())));
        }
        answer(e)
    }

    /// enumerateRPsBegin: subCommand 2, protocol 1, pinUvAuthParam over `[0x02]`.
    #[test]
    fn enumerate_rps_begin_request_bytes() {
        let token: [u8; 32] = rand::random();
        let dev = MockDevice::new(vec![Ok(rp_answer("a.example", Some(1)))]);
        let rps = enumerate_rps(&dev, &token).unwrap();
        assert_eq!(
            (rps[0].id.as_str(), rps[0].id_hash.as_slice()),
            ("a.example", &[0x55u8; 32][..])
        );
        assert_eq!(
            *dev.requests.borrow(),
            [request(vec![
                (0x01, Value::Integer(2.into())),
                (0x03, Value::Integer(1.into())),
                (0x04, auth(&token, &[0x02])),
            ])]
        );
    }

    /// totalRPs = 2: begin, then one enumerateRPsGetNextRP (subCommand 3, no auth).
    #[test]
    fn enumerate_rps_two_sends_get_next() {
        let token: [u8; 32] = rand::random();
        let dev = MockDevice::new(vec![
            Ok(rp_answer("a.example", Some(2))),
            Ok(rp_answer("b.example", None)),
        ]);
        let rps = enumerate_rps(&dev, &token).unwrap();
        assert_eq!(
            rps.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["a.example", "b.example"]
        );
        let reqs = dev.requests.borrow();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1], request(vec![(0x01, Value::Integer(3.into()))]));
    }

    /// A device count above the cap is rejected before any `GetNext` request is sent.
    #[test]
    fn enumerate_rps_rejects_huge_total() {
        let token: [u8; 32] = rand::random();
        let dev = MockDevice::new(vec![Ok(rp_answer("a.example", Some(u64::MAX)))]);
        let r = enumerate_rps(&dev, &token);
        assert!(matches!(r, Err(Error::MalformedResponse(_))), "{r:?}");
        assert_eq!(dev.requests.borrow().len(), 1);
    }

    /// enumerateCredentialsBegin: subCommand 4, params {1: rpIdHash}, auth over `[0x04] || params`;
    /// totalCredentials = 2 then sends `GetNextCredential` (subCommand 5, no auth).
    #[test]
    fn enumerate_credentials_request_bytes() {
        let token: [u8; 32] = rand::random();
        let hash = [0x66u8; 32];
        let cred = |id: u8, total: Option<u64>| {
            let mut e = vec![(0x06, user(Some("alice"))), (0x07, descriptor(Value::Bytes(vec![id])))];
            if let Some(t) = total {
                e.push((0x09, Value::Integer(t.into())));
            }
            answer(e)
        };
        let dev = MockDevice::new(vec![Ok(cred(1, Some(2))), Ok(cred(2, None))]);
        let r = enumerate_credentials_for_rp(&dev, &token, &hash).unwrap();
        assert_eq!(r.iter().map(|c| c.id.clone()).collect::<Vec<_>>(), [vec![1u8], vec![2]]);

        let params = int_map([(0x01i64, Value::Bytes(hash.to_vec()))]);
        let mut msg = vec![0x04u8];
        ciborium::ser::into_writer(&params, &mut msg).unwrap();
        let reqs = dev.requests.borrow();
        assert_eq!(
            reqs[0],
            request(vec![
                (0x01, Value::Integer(4.into())),
                (0x02, params),
                (0x03, Value::Integer(1.into())),
                (0x04, auth(&token, &msg)),
            ])
        );
        assert_eq!(reqs[1], request(vec![(0x01, Value::Integer(5.into()))]));
    }

    /// deleteCredential: subCommand 6, params {2: descriptor}, auth over `[0x06] || params`.
    #[test]
    fn delete_credential_request_bytes() {
        let token: [u8; 32] = rand::random();
        let dev = MockDevice::new(vec![Ok(vec![0x00])]);
        delete_credential(&dev, &token, vec![9, 8]).unwrap();

        let params = int_map([(0x02i64, descriptor(Value::Bytes(vec![9, 8])))]);
        let mut msg = vec![0x06u8];
        ciborium::ser::into_writer(&params, &mut msg).unwrap();
        assert_eq!(
            *dev.requests.borrow(),
            [request(vec![
                (0x01, Value::Integer(6.into())),
                (0x02, params),
                (0x03, Value::Integer(1.into())),
                (0x04, auth(&token, &msg)),
            ])]
        );
    }
}
