//! CTAP2 makeCredential (0x01): create a resident credential with the hmac-secret extension,
//! or send a plain request (no extensions, no `rk`, no key check) and return its packed attestation.
use ciborium::value::Value;
use rand::Rng as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::authdata::{AuthenticatorData, FLAG_AT};
use crate::cbor::{cbor_text, find_int_key, find_text_key};
use crate::{
    Error, Result, build_make_credential, cose_key_pem_from_trailing, ctap2_call, maybe_pin_uv_auth,
    parse_cbor_map_response,
};
use ctaphid::HidDevice;

/// A credential that the key created.
#[derive(Debug, PartialEq, Eq)]
pub struct MadeCredential {
    /// The credential id.
    pub credential_id: Vec<u8>,
    /// The credential public key as PEM. Only set when `want_key` was set.
    pub public_key_pem: Option<String>,
}

/// Create a credential on the key.
///
/// Sends makeCredential with a random clientDataHash, the ES256 algorithm, the extensions
/// `{"hmac-secret": true}` and the options `{"rk": true}` (resident key).
///
/// If a PIN is set, `get_pin` is called first and its result is used for `pinUvAuthParam`.
/// `before_call` runs after that and just before the request is sent. It is the place for a
/// "touch your key" prompt. The library prints nothing.
///
/// With `want_key`, the credential public key is read as PEM. Without it, the key is not read.
///
/// # Errors
/// Returns an error if the PIN token cannot be obtained, if the request fails, or if the
/// response is malformed: authData missing, attested-credential-data flag unset, authData too
/// short for the credential id, or its rpIdHash is not that of `rp_id`. With `want_key` it also
/// fails if the public key is missing or invalid. The credential exists on the key when the
/// last two checks fail, so the error text names its id.
pub fn make_credential<E: From<Error>>(
    hid: &impl HidDevice,
    rp_id: &str,
    user: &str,
    want_key: bool,
    get_pin: impl FnOnce() -> std::result::Result<Zeroizing<String>, E>,
    before_call: impl FnOnce(),
) -> std::result::Result<MadeCredential, E> {
    // The SHA-256 hash of 32 random bytes is the clientDataHash.
    let mut challenge = [0u8; 32];
    rand::rng().fill_bytes(&mut challenge);
    let client_data_hash: Vec<u8> = Sha256::digest(challenge).to_vec();

    let pin_uv_auth = maybe_pin_uv_auth(hid, &client_data_hash, get_pin)?;

    // Extensions {"hmac-secret": true} (0x06) and options {"rk": true} (0x07).
    let request = build_make_credential(
        rp_id,
        user,
        &client_data_hash,
        pin_uv_auth,
        [
            (0x06, Value::Map(vec![(cbor_text("hmac-secret"), Value::Bool(true))])),
            (0x07, Value::Map(vec![(cbor_text("rk"), Value::Bool(true))])),
        ],
    );

    before_call();

    let response = ctap2_call(hid, 0x01, &request)?;
    Ok(read_make_credential(&response, rp_id, want_key)?)
}

/// Read the makeCredential response.
fn read_make_credential(response: &[u8], rp_id: &str, want_key: bool) -> Result<MadeCredential> {
    let pairs = parse_cbor_map_response(response, "makeCredential")?;

    // 0x02: authData bytes: rpIdHash, flags, signCount, AAGUID, credentialId
    let Some(Value::Bytes(auth_data)) = find_int_key(&pairs, 0x02) else {
        return Err(Error::MalformedResponse(
            "makeCredential response missing authData (key 0x02)".into(),
        ));
    };

    let parsed = AuthenticatorData::parse(auth_data)?;

    if parsed.flags & FLAG_AT == 0 {
        return Err(Error::MalformedResponse(
            "authData AT flag not set — no credential data present".into(),
        ));
    }

    let credential_id = parsed
        .credential_id
        .ok_or_else(|| Error::MalformedResponse("authData missing credential ID".into()))?
        .to_vec();
    let id_hex = hex::encode(&credential_id);

    // The credential is already on the key, so the error names its id.
    if !parsed.is_for_rp_id(rp_id) {
        return Err(Error::MalformedResponse(format!(
            "the credential was created (credential id {id_hex}), but its authData is not for the rpId {rp_id} (rpIdHash does not match)"
        )));
    }

    if !want_key {
        return Ok(MadeCredential {
            credential_id,
            public_key_pem: None,
        });
    }
    match cose_key_pem_from_trailing(parsed.trailing) {
        Ok(pem) => Ok(MadeCredential {
            credential_id,
            public_key_pem: Some(pem),
        }),
        Err(e) => {
            // Use the inner text, so the message has only one "Malformed response" prefix.
            let detail = match e {
                Error::MalformedResponse(m) | Error::Protocol(m) | Error::Crypto(m) => m,
                other => other.to_string(),
            };
            Err(Error::MalformedResponse(format!(
                "the credential was created (credential id {id_hex}), but its public key could not be read: {detail}"
            )))
        }
    }
}

/// Packed attestation extracted from a makeCredential response.
///
/// `cert_der` is always present. Extraction fails without it. `auth_data`
/// and `sig` are optional. A response that lacks them is then reported as a
/// signature-verification failure, not a transport error. A device that gives
/// a certificate but no matching signature is the counterfeit case that
/// `key verify` must catch.
#[derive(Debug)]
pub struct PackedAttestation {
    /// DER-encoded leaf attestation certificate (`attStmt.x5c[0]`).
    pub cert_der: Vec<u8>,
    /// Raw authenticator data bytes (response key 0x02), if present.
    pub auth_data: Option<Vec<u8>>,
    /// DER-encoded ECDSA signature (`attStmt.sig`), if present.
    pub sig: Option<Vec<u8>>,
}

/// Send makeCredential for `rp_id` and `user` and return the packed attestation of the response.
///
/// The request has no extensions and no options. `pin_uv_auth` is the `pinUvAuthParam`
/// (see [`maybe_pin_uv_auth`]) over `client_data_hash`, or `None` if no PIN is set.
///
/// # Errors
/// Returns an error if the request fails or if the attestation cannot be extracted from the
/// response: missing attStmt or x5c certificate, or an `alg` other than -7 (ES256).
pub fn make_credential_attestation(
    hid: &impl HidDevice,
    rp_id: &str,
    user: &str,
    client_data_hash: &[u8],
    pin_uv_auth: Option<Vec<u8>>,
) -> Result<PackedAttestation> {
    let request = build_make_credential(rp_id, user, client_data_hash, pin_uv_auth, []);
    let response = ctap2_call(hid, 0x01, &request)?;
    extract_attestation(&response)
}

/// Parse a raw makeCredential CTAP2 response and extract the packed
/// attestation: certificate (`attStmt.x5c[0]`), authenticator data (key
/// 0x02), and signature (`attStmt.sig`).
///
/// The response must start with a 0x00 status byte followed by a CBOR map.
/// Key 0x03 of that map is `attStmt`, which must contain an `x5c` array
/// whose first element is the leaf certificate as a byte string.
///
/// In the packed format (`WebAuthn` §8.2), `alg` names the algorithm of the
/// attestation key. The spec does not fix it to -7. This code accepts only -7
/// (ES256) and returns an error for any other value or a missing `alg`, because Solo keys only
/// attest with ES256 and this code cannot verify anything else.
fn extract_attestation(response: &[u8]) -> Result<PackedAttestation> {
    let pairs = parse_cbor_map_response(response, "makeCredential")?;

    // 0x02: authData — raw authenticator data bytes signed by the attestation key
    let auth_data = match find_int_key(&pairs, 0x02) {
        Some(Value::Bytes(b)) => Some(b.clone()),
        _ => None,
    };

    // 0x03: attStmt map — contains "alg", "sig", and "x5c" array of DER certs
    let Some(Value::Map(att_stmt)) = find_int_key(&pairs, 0x03) else {
        return Err(Error::MalformedResponse(
            "makeCredential response missing attStmt (key 0x03)".into(),
        ));
    };

    // "alg" must be present and -7 (ES256); reject anything else.
    if let Some(Value::Integer(i)) = find_text_key(att_stmt, "alg") {
        let alg: i64 = (*i)
            .try_into()
            .map_err(|_| Error::MalformedResponse("attStmt alg out of i64 range".into()))?;
        if alg != -7 {
            return Err(Error::MalformedResponse(format!(
                "unsupported attestation algorithm {alg} (expected -7 / ES256)"
            )));
        }
    } else {
        return Err(Error::MalformedResponse(
            "attStmt missing alg (expected -7 / ES256)".into(),
        ));
    }

    // "sig" — DER-encoded ECDSA signature over authData || clientDataHash
    let sig = match find_text_key(att_stmt, "sig") {
        Some(Value::Bytes(b)) => Some(b.clone()),
        _ => None,
    };

    let cert_der = match find_text_key(att_stmt, "x5c") {
        Some(Value::Array(certs)) if !certs.is_empty() => match certs.first() {
            Some(Value::Bytes(b)) => b.clone(),
            _ => return Err(Error::MalformedResponse("x5c[0] is not bytes".into())),
        },
        _ => return Err(Error::MalformedResponse("attStmt missing x5c array".into())),
    };

    Ok(PackedAttestation {
        cert_der,
        auth_data,
        sig,
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::panic
    )]
    use super::*;
    use ctaphid::mock::MockDevice;
    use p256::pkcs8::DecodePublicKey as _;
    use std::cell::Cell;

    const HOST: &str = "example.com";

    fn cose_bytes(pub_key: &p256::PublicKey) -> Vec<u8> {
        use p256::Sec1Point as EncodedPoint;
        let point = EncodedPoint::from(pub_key);
        let int = |n: i64| Value::Integer(n.into());
        let pairs = vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(point.x().unwrap().to_vec())),
            (int(-3), Value::Bytes(point.y().unwrap().to_vec())),
        ];
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(pairs), &mut out).unwrap();
        out
    }

    /// Build a makeCredential response: status 0x00, then `{0x02: authData}`.
    /// The authData holds the given COSE key bytes, then an extensions map.
    fn make_credential_response(cose_bytes: &[u8]) -> Vec<u8> {
        let mut auth_data = Sha256::digest(HOST.as_bytes()).to_vec();
        auth_data.push(0xC1); // UP, AT, ED
        auth_data.extend_from_slice(&[0, 0, 0, 1]);
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&[0, 2, 0xAB, 0xCD]); // credential id
        auth_data.extend_from_slice(cose_bytes);
        let ext = Value::Map(vec![(Value::Text("hmac-secret".into()), Value::Bool(true))]);
        ciborium::ser::into_writer(&ext, &mut auth_data).unwrap();
        let mut response = vec![0x00u8];
        let map = Value::Map(vec![(Value::Integer(2u64.into()), Value::Bytes(auth_data))]);
        ciborium::ser::into_writer(&map, &mut response).unwrap();
        response
    }

    fn get_info_response(client_pin: bool) -> Vec<u8> {
        let info = crate::cbor::int_map([(
            0x04,
            Value::Map(vec![(cbor_text("clientPin"), Value::Bool(client_pin))]),
        )]);
        let mut resp = vec![0x00];
        ciborium::ser::into_writer(&info, &mut resp).unwrap();
        resp
    }

    #[test]
    fn test_read_make_credential_empty_credential_id_is_error() {
        let mut response = vec![0x00u8];
        let mut auth_data = Sha256::digest(HOST.as_bytes()).to_vec();
        auth_data.push(0x41); // UP, AT
        auth_data.extend_from_slice(&[0, 0, 0, 1]);
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&[0, 0]); // credential id length 0
        let map = Value::Map(vec![(Value::Integer(2u64.into()), Value::Bytes(auth_data))]);
        ciborium::ser::into_writer(&map, &mut response).unwrap();
        let e = read_make_credential(&response, HOST, false).unwrap_err().to_string();
        assert!(e.contains("empty credential ID"), "{e}");
    }

    #[test]
    fn test_read_make_credential_wrong_rp_id_hash_is_error_with_credential_id() {
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        let response = make_credential_response(&cose_bytes(&pub_key));
        for want_key in [false, true] {
            let e = read_make_credential(&response, "other.example", want_key)
                .unwrap_err()
                .to_string();
            assert!(e.contains("credential id abcd"), "{e}");
            assert!(e.contains("rpId other.example"), "{e}");
            assert!(e.contains("rpIdHash"), "{e}");
        }
    }

    #[test]
    fn test_read_make_credential_returns_id_and_key() {
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        let response = make_credential_response(&cose_bytes(&pub_key));

        let out = read_make_credential(&response, HOST, true).unwrap();
        assert_eq!(out.credential_id, [0xAB, 0xCD]);
        assert_eq!(
            p256::PublicKey::from_public_key_pem(&out.public_key_pem.unwrap()).unwrap(),
            pub_key
        );

        // Without `want_key` the key is not read.
        let out = read_make_credential(&response, HOST, false).unwrap();
        assert_eq!(out.credential_id, [0xAB, 0xCD]);
        assert_eq!(out.public_key_pem, None);
    }

    /// Plain mode does not look at the public key.
    #[test]
    fn test_read_make_credential_plain_ignores_bad_cose_key() {
        let response = make_credential_response(&[0xF6]); // CBOR null
        assert_eq!(
            read_make_credential(&response, HOST, false).unwrap().credential_id,
            [0xAB, 0xCD]
        );
    }

    #[test]
    fn test_read_make_credential_bad_cose_key_is_error_with_want_key() {
        let response = make_credential_response(&[0xF6]);
        let err = read_make_credential(&response, HOST, true).unwrap_err();
        assert!(matches!(err, Error::MalformedResponse(_)), "unexpected error: {err}");
        let text = err.to_string();
        assert!(
            text.contains("abcd") && text.contains("was created"),
            "unexpected error: {text}"
        );
        assert_eq!(text.matches("Malformed response").count(), 1, "two prefixes: {text}");
    }

    /// No PIN: the PIN callback does not run, and `before_call` runs once before the request.
    #[test]
    fn test_make_credential_without_pin() {
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        let device = MockDevice::new(vec![
            Ok(get_info_response(false)),
            Ok(make_credential_response(&cose_bytes(&pub_key))),
        ]);
        let called = Cell::new(0);
        let out = make_credential::<Error>(
            &device,
            HOST,
            "user",
            true,
            || panic!("PIN callback must not run when no PIN is set"),
            || called.set(called.get() + 1),
        )
        .unwrap();
        assert_eq!(called.get(), 1);
        assert_eq!(out.credential_id, [0xAB, 0xCD]);
        assert!(out.public_key_pem.is_some());
    }

    /// The request holds the rp id, the user, `hmac-secret: true` and `rk: true`.
    #[test]
    fn test_make_credential_request_content() {
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        let device = MockDevice::new(vec![
            Ok(get_info_response(false)),
            Ok(make_credential_response(&cose_bytes(&pub_key))),
        ]);
        make_credential::<Error>(&device, HOST, "alice", false, || panic!("no PIN is set"), || {}).unwrap();

        let requests = device.requests.borrow();
        let (cmd, data) = requests.get(1).unwrap();
        assert_eq!(*cmd, ctaphid::CTAPHID_CBOR);
        assert_eq!(data[0], 0x01, "makeCredential command byte");
        let Value::Map(pairs) = ciborium::de::from_reader::<Value, _>(&data[1..]).unwrap() else {
            panic!("request is not a map");
        };
        let text_key = |v: &Value, k: &str| match v {
            Value::Map(m) => m.iter().find(|(key, _)| *key == cbor_text(k)).map(|(_, v)| v.clone()),
            _ => None,
        };
        let rp = find_int_key(&pairs, 0x02).unwrap();
        assert_eq!(text_key(rp, "id"), Some(cbor_text(HOST)));
        let user = find_int_key(&pairs, 0x03).unwrap();
        assert_eq!(text_key(user, "id"), Some(Value::Bytes(b"alice".to_vec())));
        assert_eq!(text_key(user, "name"), Some(cbor_text("alice")));
        let ext = find_int_key(&pairs, 0x06).unwrap();
        assert_eq!(text_key(ext, "hmac-secret"), Some(Value::Bool(true)));
        let opts = find_int_key(&pairs, 0x07).unwrap();
        assert_eq!(text_key(opts, "rk"), Some(Value::Bool(true)));
        assert!(find_int_key(&pairs, 0x08).is_none(), "no pinUvAuthParam without a PIN");
    }

    /// A PIN error stops the call before `before_call` runs.
    #[test]
    fn test_make_credential_pin_error_skips_before_call() {
        let device = MockDevice::new(vec![Ok(get_info_response(true))]);
        let err = make_credential(
            &device,
            HOST,
            "user",
            false,
            || Err(Error::Protocol("no pin".into())),
            || panic!("before_call must not run"),
        )
        .unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
    }

    /// Build a raw makeCredential response: status 0x00 + CBOR map with
    /// fmt (0x01), authData (0x02), and attStmt (0x03). Each field is optional.
    fn attestation_response(
        auth_data: Option<&[u8]>,
        alg: Option<i64>,
        sig: Option<&[u8]>,
        cert_der: Option<&[u8]>,
    ) -> Vec<u8> {
        use crate::cbor::{cbor_bytes, cbor_int, int_map};
        let mut att_stmt: Vec<(Value, Value)> = Vec::new();
        if let Some(a) = alg {
            att_stmt.push((cbor_text("alg"), cbor_int(a)));
        }
        if let Some(s) = sig {
            att_stmt.push((cbor_text("sig"), cbor_bytes(s.to_vec())));
        }
        if let Some(c) = cert_der {
            att_stmt.push((cbor_text("x5c"), Value::Array(vec![cbor_bytes(c.to_vec())])));
        }
        let mut entries: Vec<(i64, Value)> = vec![(0x01, cbor_text("packed"))];
        if let Some(ad) = auth_data {
            entries.push((0x02, cbor_bytes(ad.to_vec())));
        }
        entries.push((0x03, Value::Map(att_stmt)));
        let mut out = vec![0x00u8];
        ciborium::ser::into_writer(&int_map(entries), &mut out).unwrap();
        out
    }

    #[test]
    fn extract_attestation_full_response() {
        let resp = attestation_response(Some(b"authdata"), Some(-7), Some(b"sig"), Some(b"cert"));
        let att = extract_attestation(&resp).unwrap();
        assert_eq!(att.cert_der, b"cert");
        assert_eq!(att.auth_data.as_deref(), Some(b"authdata".as_slice()));
        assert_eq!(att.sig.as_deref(), Some(b"sig".as_slice()));
    }

    #[test]
    fn extract_attestation_rejects_wrong_alg() {
        let resp = attestation_response(Some(b"authdata"), Some(-257), Some(b"sig"), Some(b"cert"));
        let err = extract_attestation(&resp).unwrap_err();
        assert!(
            err.to_string().contains("-257"),
            "error should name the unsupported algorithm: {err}"
        );
    }

    #[test]
    fn extract_attestation_rejects_missing_alg() {
        let resp = attestation_response(Some(b"authdata"), None, Some(b"sig"), Some(b"cert"));
        assert!(extract_attestation(&resp).is_err());
    }

    #[test]
    fn extract_attestation_rejects_missing_x5c() {
        let resp = attestation_response(Some(b"authdata"), Some(-7), Some(b"sig"), None);
        assert!(extract_attestation(&resp).is_err());
    }

    #[test]
    fn extract_attestation_tolerates_missing_sig_and_auth_data() {
        // Missing sig/authData is reported via signature_valid=false, not an
        // extraction error, so the certificate fingerprint can still be shown.
        let resp = attestation_response(None, Some(-7), None, Some(b"cert"));
        let att = extract_attestation(&resp).unwrap();
        assert_eq!(att.cert_der, b"cert");
        assert!(att.auth_data.is_none());
        assert!(att.sig.is_none());
    }

    /// The request holds the rp id, the user and the given clientDataHash, and nothing else
    /// except `pinUvAuthParam` and the protocol when a PIN token is given.
    #[test]
    fn test_make_credential_attestation_request_content() {
        let hash = [0x5Au8; 32];
        let text_key = |v: &Value, k: &str| match v {
            Value::Map(m) => m.iter().find(|(key, _)| *key == cbor_text(k)).map(|(_, v)| v.clone()),
            _ => None,
        };
        for (pin_uv_auth, expected_keys) in [
            (None, vec![1, 2, 3, 4]),
            (Some(vec![0xAAu8; 16]), vec![1, 2, 3, 4, 8, 9]),
        ] {
            let device = MockDevice::new(vec![Ok(attestation_response(
                Some(b"authdata"),
                Some(-7),
                Some(b"sig"),
                Some(b"cert"),
            ))]);
            let att =
                make_credential_attestation(&device, "solokeys.com", "verify", &hash, pin_uv_auth.clone()).unwrap();
            assert_eq!(att.cert_der, b"cert");

            // Nothing is sent before makeCredential, so the request is the first one.
            let requests = device.requests.borrow();
            assert_eq!(requests.len(), 1);
            let (cmd, data) = requests.first().unwrap();
            assert_eq!(*cmd, ctaphid::CTAPHID_CBOR);
            assert_eq!(data[0], 0x01, "makeCredential command byte");
            let Value::Map(pairs) = ciborium::de::from_reader::<Value, _>(&data[1..]).unwrap() else {
                panic!("request is not a map");
            };
            let keys: Vec<i128> = pairs.iter().map(|(k, _)| i128::from(k.as_integer().unwrap())).collect();
            assert_eq!(keys, expected_keys);
            assert_eq!(find_int_key(&pairs, 0x01), Some(&Value::Bytes(hash.to_vec())));
            let rp = find_int_key(&pairs, 0x02).unwrap();
            assert_eq!(text_key(rp, "id"), Some(cbor_text("solokeys.com")));
            let user = find_int_key(&pairs, 0x03).unwrap();
            assert_eq!(text_key(user, "id"), Some(Value::Bytes(b"verify".to_vec())));
            assert_eq!(text_key(user, "name"), Some(cbor_text("verify")));
            if let Some(auth) = pin_uv_auth {
                assert_eq!(find_int_key(&pairs, 0x08), Some(&Value::Bytes(auth)));
                assert_eq!(find_int_key(&pairs, 0x09), Some(&crate::cbor::cbor_int(1)));
            }
        }
    }
}
