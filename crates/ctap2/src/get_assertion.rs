//! CTAP2 getAssertion (0x02): sign a clientDataHash with an existing credential.
use ciborium::value::Value;

use crate::authdata::{AuthenticatorData, FLAG_UP};
use crate::cbor::{cbor_bytes, cbor_text, credential_descriptor, find_int_key, int_map};
use crate::{Error, Result, ctap2_call, parse_cbor_map_response};
use ctaphid::HidDevice;

/// A checked getAssertion response.
#[derive(Debug, PartialEq, Eq)]
pub struct Assertion {
    /// The raw authData. The signature covers it, so a verifier needs it.
    pub auth_data: Vec<u8>,
    /// The signature.
    pub signature: Vec<u8>,
}

/// Ask the key to sign `client_data_hash` with the credential `credential_id`.
///
/// Sends getAssertion with `rp_id`, `client_data_hash` and an allowList of that one credential.
/// The key waits for a touch. The library prints nothing.
///
/// # Errors
/// Returns an error if the request fails, or if the response is malformed: authData or
/// signature missing, authData too short, not for `rp_id` (rpIdHash does not match), or without
/// the user-present flag.
pub fn get_assertion(
    hid: &impl HidDevice,
    rp_id: &str,
    client_data_hash: &[u8],
    credential_id: &[u8],
) -> Result<Assertion> {
    let request = build_get_assertion(rp_id, client_data_hash, credential_id, None);
    let response = ctap2_call(hid, 0x02, &request)?;
    read_assertion(&response, rp_id)
}

/// Build the getAssertion request map.
///
/// 0x01: rpId (must be the rp that made the credential), 0x02: clientDataHash,
/// 0x03: allowList `[{type: "public-key", id: credential id}]`, 0x04: extensions (only if given).
pub(crate) fn build_get_assertion(
    rp_id: &str,
    client_data_hash: &[u8],
    credential_id: &[u8],
    extensions: Option<Value>,
) -> Value {
    let mut entries = vec![
        (0x01, cbor_text(rp_id)),
        (0x02, cbor_bytes(client_data_hash)),
        (0x03, Value::Array(vec![credential_descriptor(credential_id)])),
    ];
    entries.extend(extensions.map(|e| (0x04, e)));
    int_map(entries)
}

/// Read the getAssertion response and check it.
fn read_assertion(response: &[u8], rp_id: &str) -> Result<Assertion> {
    let pairs = parse_cbor_map_response(response, "getAssertion")?;

    // 0x02: authData bytes.
    let Some(Value::Bytes(auth_data)) = find_int_key(&pairs, 0x02) else {
        return Err(Error::MalformedResponse(
            "getAssertion response missing authData (key 0x02)".into(),
        ));
    };

    // authData parses, is for `rp_id`, and has the user-present flag.
    let parsed = AuthenticatorData::parse(auth_data)?;
    if !parsed.is_for_rp_id(rp_id) {
        return Err(Error::MalformedResponse(format!(
            "getAssertion authData is not for the rpId {rp_id} (rpIdHash does not match)"
        )));
    }
    if parsed.flags & FLAG_UP == 0 {
        return Err(Error::MalformedResponse(
            "getAssertion authData does not have the user-present flag set".into(),
        ));
    }

    // 0x03: signature bytes
    let Some(Value::Bytes(signature)) = find_int_key(&pairs, 0x03) else {
        return Err(Error::MalformedResponse(
            "getAssertion response missing signature (key 0x03)".into(),
        ));
    };

    Ok(Assertion {
        auth_data: auth_data.clone(),
        signature: signature.clone(),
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
    use crate::cbor::cbor_int;
    use ctaphid::mock::MockDevice;
    use sha2::{Digest as _, Sha256};

    const HOST: &str = "example.com";

    /// Build a getAssertion response (status 0x00) with the given optional fields.
    fn ga_response(auth_data: Option<&[u8]>, signature: Option<&[u8]>) -> Vec<u8> {
        let mut pairs = Vec::new();
        if let Some(a) = auth_data {
            pairs.push((cbor_int(0x02), Value::Bytes(a.to_vec())));
        }
        if let Some(s) = signature {
            pairs.push((cbor_int(0x03), Value::Bytes(s.to_vec())));
        }
        let mut out = vec![0x00u8];
        ciborium::ser::into_writer(&Value::Map(pairs), &mut out).unwrap();
        out
    }

    /// A 37-byte authData whose rpIdHash is the SHA-256 of `host`.
    fn auth_data_for(host: &str) -> Vec<u8> {
        let mut v = Sha256::digest(host.as_bytes()).to_vec();
        v.extend_from_slice(&[0x01, 0, 0, 0, 1]);
        v
    }

    #[test]
    fn test_read_assertion_ok() {
        let auth_data = auth_data_for(HOST);
        let a = read_assertion(&ga_response(Some(&auth_data), Some(&[0xAA, 0xBB])), HOST).unwrap();
        assert_eq!(a.auth_data, auth_data);
        assert_eq!(a.signature, [0xAA, 0xBB]);
    }

    #[test]
    fn test_read_assertion_missing_authdata() {
        let err = read_assertion(&ga_response(None, Some(&[0xAA])), HOST).unwrap_err();
        assert!(matches!(err, Error::MalformedResponse(_)), "unexpected error: {err}");
    }

    #[test]
    fn test_read_assertion_missing_signature() {
        let err = read_assertion(&ga_response(Some(&auth_data_for(HOST)), None), HOST).unwrap_err();
        assert!(matches!(err, Error::MalformedResponse(_)), "unexpected error: {err}");
    }

    /// Check that `auth_data` is rejected with `needle`.
    fn assert_rejected(auth_data: &[u8], needle: &str) {
        let err = read_assertion(&ga_response(Some(auth_data), Some(&[0xAA])), HOST).unwrap_err();
        assert!(
            matches!(&err, Error::MalformedResponse(m) if m.contains(needle)),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_read_assertion_wrong_rp_id_hash() {
        assert_rejected(&auth_data_for("evil.example"), "rpIdHash");
    }

    /// authData under 37 bytes is rejected, even when the first 32 bytes are the right hash.
    #[test]
    fn test_read_assertion_short_auth_data() {
        let right = auth_data_for(HOST);
        assert_rejected(right.get(..36).unwrap(), "too short");
        assert_rejected(&[0x11; 31], "too short");
        assert_rejected(&[], "too short");
    }

    #[test]
    fn test_read_assertion_missing_user_present() {
        let mut auth_data = auth_data_for(HOST);
        auth_data[32] = 0x00;
        assert_rejected(&auth_data, "user-present");
    }

    #[test]
    fn test_read_assertion_error_status() {
        let err = read_assertion(&[0x01], HOST).unwrap_err();
        assert!(
            matches!(err, Error::Authenticator { code: 0x01, .. }),
            "unexpected error: {err}"
        );
    }

    /// The request holds the rpId, the clientDataHash and an allowList of the one credential.
    #[test]
    fn test_get_assertion_request_content() {
        let device = MockDevice::new(vec![Ok(ga_response(Some(&auth_data_for(HOST)), Some(&[0xAA])))]);
        let a = get_assertion(&device, HOST, &[0x11; 32], &[0xAB, 0xCD]).unwrap();
        assert_eq!(a.signature, [0xAA]);

        let requests = device.requests.borrow();
        let (cmd, data) = requests.first().unwrap();
        assert_eq!(*cmd, ctaphid::CTAPHID_CBOR);
        assert_eq!(data[0], 0x02, "getAssertion command byte");
        let Value::Map(pairs) = ciborium::de::from_reader::<Value, _>(&data[1..]).unwrap() else {
            panic!("request is not a map");
        };
        let expected = vec![
            (cbor_int(1), cbor_text(HOST)),
            (cbor_int(2), Value::Bytes(vec![0x11; 32])),
            (
                cbor_int(3),
                Value::Array(vec![Value::Map(vec![
                    (cbor_text("type"), cbor_text("public-key")),
                    (cbor_text("id"), Value::Bytes(vec![0xAB, 0xCD])),
                ])]),
            ),
        ];
        assert_eq!(pairs, expected);
    }
}
