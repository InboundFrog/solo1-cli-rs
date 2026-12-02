//! The hmac-secret challenge-response: getAssertion (0x02) with the `hmac-secret` extension.

use ciborium::value::Value;
use p256::elliptic_curve::Generate;
use sha2::{Digest, Sha256};
use solo_ctaphid::HidDevice;
use zeroize::Zeroizing;

use crate::authdata::{AuthenticatorData, FLAG_ED};
use crate::cbor::{cbor_bytes, cbor_text, expect_map, find_int_key, find_text_key, int_map};
use crate::{
    Error, Result, aes256_cbc_decrypt, aes256_cbc_encrypt, ctap2_call, ecdh_shared_secret, get_key_agreement,
    parse_cbor_map_response, pin_uv_auth,
};

/// Decrypt the hmac-secret extension output returned by the authenticator.
///
/// The authenticator encrypts the HMAC output with AES-256-CBC using the
/// shared secret and a zero IV. `encrypted` must be 32 or 64 bytes (one or
/// two HMAC-SHA-256 outputs). Returns the decrypted bytes.
fn decrypt_hmac_secret(shared_secret: &[u8; 32], encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if encrypted.len() != 32 && encrypted.len() != 64 {
        return Err(Error::MalformedResponse(format!(
            "hmac-secret encrypted output has unexpected length: {}",
            encrypted.len()
        )));
    }

    aes256_cbc_decrypt(shared_secret, encrypted)
}

/// Build the hmac-secret extension input for a getAssertion request.
///
/// This performs steps 1 to 6 of the hmac-secret protocol:
///
/// - Step 1: compute salt = SHA-256(challenge).
/// - Steps 2 to 4: run ECDH with the device key. This gives the
///   `shared_secret` and the ephemeral COSE public key.
/// - Step 5: compute saltEnc = AES-256-CBC(key=`shared_secret`, IV=0x00 repeated 16 times, data=salt).
/// - Step 6: compute saltAuth = HMAC-SHA-256(`shared_secret`, saltEnc), truncated to the first 16 bytes.
///
/// Returns the hmac-secret extension map `{1: keyAgreement, 2: saltEnc, 3: saltAuth}`
/// and the `shared_secret` needed to decrypt the authenticator's response.
fn prepare_hmac_secret_input(dev_pub_key: &p256::PublicKey, challenge: &str) -> Result<(Value, Zeroizing<[u8; 32]>)> {
    let platform_scalar = Zeroizing::new(p256::NonZeroScalar::generate_from_rng(&mut rand::rng()));
    prepare_hmac_secret_input_with_scalar(dev_pub_key, challenge, &platform_scalar)
}

/// Scalar-parameterized implementation of [`prepare_hmac_secret_input`];
/// tests call this directly with a fixed scalar.
fn prepare_hmac_secret_input_with_scalar(
    dev_pub_key: &p256::PublicKey,
    challenge: &str,
    platform_scalar: &p256::NonZeroScalar,
) -> Result<(Value, Zeroizing<[u8; 32]>)> {
    let salt: [u8; 32] = Sha256::digest(challenge.as_bytes()).into();

    let (shared_secret, ephemeral_cose_key) = ecdh_shared_secret(dev_pub_key, platform_scalar)?;

    // saltEnc = AES-256-CBC(shared_secret, IV=0, salt) — 32 bytes (2 AES blocks)
    let salt_enc = aes256_cbc_encrypt(&shared_secret, &salt)?;

    // saltAuth = HMAC-SHA-256(shared_secret, saltEnc)[0..16]
    let salt_auth = pin_uv_auth(shared_secret.as_slice(), &salt_enc)?;

    // hmac-secret extension input: {1: keyAgreement, 2: saltEnc, 3: saltAuth}
    let hmac_secret_ext = int_map([
        (1, ephemeral_cose_key),
        (2, cbor_bytes(salt_enc)),
        (3, cbor_bytes(salt_auth)),
    ]);

    Ok((hmac_secret_ext, shared_secret))
}

/// HMAC-secret challenge-response using CTAP2 getAssertion with the hmac-secret extension.
///
/// Protocol (per CTAP2 spec and fido2 hmac-secret extension):
///   1–6. Handled by `prepare_hmac_secret_input`: salt = SHA-256(`challenge`), ECDH, encrypt+auth
///   7. Call `on_touch`, then send getAssertion (0x02) CBOR with:
///        rpId, clientDataHash, `allowList[credentialId]`,
///        extensions: {"hmac-secret": {1: ephemeralPub, 2: saltEnc, 3: saltAuth}}
///   8. Parse authData from the response; if the ED flag is set, decrypt the hmac-secret output:
///        output = AES-256-CBC-decrypt(shared_secret, IV=0x00*16, `encrypted_output`)
///
/// `on_touch` runs just before the getAssertion request is sent, so the caller can ask the
/// user to touch the key. Returns the decrypted output: 32 bytes, or 64 if the device sent two.
///
/// # Errors
/// Returns an error if key agreement or the getAssertion request fails, if the response is
/// malformed (missing or short authData, an rpIdHash that is not that of `host`, the
/// extensions-data flag is unset, or the hmac-secret output is missing or has an unexpected
/// length), or if decrypting the hmac-secret output fails.
pub fn hmac_secret_challenge_response(
    hid: &impl HidDevice,
    credential_id: &[u8],
    challenge: &str,
    host: &str,
    on_touch: impl FnOnce(),
) -> Result<Zeroizing<Vec<u8>>> {
    // ── Steps 1–6: getKeyAgreement → prepare hmac-secret extension input ─────
    let dev_pub_key = get_key_agreement(hid)?;
    let (hmac_secret_ext, shared_secret) = prepare_hmac_secret_input(&dev_pub_key, challenge)?;

    // ── Step 7: Build and send getAssertion request ───────────────────────────
    // clientDataHash is a fixed value. The device does not check it for hmac-secret.
    let client_data_hash: Vec<u8> = Sha256::digest(b"solo1_challenge_response").to_vec();

    // getAssertion CBOR map:
    //   0x01: rpId
    //   0x02: clientDataHash
    //   0x03: allowList  [{type: "public-key", id: credential_id}]
    //   0x04: extensions {"hmac-secret": hmac_secret_ext}
    let get_assertion_cbor = int_map([
        (0x01, cbor_text(host)),
        (0x02, cbor_bytes(client_data_hash)),
        (
            0x03,
            Value::Array(vec![Value::Map(vec![
                (cbor_text("type"), cbor_text("public-key")),
                (cbor_text("id"), cbor_bytes(credential_id)),
            ])]),
        ),
        (0x04, Value::Map(vec![(cbor_text("hmac-secret"), hmac_secret_ext)])),
    ]);

    on_touch();

    // CTAP2 getAssertion (0x02)
    let ga_response = ctap2_call(hid, 0x02, &get_assertion_cbor)?;

    // ── Step 8: Parse authData from getAssertion response ────────────────────
    let ga_pairs = parse_cbor_map_response(&ga_response, "getAssertion")?;

    read_hmac_secret(&ga_pairs, host, &shared_secret)
}

/// Read the hmac-secret output from the parsed getAssertion response and decrypt it
/// with `shared_secret`. It refuses an answer whose rpIdHash is not that of `host`.
fn read_hmac_secret(ga_pairs: &[(Value, Value)], host: &str, shared_secret: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    // authData is at key 0x02 in the getAssertion response
    let Some(Value::Bytes(auth_data)) = find_int_key(ga_pairs, 0x02) else {
        return Err(Error::MalformedResponse(
            "getAssertion response missing authData (key 0x02)".into(),
        ));
    };

    let parsed = AuthenticatorData::parse(auth_data)?;

    if !parsed.is_for_rp_id(host) {
        return Err(Error::MalformedResponse(format!(
            "getAssertion authData is not for the rpId {host} (rpIdHash does not match)"
        )));
    }

    if parsed.flags & FLAG_ED == 0 {
        return Err(Error::MalformedResponse(
            "authData ED flag not set — no extensions data in response".into(),
        ));
    }

    // The extensions CBOR follows the fixed header
    let ext_val: Value = ciborium::de::from_reader(parsed.trailing)?;
    let ext_pairs = expect_map(ext_val, "getAssertion extensions")?;

    // Find the "hmac-secret" key in the extensions.
    let Some(Value::Bytes(hmac_secret_enc)) = find_text_key(&ext_pairs, "hmac-secret") else {
        return Err(Error::MalformedResponse(
            "hmac-secret missing from authData extensions".into(),
        ));
    };

    // ── Step 8 (cont): Decrypt the hmac-secret output ────────────────────────
    decrypt_hmac_secret(shared_secret, hmac_secret_enc)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects
    )]
    use super::*;
    use solo_ctaphid::mock::MockDevice;

    /// Extract a `Value::Bytes` payload from the CBOR extension map by integer key.
    fn bytes_at(pairs: &[(Value, Value)], key: i64) -> Option<Vec<u8>> {
        match find_int_key(pairs, key) {
            Some(Value::Bytes(b)) => Some(b.clone()),
            _ => None,
        }
    }

    /// Verify that `prepare_hmac_secret_input` produces correctly structured output:
    /// - The map has integer keys 1, 2, 3
    /// - saltEnc is 32 bytes
    /// - saltAuth is 16 bytes
    /// - saltEnc decrypts to SHA-256(challenge) using the shared secret
    /// - saltAuth equals HMAC-SHA-256(shared_secret, saltEnc)[0..16]
    #[test]
    fn prepare_hmac_secret_input_output_is_correct() {
        use hmac::{Hmac, KeyInit as _, Mac as _};

        let challenge = "test-challenge";
        let expected_salt: [u8; 32] = Sha256::digest(challenge.as_bytes()).into();

        let dev_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let dev_pub = dev_secret.public_key();
        let platform_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let platform_scalar = platform_secret.to_nonzero_scalar();

        let (hmac_ext, shared_secret) = prepare_hmac_secret_input_with_scalar(&dev_pub, challenge, &platform_scalar)
            .expect("prepare_hmac_secret_input_with_scalar failed");

        // The result must be a CBOR map
        let Value::Map(ext_pairs) = hmac_ext else {
            panic!("hmac-secret extension is not a CBOR map")
        };

        // Keys 1, 2, 3 must be present
        assert!(
            find_int_key(&ext_pairs, 1).is_some(),
            "hmac-secret map missing key 1 (keyAgreement)"
        );
        assert!(
            find_int_key(&ext_pairs, 2).is_some(),
            "hmac-secret map missing key 2 (saltEnc)"
        );
        assert!(
            find_int_key(&ext_pairs, 3).is_some(),
            "hmac-secret map missing key 3 (saltAuth)"
        );

        // saltEnc must be 32 bytes
        let salt_enc = bytes_at(&ext_pairs, 2).expect("saltEnc (key 2) missing");
        assert_eq!(salt_enc.len(), 32, "saltEnc must be 32 bytes");

        // saltAuth must be 16 bytes
        let salt_auth = bytes_at(&ext_pairs, 3).expect("saltAuth (key 3) missing");
        assert_eq!(salt_auth.len(), 16, "saltAuth must be 16 bytes");

        // Decrypt saltEnc and verify it equals SHA-256(challenge)
        let decrypted = aes256_cbc_decrypt(&shared_secret, &salt_enc).expect("decrypt failed");
        assert_eq!(
            decrypted.as_slice(),
            expected_salt,
            "Decrypted saltEnc must equal SHA-256(challenge)"
        );

        // Recompute saltAuth and verify it matches
        let mut mac = Hmac::<Sha256>::new_from_slice(shared_secret.as_slice()).expect("HMAC init failed");
        mac.update(&salt_enc);
        let mac_result = mac.finalize().into_bytes();
        let expected_salt_auth = &mac_result[..16];
        assert_eq!(
            salt_auth.as_slice(),
            expected_salt_auth,
            "saltAuth must equal HMAC-SHA-256(shared_secret, saltEnc)[0..16]"
        );
    }

    /// Verify that the shared secret computed by `prepare_hmac_secret_input_with_scalar`
    /// matches the shared secret the device side would compute.
    #[test]
    fn prepare_hmac_secret_input_shared_secret_matches_device() {
        let challenge = "another-test-challenge";
        let dev_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let dev_pub = dev_secret.public_key();
        let platform_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let platform_scalar = platform_secret.to_nonzero_scalar();
        let platform_pub = platform_secret.public_key();

        let (_hmac_ext, platform_shared) = prepare_hmac_secret_input_with_scalar(&dev_pub, challenge, &platform_scalar)
            .expect("prepare_hmac_secret_input_with_scalar failed");

        // Device computes the same shared secret from the platform's public key
        let dev_scalar = dev_secret.to_nonzero_scalar();
        let dev_shared_point = p256::ecdh::diffie_hellman(&dev_scalar, platform_pub.as_affine());
        let device_shared: [u8; 32] = Sha256::digest(dev_shared_point.raw_secret_bytes()).into();

        assert_eq!(
            *platform_shared, device_shared,
            "Shared secret from prepare_hmac_secret_input must match device-side computation"
        );
    }

    /// The host that the test responses are made for.
    const HOST: &str = "example.com";

    /// A getAssertion answer whose hmac-secret output is `plain`, encrypted with `secret`.
    fn assertion_pairs(secret: &[u8; 32], plain: &[u8]) -> Vec<(Value, Value)> {
        let enc = aes256_cbc_encrypt(secret, plain).unwrap();
        let mut auth_data = Sha256::digest(HOST.as_bytes()).to_vec(); // rpIdHash
        auth_data.push(FLAG_ED);
        auth_data.extend_from_slice(&[0, 0, 0, 1]); // signCount
        ciborium::ser::into_writer(
            &Value::Map(vec![(cbor_text("hmac-secret"), cbor_bytes(enc))]),
            &mut auth_data,
        )
        .unwrap();
        vec![(Value::Integer(2u64.into()), cbor_bytes(auth_data))]
    }

    #[test]
    fn read_hmac_secret_decrypts_the_output() {
        let secret: [u8; 32] = rand::random();
        for plain in [vec![7u8; 32], vec![9u8; 64]] {
            let pairs = assertion_pairs(&secret, &plain);
            let got = read_hmac_secret(&pairs, HOST, &secret).unwrap();
            assert_eq!(got.as_slice(), plain.as_slice());
        }
    }

    #[test]
    fn read_hmac_secret_wrong_rp_id_hash_is_error() {
        let secret: [u8; 32] = rand::random();
        let pairs = assertion_pairs(&secret, &[7u8; 32]);
        let e = read_hmac_secret(&pairs, "other.example", &secret).unwrap_err();
        let text = e.to_string();
        assert!(text.contains("not for the rpId other.example"), "{text}");
        assert!(text.contains("rpIdHash"), "{text}");
    }

    #[test]
    fn read_hmac_secret_rejects_missing_auth_data_and_bad_length() {
        let secret: [u8; 32] = rand::random();
        let e = read_hmac_secret(&[], HOST, &secret).unwrap_err();
        assert!(e.to_string().contains("missing authData"), "{e}");

        let pairs = assertion_pairs(&secret, &[7u8; 16]);
        let e = read_hmac_secret(&pairs, HOST, &secret).unwrap_err();
        assert!(e.to_string().contains("unexpected length: 16"), "{e}");
    }

    /// A getKeyAgreement reply holding a fresh device key.
    fn key_agreement_reply() -> Vec<u8> {
        let dev_key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let point = p256::Sec1Point::from(&dev_key);
        let mut ka = vec![0x00];
        ciborium::ser::into_writer(
            &Value::Map(vec![(
                Value::Integer(1u64.into()),
                int_map([
                    (1, Value::Integer(2u64.into())),
                    (3, Value::Integer((-25i64).into())),
                    (-1, Value::Integer(1u64.into())),
                    (-2, cbor_bytes(point.x().unwrap().to_vec())),
                    (-3, cbor_bytes(point.y().unwrap().to_vec())),
                ]),
            )]),
            &mut ka,
        )
        .unwrap();
        ka
    }

    /// `on_touch` runs once, after key agreement and before getAssertion; a getAssertion
    /// status error is returned as an authenticator error.
    #[test]
    fn challenge_response_calls_on_touch_then_returns_status_error() {
        let ka = key_agreement_reply();
        let device = MockDevice::new(vec![Ok(ka), Ok(vec![0x2E])]);
        let mut touched = 0;
        let err = hmac_secret_challenge_response(&device, &[0xab], "secret", HOST, || touched += 1).unwrap_err();
        assert!(matches!(err, Error::Authenticator { code: 0x2E, .. }), "{err}");
        assert_eq!(touched, 1);

        // A device that fails key agreement never gets the touch prompt.
        let device = MockDevice::new(vec![]);
        let mut touched = 0;
        hmac_secret_challenge_response(&device, &[0xab], "secret", HOST, || touched += 1).unwrap_err();
        assert_eq!(touched, 0);
    }

    /// The getAssertion request holds the rpId, the fixed clientDataHash, an allowList with the
    /// one credential and the hmac-secret extension with keys 1, 2 and 3.
    #[test]
    fn challenge_response_sends_the_get_assertion_request() {
        let device = MockDevice::new(vec![Ok(key_agreement_reply()), Ok(vec![0x2E])]);
        hmac_secret_challenge_response(&device, &[0xab, 0xcd], "secret", HOST, || ()).unwrap_err();

        let requests = device.requests.borrow();
        assert_eq!(requests.len(), 2, "getKeyAgreement, then getAssertion");
        let (cmd, data) = &requests[1];
        assert_eq!(*cmd, solo_ctaphid::CTAPHID_CBOR);
        assert_eq!(data[0], 0x02, "getAssertion command byte");
        let Value::Map(pairs) = ciborium::de::from_reader::<Value, _>(&data[1..]).unwrap() else {
            panic!("getAssertion request is not a map")
        };
        assert_eq!(pairs.len(), 4, "rpId, clientDataHash, allowList, extensions");

        assert_eq!(find_int_key(&pairs, 1), Some(&cbor_text(HOST)));
        assert_eq!(
            find_int_key(&pairs, 2),
            Some(&cbor_bytes(Sha256::digest(b"solo1_challenge_response").to_vec()))
        );
        assert_eq!(
            find_int_key(&pairs, 3),
            Some(&Value::Array(vec![Value::Map(vec![
                (cbor_text("type"), cbor_text("public-key")),
                (cbor_text("id"), cbor_bytes(vec![0xab, 0xcd])),
            ])]))
        );
        let Some(Value::Map(ext)) = find_int_key(&pairs, 4) else {
            panic!("extensions missing")
        };
        assert_eq!(ext.len(), 1);
        let Some(Value::Map(hmac_ext)) = find_text_key(ext, "hmac-secret") else {
            panic!("hmac-secret extension missing")
        };
        assert!(matches!(find_int_key(hmac_ext, 1), Some(Value::Map(_))), "keyAgreement");
        assert_eq!(bytes_at(hmac_ext, 2).unwrap().len(), 32, "saltEnc");
        assert_eq!(bytes_at(hmac_ext, 3).unwrap().len(), 16, "saltAuth");
    }
}
