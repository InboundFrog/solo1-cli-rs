use super::common::with_host_hint;
use crate::error::{Result, SoloError};
use crate::output::{MakeCredentialOutput, write_json};
use solo_ctaphid::HidDevice;
use std::io::Write;
use std::path::Path;

/// Create a FIDO2 credential with hmac-secret extension.
///
/// Sends a CTAP2 makeCredential (0x01) request via `CTAPHID_CBOR` with:
///   - clientDataHash: SHA-256 of 32 random bytes
///   - rp: {"id": host, "name": host}
///   - user: {"id": user bytes, "name": user, "displayName": user}
///   - pubKeyCredParams: [{"alg": -7, "type": "public-key"}] (ES256)
///   - extensions: {"hmac-secret": true}
///   - options: {"rk": true}  (resident key)
///
/// Reads the credential ID from the authData in the response. Prints it as
/// hex. You can use it with `challenge-response` and `sign-file`.
///
/// With `json`, the JSON object also holds the credential public key as PEM.
/// With `public_key_out`, the PEM is written to that file. This is the key
/// that checks the `sign-file` signatures. In plain mode without
/// `public_key_out`, the public key is not read at all.
///
/// The credential id (or the JSON) is printed first. The public key file is
/// written after it, so a write error does not hide the credential id.
///
/// # Errors
/// Returns an error if acquiring a PIN token fails, if the makeCredential
/// request fails, or if the response is malformed (missing authData, the
/// attested-credential-data flag is unset, the authData is too short to
/// contain the credential ID, or its rpIdHash is not that of `host`). With
/// `json` or `public_key_out`, it also fails if the credential public key is
/// missing or invalid. It fails if the public key file cannot be written.
pub fn cmd_make_credential(
    hid: &impl HidDevice,
    host: &str,
    user: &str,
    prompt: &str,
    json: bool,
    public_key_out: Option<&Path>,
    out: impl Write,
) -> Result<()> {
    // The PIN prompt comes first. The touch prompt prints after the PIN entry.
    let made = ctap2::make_credential::make_credential(
        hid,
        host,
        user,
        json || public_key_out.is_some(),
        crate::commands::key::common::prompt_pin,
        || {
            if !prompt.is_empty() {
                crate::errln!("{prompt}");
            }
        },
    )?;
    finish_make_credential(
        MakeCredentialOutput {
            credential_id: hex::encode(made.credential_id),
            public_key_pem: made.public_key_pem,
        },
        json,
        public_key_out,
        out,
    )
}

/// Print the credential id (or the JSON), then write the public key file.
///
/// The credential already exists on the key, so a failed print (for example a
/// closed stdout) must not skip the file: the file is still written, and the
/// print error is returned after it. If the file write also fails, its error
/// (with the PEM) is returned.
fn finish_make_credential(
    output: MakeCredentialOutput,
    json: bool,
    public_key_out: Option<&Path>,
    mut out: impl Write,
) -> Result<()> {
    let printed = if json {
        write_json(&mut out, &output)
    } else {
        writeln!(out, "{}", output.credential_id).map_err(SoloError::Stdout)
    };

    if let (Some(path), Some(pem)) = (public_key_out, output.public_key_pem) {
        std::fs::write(path, &pem).map_err(|e| {
            SoloError::IoError(std::io::Error::new(
                e.kind(),
                format!(
                    "cannot write public key to {}: {e}\nThe public key is below. Save it in a file, or it is lost:\n{pem}",
                    path.display()
                ),
            ))
        })?;
    }

    printed
}

/// HMAC-secret challenge-response using CTAP2 getAssertion with hmac-secret extension.
///
/// The protocol part is `ctap2::hmac_secret::hmac_secret_challenge_response`. This function
/// prints the touch prompt before the getAssertion request, adds the host hint to an
/// authenticator error and prints the output as hex (or as JSON).
///
/// # Errors
/// Returns an error if key agreement or the getAssertion request fails, if the response is
/// malformed (missing or short authData, an rpIdHash that is not that of `host`, the
/// extensions-data flag is unset, or the hmac-secret output is missing or too short), or if
/// decrypting the hmac-secret output fails.
pub fn cmd_challenge_response(
    hid: &impl HidDevice,
    credential_id: &[u8],
    challenge: &str,
    host: &str,
    json: bool,
    out: impl Write,
) -> Result<()> {
    let hmac_output = ctap2::hmac_secret::hmac_secret_challenge_response(hid, credential_id, challenge, host, || {
        crate::errln!("Touch your authenticator to generate a response...");
    })
    .map_err(|e| with_host_hint(e.into(), host))?;

    finish_challenge_response(&hmac_output, json, out)
}

/// Write the decrypted hmac-secret output to `out` as hex (or as JSON).
fn finish_challenge_response(hmac_output: &[u8], json: bool, mut out: impl Write) -> Result<()> {
    let hmac_output_hex = hex::encode(
        hmac_output
            .get(..32)
            .ok_or_else(|| SoloError::MalformedResponse("hmac-secret output too short".into()))?,
    );
    if json {
        use crate::output::ChallengeResponseOutput;
        return write_json(
            &mut out,
            &ChallengeResponseOutput {
                hmac_output: hmac_output_hex,
            },
        );
    }
    outln!(out, "{hmac_output_hex}");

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
    use super::*;
    use ciborium::value::Value;
    use ctap2::cbor::{cbor_text, int_map};
    use ctap2::{cose_to_public_key, ecdh_shared_secret};
    use p256::elliptic_curve::Generate;
    use sha2::{Digest, Sha256};

    /// Build a COSE key map (integer-keyed) from a `p256::PublicKey`.
    fn cose_pairs_from_pub(pub_key: &p256::PublicKey) -> Vec<(Value, Value)> {
        use p256::Sec1Point as EncodedPoint;
        let point = EncodedPoint::from(pub_key);
        let x = point.x().unwrap().to_vec();
        let y = point.y().unwrap().to_vec();
        vec![
            (Value::Integer(1u64.into()), Value::Integer(2u64.into())), // kty: EC2
            (Value::Integer(3u64.into()), Value::Integer((-7i64).into())), // alg: ES256
            (Value::Integer((-1i64).into()), Value::Integer(1u64.into())), // crv: P-256
            (Value::Integer((-2i64).into()), Value::Bytes(x)),
            (Value::Integer((-3i64).into()), Value::Bytes(y)),
        ]
    }

    /// Like [`cose_pairs_from_pub`], but with alg -25 (ECDH-ES+HKDF-256), as the Solo 1 firmware
    /// sends for its key agreement key.
    fn key_agreement_pairs_from_pub(pub_key: &p256::PublicKey) -> Vec<(Value, Value)> {
        let mut pairs = cose_pairs_from_pub(pub_key);
        pairs[1].1 = Value::Integer((-25i64).into());
        pairs
    }

    /// Extract a `Value::Bytes` payload from the CBOR extension map by integer key.
    fn find_bytes_by_int_key(pairs: &[(Value, Value)], key: i64) -> Option<Vec<u8>> {
        pairs.iter().find_map(|(k, v)| {
            if let Value::Integer(i) = k {
                let ki: i64 = (*i).try_into().ok()?;
                if ki == key
                    && let Value::Bytes(b) = v
                {
                    return Some(b.clone());
                }
            }
            None
        })
    }

    /// Verify that both sides of the ECDH exchange derive the same shared secret.
    ///
    /// The "device" side owns `dev_secret_key`; the "platform" side owns
    /// `platform_scalar`.  Both compute the x-coordinate of the DH shared point
    /// and SHA-256 it; the test asserts that the resulting 32-byte secrets match.
    #[test]
    fn ecdh_key_agreement_both_sides_agree() {
        // Generate deterministic-within-test keys using p256::SecretKey::random
        let dev_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let dev_pub = dev_secret.public_key();
        let platform_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let platform_scalar = platform_secret.to_nonzero_scalar();
        let platform_pub = platform_secret.public_key();

        // Platform → device: platform computes DH with dev_pub, going through
        // the COSE-key parse the production code performs on device responses.
        let dev_cose_pairs = key_agreement_pairs_from_pub(&dev_pub);
        let parsed_dev_pub = cose_to_public_key(&dev_cose_pairs).expect("COSE parse failed");
        assert_eq!(parsed_dev_pub, dev_pub, "COSE round-trip must preserve the key");
        let (platform_shared, _cose_key) = ecdh_shared_secret(&parsed_dev_pub, &platform_scalar).unwrap();

        // Device → platform: device computes DH with platform_pub
        let dev_scalar = dev_secret.to_nonzero_scalar();
        let dev_shared_point = p256::ecdh::diffie_hellman(&dev_scalar, platform_pub.as_affine());
        let dev_shared: [u8; 32] = Sha256::digest(dev_shared_point.raw_secret_bytes()).into();

        assert_eq!(
            *platform_shared, dev_shared,
            "Platform and device must derive the same shared secret"
        );
    }

    /// Verify the COSE key embedded in the ECDH output is a valid P-256 public key
    /// and that its coordinates correspond to the platform scalar used.
    #[test]
    fn ecdh_key_agreement_cose_key_is_correct() {
        use p256::Sec1Point as EncodedPoint;

        let dev_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let dev_pub = dev_secret.public_key();
        let platform_secret = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let platform_scalar = platform_secret.to_nonzero_scalar();

        let expected_platform_pub = platform_secret.public_key();
        let expected_point = EncodedPoint::from(&expected_platform_pub);
        let expected_x = expected_point.x().unwrap().to_vec();
        let expected_y = expected_point.y().unwrap().to_vec();

        let dev_cose_pairs = key_agreement_pairs_from_pub(&dev_pub);
        let parsed_dev_pub = cose_to_public_key(&dev_cose_pairs).expect("COSE parse failed");
        let (_shared, cose_key) = ecdh_shared_secret(&parsed_dev_pub, &platform_scalar).unwrap();

        let Value::Map(cose_pairs) = cose_key else {
            panic!("COSE key is not a CBOR map")
        };

        // kty = 2 (EC2)
        let kty = find_bytes_by_int_key(&cose_pairs, 1);
        assert!(kty.is_none(), "kty should be an integer, not bytes");
        let kty_val = cose_pairs.iter().find_map(|(k, v)| {
            if let Value::Integer(i) = k {
                let ki: i64 = (*i).try_into().ok()?;
                if ki == 1 { Some(v.clone()) } else { None }
            } else {
                None
            }
        });
        assert_eq!(kty_val, Some(Value::Integer(2i64.into())), "kty must be 2 (EC2)");

        // alg = -25 (CTAP 2.1 value for the key agreement key)
        let alg_val = cose_pairs.iter().find_map(|(k, v)| match k {
            Value::Integer(i) if i64::try_from(*i) == Ok(3) => Some(v.clone()),
            _ => None,
        });
        assert_eq!(alg_val, Some(Value::Integer((-25i64).into())), "alg must be -25");

        // x coordinate
        let got_x = find_bytes_by_int_key(&cose_pairs, -2).expect("COSE key missing x (-2)");
        assert_eq!(got_x, expected_x, "COSE key x coordinate mismatch");

        // y coordinate
        let got_y = find_bytes_by_int_key(&cose_pairs, -3).expect("COSE key missing y (-3)");
        assert_eq!(got_y, expected_y, "COSE key y coordinate mismatch");
    }

    /// The host that the test responses are made for.
    const HOST: &str = "example.com";

    /// The credential that `cmd_make_credential` gets from the library: id "abcd" and a PEM key.
    fn made_credential(pub_key: &p256::PublicKey) -> MakeCredentialOutput {
        use p256::pkcs8::EncodePublicKey;
        MakeCredentialOutput {
            credential_id: "abcd".into(),
            public_key_pem: Some(pub_key.to_public_key_pem(p256::pkcs8::LineEnding::LF).unwrap()),
        }
    }

    fn test_pub_key() -> p256::PublicKey {
        p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key()
    }

    #[test]
    fn test_finish_make_credential_writes_public_key_file() {
        use p256::pkcs8::DecodePublicKey;
        let pub_key = test_pub_key();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pub.pem");

        finish_make_credential(made_credential(&pub_key), false, Some(&path), std::io::sink()).unwrap();

        let pem = std::fs::read_to_string(&path).unwrap();
        assert_eq!(p256::PublicKey::from_public_key_pem(&pem).unwrap(), pub_key);
    }

    #[test]
    fn test_finish_make_credential_unwritable_file_is_error() {
        use p256::pkcs8::DecodePublicKey;
        let pub_key = test_pub_key();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-dir").join("pub.pem");

        let err = finish_make_credential(made_credential(&pub_key), false, Some(&path), std::io::sink()).unwrap_err();
        assert!(matches!(err, SoloError::IoError(_)), "unexpected error: {err}");
        let text = err.to_string();
        assert!(text.contains("cannot write public key"));
        let (_, pem) = text.split_once("or it is lost:\n").unwrap();
        let decoded = p256::PublicKey::from_public_key_pem(pem).unwrap();
        assert_eq!(decoded, pub_key);
    }

    /// The credential id is printed first. When the file cannot be written, the
    /// id is already on stdout, so a script still gets it.
    #[test]
    fn test_finish_make_credential_prints_id_before_writing_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-dir").join("pub.pem");
        let mut out = Vec::new();

        let err = finish_make_credential(made_credential(&test_pub_key()), false, Some(&path), &mut out).unwrap_err();

        assert!(matches!(err, SoloError::IoError(_)), "unexpected error: {err}");
        assert_eq!(String::from_utf8(out).unwrap(), "abcd\n");
    }

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    /// A closed stdout must not skip the public key file (#279).
    #[test]
    fn test_finish_make_credential_writes_file_when_print_fails() {
        use p256::pkcs8::DecodePublicKey;
        let pub_key = test_pub_key();
        let dir = tempfile::tempdir().unwrap();

        for json in [false, true] {
            let path = dir.path().join(format!("pub{json}.pem"));
            let err = finish_make_credential(made_credential(&pub_key), json, Some(&path), FailingWriter).unwrap_err();
            assert!(matches!(err, SoloError::Stdout(_)), "unexpected error: {err}");
            let pem = std::fs::read_to_string(&path).unwrap();
            assert_eq!(p256::PublicKey::from_public_key_pem(&pem).unwrap(), pub_key);
        }
    }

    /// When the print and the file write both fail, the file error is returned,
    /// because it holds the PEM text.
    #[test]
    fn test_finish_make_credential_both_fail_returns_file_error_with_pem() {
        use p256::pkcs8::DecodePublicKey;
        let pub_key = test_pub_key();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-dir").join("pub.pem");

        let err = finish_make_credential(made_credential(&pub_key), false, Some(&path), FailingWriter).unwrap_err();

        assert!(matches!(err, SoloError::IoError(_)), "unexpected error: {err}");
        let text = err.to_string();
        let (_, pem) = text.split_once("or it is lost:\n").unwrap();
        assert_eq!(p256::PublicKey::from_public_key_pem(pem).unwrap(), pub_key);
    }

    #[test]
    fn test_finish_make_credential_output_text_and_json() {
        let pub_key = test_pub_key();

        let mut out = Vec::new();
        finish_make_credential(made_credential(&pub_key), false, None, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "abcd\n");

        let mut out = Vec::new();
        finish_make_credential(made_credential(&pub_key), true, None, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["credential_id"], "abcd");
        assert!(
            v["public_key_pem"]
                .as_str()
                .unwrap()
                .starts_with("-----BEGIN PUBLIC KEY-----")
        );
        // Pretty JSON with the id first, then the key.
        assert!(
            text.starts_with("{\n  \"credential_id\": \"abcd\",\n  \"public_key_pem\": "),
            "{text}"
        );
    }

    /// getInfo answer without a PIN, then a makeCredential answer with the given COSE key bytes.
    fn make_credential_device(cose_bytes: &[u8]) -> solo_ctaphid::mock::MockDevice {
        let mut info = vec![0x00];
        let map = int_map([(0x04, Value::Map(vec![(cbor_text("clientPin"), Value::Bool(false))]))]);
        ciborium::ser::into_writer(&map, &mut info).unwrap();

        let mut auth_data = Sha256::digest(HOST.as_bytes()).to_vec();
        auth_data.push(0xC1); // UP, AT, ED
        auth_data.extend_from_slice(&[0, 0, 0, 1]);
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&[0, 2, 0xAB, 0xCD]); // credential id
        auth_data.extend_from_slice(cose_bytes);
        let ext = Value::Map(vec![(cbor_text("hmac-secret"), Value::Bool(true))]);
        ciborium::ser::into_writer(&ext, &mut auth_data).unwrap();
        let mut response = vec![0x00u8];
        let map = Value::Map(vec![(Value::Integer(2u64.into()), Value::Bytes(auth_data))]);
        ciborium::ser::into_writer(&map, &mut response).unwrap();

        solo_ctaphid::mock::MockDevice::new(vec![Ok(info), Ok(response)])
    }

    /// `--public-key-out` alone (no `--json`) must still read the key and write the file.
    #[test]
    fn test_cmd_make_credential_public_key_out_without_json_writes_file() {
        use p256::pkcs8::DecodePublicKey;
        let pub_key = test_pub_key();
        let mut cose = Vec::new();
        ciborium::ser::into_writer(&Value::Map(cose_pairs_from_pub(&pub_key)), &mut cose).unwrap();
        let device = make_credential_device(&cose);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pub.pem");
        let mut out = Vec::new();

        cmd_make_credential(&device, HOST, "user", "", false, Some(&path), &mut out).unwrap();

        assert_eq!(String::from_utf8(out).unwrap(), "abcd\n");
        let pem = std::fs::read_to_string(&path).unwrap();
        assert_eq!(p256::PublicKey::from_public_key_pem(&pem).unwrap(), pub_key);
    }

    /// A bad COSE key with `--json` is an error: nothing printed, no file.
    #[test]
    fn test_cmd_make_credential_json_with_bad_cose_key_is_error() {
        // `--json` alone must ask for the key, so a bad key is an error.
        let device = make_credential_device(&[0xF6]); // CBOR null
        let mut out = Vec::new();
        let err = cmd_make_credential(&device, HOST, "user", "", true, None, &mut out).unwrap_err();
        assert!(err.to_string().contains("abcd"), "{err}");
        assert_eq!(out, b"");

        // With a key file as well, no file is written.
        let device = make_credential_device(&[0xF6]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pub.pem");
        let mut out = Vec::new();
        let err = cmd_make_credential(&device, HOST, "user", "", true, Some(&path), &mut out).unwrap_err();
        assert!(err.to_string().contains("abcd"), "{err}");
        assert_eq!(out, b"");
        assert!(!path.exists());
    }

    #[test]
    fn test_finish_challenge_response_text_and_json() {
        use rand::TryRng;

        let mut plain: Vec<u8> = vec![0u8; 32];
        rand::rng().try_fill_bytes(&mut plain);
        let hex = hex::encode(&plain);

        let mut out = Vec::new();
        finish_challenge_response(&plain, false, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), format!("{hex}\n"));

        let mut out = Vec::new();
        finish_challenge_response(&plain, true, &mut out).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v, serde_json::json!({ "hmac_output": hex }));
        assert_eq!(out.last(), Some(&b'\n'));
    }

    /// A 64-byte output prints only its first 32 bytes.
    #[test]
    fn test_finish_challenge_response_prints_first_32_bytes() {
        let plain: Vec<u8> = (0..64).collect();
        let mut out = Vec::new();
        finish_challenge_response(&plain, false, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{}\n", hex::encode(&plain[..32]))
        );
    }

    #[test]
    fn test_challenge_response_no_credentials_hints_at_host() {
        use p256::elliptic_curve::Generate;
        use solo_ctaphid::mock::MockDevice;
        let dev_key = p256::SecretKey::generate().public_key();
        let mut ka = vec![0x00];
        ciborium::ser::into_writer(
            &Value::Map(vec![(
                Value::Integer(1u64.into()),
                Value::Map(key_agreement_pairs_from_pub(&dev_key)),
            )]),
            &mut ka,
        )
        .unwrap();
        let device = MockDevice::new(vec![Ok(ka), Ok(vec![0x2E])]);
        let err =
            cmd_challenge_response(&device, &[0xab], "secret", "other.example", false, std::io::sink()).unwrap_err();
        assert!(matches!(err, SoloError::AuthenticatorError { code: 0x2E, .. }), "{err}");
        let text = err.to_string();
        assert!(
            text.ends_with("no credentials for this id and host 'other.example'. Was it made with another --host?"),
            "{text}"
        );
    }
}
