use crate::error::{Result, SoloError};
use ctap2::make_credential::{PackedAttestation, make_credential_attestation};
use ctaphid::HidDevice;
use sha2::{Digest, Sha256};

/// Check the attestation signature for a [`PackedAttestation`].
///
/// Returns `true` only when both `authData` and `attStmt.sig` are present and
/// the signature verifies over `auth_data || client_data_hash` with the
/// public key in the attestation certificate.  A missing signature or
/// authData is treated as a verification failure, never a pass.
fn attestation_signature_valid(att: &PackedAttestation, client_data_hash: &[u8]) -> bool {
    match (&att.auth_data, &att.sig) {
        (Some(auth_data), Some(sig)) => {
            solo1::crypto::verify_attestation_signature(&att.cert_der, auth_data, client_data_hash, sig).is_ok()
        }
        _ => false,
    }
}

/// Turn the verification result into the command's exit status.
///
/// An invalid signature or an unknown certificate fingerprint is an error, so
/// that scripts such as `solo key verify && next` do not trust a fake key.
/// Developer devices only warn, as before.
fn verification_outcome(signature_valid: bool, result: &solo1::crypto::AttestationResult) -> Result<()> {
    use solo1::crypto::AttestationResult;
    if !signature_valid {
        return Err(SoloError::CryptoError("attestation signature is invalid".into()));
    }
    match result {
        AttestationResult::Unknown => Err(SoloError::CryptoError(
            "attestation certificate fingerprint is not recognised".into(),
        )),
        AttestationResult::GenuineConsumer(_) | AttestationResult::DeveloperDevice(_) => Ok(()),
    }
}

/// Verify key authenticity via attestation certificate and signature.
///
/// Sends a CTAP2 makeCredential (0x01) request via `CTAPHID_CBOR`, extracts the
/// DER-encoded attestation certificate from `attStmt.x5c[0]`, SHA-256 fingerprints
/// it, and compares against known fingerprints in crypto.rs.
///
/// The certificate fingerprint alone is not sufficient: a counterfeit device
/// can replay a copied genuine certificate.  The packed attestation signature
/// (`attStmt.sig` over `authData || clientDataHash`, `WebAuthn` §8.2) is
/// therefore verified against the certificate's public key, proving the
/// device actually possesses the attestation private key.  If the signature
/// is missing or invalid, the device is reported as failed regardless of the
/// fingerprint.
///
/// The full report is printed first. Then an invalid signature or an unknown
/// fingerprint is returned as an error, so the process exits non-zero.
///
/// # Errors
/// Returns an error if acquiring a PIN token fails, if the makeCredential
/// request fails, if the attestation cannot be extracted from the response
/// (missing attStmt or x5c certificate, or an unsupported attestation
/// algorithm), or if the signature is invalid or the fingerprint is unknown.
pub fn cmd_verify(hid: &impl HidDevice, json: bool, mut out: impl std::io::Write) -> Result<()> {
    use solo1::crypto::AttestationResult;
    use solo1::crypto::{check_attestation_fingerprint, check_cert_validity, sha256_hex};

    // clientDataHash is a fixed 32-byte value. Solo does not check it for attestation.
    let client_data_hash: Vec<u8> = Sha256::digest(b"solokeys_verify_test").to_vec();

    // If a PIN is set, get a PIN token and compute pinUvAuthParam.
    let pin_uv_auth = ctap2::maybe_pin_uv_auth(hid, &client_data_hash, crate::commands::key::common::prompt_pin)?;

    crate::errln!("Please press the button on your Solo key");

    // makeCredential for rp "solokeys.com" and user "verify": certificate, authData and signature.
    let att = make_credential_attestation(hid, "solokeys.com", "verify", &client_data_hash, pin_uv_auth)?;
    let cert_der = &att.cert_der;

    // Verify the packed attestation signature (authData || clientDataHash)
    // with the certificate's public key. Without this check, a counterfeit
    // device that replays a copied genuine certificate would pass.
    let signature_valid = attestation_signature_valid(&att, &client_data_hash);

    let fingerprint = sha256_hex(cert_der);

    let result = check_attestation_fingerprint(cert_der);

    // Check the certificate dates separately. An expired certificate on a
    // genuine device is still useful information. We warn and do not fail,
    // because the fingerprint match is the main authentication signal.
    let cert_expired = check_cert_validity(cert_der).is_err();
    let outcome = verification_outcome(signature_valid, &result);

    if json {
        use crate::output::{VerifyOutput, write_json};
        let (device_type, device_name) = if signature_valid {
            match &result {
                AttestationResult::GenuineConsumer(n) => ("genuine", Some(n.to_string())),
                AttestationResult::DeveloperDevice(n) => ("developer", Some(n.to_string())),
                AttestationResult::Unknown => ("unknown", None),
            }
        } else {
            // The fingerprint result is meaningless without a valid signature:
            // the certificate may simply have been copied from a genuine key.
            ("invalid", None)
        };
        write_json(
            &mut out,
            &VerifyOutput {
                device_type: device_type.to_string(),
                device_name,
                fingerprint,
                cert_expired,
                signature_valid,
            },
        )?;
        return outcome;
    }

    outln!(out, "Attestation certificate SHA-256: {fingerprint}");
    if cert_expired {
        outln!(
            out,
            "WARNING: Attestation certificate has expired. \
             The device may still be genuine but the certificate is no longer valid."
        );
    }
    if !signature_valid {
        outln!(
            out,
            "FAILED: Attestation signature is invalid. The device did not prove \
             possession of the attestation key matching its certificate; \
             it may be counterfeit."
        );
        return outcome;
    }
    match result {
        AttestationResult::GenuineConsumer(name) => {
            outln!(out, "OK: Genuine SoloKeys device: {name}");
        }
        AttestationResult::DeveloperDevice(name) => {
            outln!(
                out,
                "WARNING: Developer/non-production device: {name}. Not a genuine consumer key."
            );
        }
        AttestationResult::Unknown => {
            outln!(
                out,
                "FAILED: Could not verify device authenticity. Certificate fingerprint not recognised."
            );
        }
    }

    outcome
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
    use ctap2::cbor::{cbor_bytes, cbor_int, cbor_text, int_map};
    use ctaphid::mock::MockDevice;

    /// Build a raw makeCredential response: status 0x00 + CBOR map with
    /// fmt (0x01), authData (0x02), and attStmt (0x03).
    ///
    /// `auth_data`, `alg`, `sig` are optional so tests can omit fields.
    fn build_make_credential_response(
        auth_data: Option<&[u8]>,
        alg: Option<i64>,
        sig: Option<&[u8]>,
        cert_der: Option<&[u8]>,
    ) -> Vec<u8> {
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

        let mut out = vec![0x00u8]; // CTAP2 success status
        ciborium::ser::into_writer(&int_map(entries), &mut out).unwrap();
        out
    }

    /// Generate a self-signed P-256 cert and a valid attestation signature
    /// over `auth_data || client_data_hash` with the certified key.
    ///
    /// Returns `(cert_der, auth_data, sig_der)`.
    fn make_signed_attestation(client_data_hash: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        make_signed_attestation_with(client_data_hash, &rcgen::CertificateParams::default())
    }

    fn make_signed_attestation_with(
        client_data_hash: &[u8],
        params: &rcgen::CertificateParams,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
        use p256::pkcs8::DecodePrivateKey;
        use rcgen::KeyPair;

        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key gen failed");
        let cert = params.self_signed(&key_pair).expect("self_signed failed");
        let signing_key = SigningKey::from_pkcs8_pem(&key_pair.serialize_pem()).expect("key load failed");

        let auth_data: Vec<u8> = (0u8..37).collect();
        let mut message = auth_data.clone();
        message.extend_from_slice(client_data_hash);
        let sig: DerSignature = signing_key.sign(&message);

        (cert.der().to_vec(), auth_data, sig.as_bytes().to_vec())
    }

    /// The fixed clientDataHash `cmd_verify` uses.
    fn verify_client_data_hash() -> Vec<u8> {
        Sha256::digest(b"solokeys_verify_test").to_vec()
    }

    // ── attestation_signature_valid ──────────────────────────────────────

    #[test]
    fn signature_valid_accepts_genuine_attestation() {
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, sig) = make_signed_attestation(&hash);
        let att = PackedAttestation {
            cert_der,
            auth_data: Some(auth_data),
            sig: Some(sig),
        };
        assert!(attestation_signature_valid(&att, &hash));
    }

    #[test]
    fn signature_valid_rejects_tampered_sig() {
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, mut sig) = make_signed_attestation(&hash);
        *sig.last_mut().unwrap() ^= 0x01;
        let att = PackedAttestation {
            cert_der,
            auth_data: Some(auth_data),
            sig: Some(sig),
        };
        assert!(!attestation_signature_valid(&att, &hash));
    }

    #[test]
    fn signature_valid_rejects_replayed_cert() {
        // Counterfeit scenario: genuine cert, but the signature was made by a
        // different (attacker) key because the attacker lacks the genuine
        // attestation private key.
        let hash = verify_client_data_hash();
        let (genuine_cert, _, _) = make_signed_attestation(&hash);
        let (_, auth_data, attacker_sig) = make_signed_attestation(&hash);
        let att = PackedAttestation {
            cert_der: genuine_cert,
            auth_data: Some(auth_data),
            sig: Some(attacker_sig),
        };
        assert!(!attestation_signature_valid(&att, &hash));
    }

    #[test]
    fn signature_valid_rejects_missing_sig() {
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, _) = make_signed_attestation(&hash);
        let att = PackedAttestation {
            cert_der,
            auth_data: Some(auth_data),
            sig: None,
        };
        assert!(!attestation_signature_valid(&att, &hash));
    }

    #[test]
    fn signature_valid_rejects_missing_auth_data() {
        let hash = verify_client_data_hash();
        let (cert_der, _, sig) = make_signed_attestation(&hash);
        let att = PackedAttestation {
            cert_der,
            auth_data: None,
            sig: Some(sig),
        };
        assert!(!attestation_signature_valid(&att, &hash));
    }

    // ── cmd_verify end-to-end with MockDevice ────────────────────────────

    /// getInfo response: status 0x00 + empty CBOR map (no clientPin option,
    /// so `cmd_verify` skips the PIN flow).
    fn get_info_response() -> Vec<u8> {
        vec![0x00, 0xA0]
    }

    #[test]
    fn cmd_verify_errors_on_unknown_fingerprint() {
        // Valid signature, but the self-signed test certificate is not a known
        // SoloKeys certificate.
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, sig) = make_signed_attestation(&hash);
        let mc_resp = build_make_credential_response(Some(&auth_data), Some(-7), Some(&sig), Some(&cert_der));
        for json in [true, false] {
            let device = MockDevice::new(vec![Ok(get_info_response()), Ok(mc_resp.clone())]);
            assert!(cmd_verify(&device, json, std::io::sink()).is_err());
        }
    }

    #[test]
    fn verification_outcome_ok_for_known_devices() {
        use solo1::crypto::AttestationResult;
        // A known certificate cannot be forged in a test, so check the
        // decision directly.
        assert!(verification_outcome(true, &AttestationResult::GenuineConsumer("Solo 1")).is_ok());
        assert!(verification_outcome(true, &AttestationResult::DeveloperDevice("Solo Hacker")).is_ok());
        assert!(verification_outcome(true, &AttestationResult::Unknown).is_err());
        assert!(verification_outcome(false, &AttestationResult::GenuineConsumer("Solo 1")).is_err());
    }

    #[test]
    fn cmd_verify_errors_on_invalid_signature() {
        // Tampered signature: the command prints the FAILED report, then errors.
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, mut sig) = make_signed_attestation(&hash);
        *sig.last_mut().unwrap() ^= 0x01;
        let mc_resp = build_make_credential_response(Some(&auth_data), Some(-7), Some(&sig), Some(&cert_der));
        for json in [true, false] {
            let device = MockDevice::new(vec![Ok(get_info_response()), Ok(mc_resp.clone())]);
            assert!(cmd_verify(&device, json, std::io::sink()).is_err());
        }
    }

    #[test]
    fn cmd_verify_errors_on_unsupported_alg() {
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, sig) = make_signed_attestation(&hash);
        let mc_resp = build_make_credential_response(
            Some(&auth_data),
            Some(-8), // EdDSA, unsupported
            Some(&sig),
            Some(&cert_der),
        );
        let device = MockDevice::new(vec![Ok(get_info_response()), Ok(mc_resp)]);
        let err = cmd_verify(&device, true, std::io::sink()).unwrap_err();
        assert!(
            matches!(&err, SoloError::MalformedResponse(m) if m.contains("-8")),
            "unexpected error: {err}"
        );
    }

    /// Runs `cmd_verify` on a signed response and returns (result, stdout).
    fn verify_output(json: bool, tamper_sig: bool) -> (Result<()>, String) {
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, mut sig) = make_signed_attestation(&hash);
        if tamper_sig {
            *sig.last_mut().unwrap() ^= 0x01;
        }
        let mc_resp = build_make_credential_response(Some(&auth_data), Some(-7), Some(&sig), Some(&cert_der));
        let device = MockDevice::new(vec![Ok(get_info_response()), Ok(mc_resp)]);
        let mut out = Vec::new();
        let r = cmd_verify(&device, json, &mut out);
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn cmd_verify_text_for_unknown_fingerprint() {
        let (r, out) = verify_output(false, false);
        assert!(r.is_err());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        assert!(lines[0].starts_with("Attestation certificate SHA-256: "));
        assert_eq!(
            lines[1],
            "FAILED: Could not verify device authenticity. Certificate fingerprint not recognised."
        );
    }

    #[test]
    fn cmd_verify_text_for_invalid_signature() {
        let (r, out) = verify_output(false, true);
        assert!(r.is_err());
        assert!(
            out.lines()
                .nth(1)
                .unwrap()
                .starts_with("FAILED: Attestation signature is invalid.")
        );
        assert_eq!(out.lines().count(), 2, "{out}");
    }

    #[test]
    fn cmd_verify_json_fields() {
        let (r, out) = verify_output(true, false);
        assert!(r.is_err());
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["device_type"], "unknown");
        assert_eq!(v["signature_valid"], true);
        assert_eq!(v["cert_expired"], false);
        assert!(v["fingerprint"].is_string());
        assert!(v.get("spki_fingerprint").is_none());
        assert!(v.get("device_name").is_none_or(serde_json::Value::is_null));

        let (_, out) = verify_output(true, true);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["device_type"], "invalid");
        assert_eq!(v["signature_valid"], false);
    }

    #[test]
    fn cmd_verify_text_warns_about_an_expired_certificate() {
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let hash = verify_client_data_hash();
        let (cert_der, auth_data, sig) = make_signed_attestation_with(&hash, &params);
        let mc_resp = build_make_credential_response(Some(&auth_data), Some(-7), Some(&sig), Some(&cert_der));
        let device = MockDevice::new(vec![Ok(get_info_response()), Ok(mc_resp)]);
        let mut out = Vec::new();
        assert!(cmd_verify(&device, false, &mut out).is_err());
        let out = String::from_utf8(out).unwrap();
        assert_eq!(
            out.lines().nth(1),
            Some(
                "WARNING: Attestation certificate has expired. The device may still be genuine but the certificate is no longer valid."
            ),
            "{out}"
        );

        // JSON: the same fact is the cert_expired field.
        let device = MockDevice::new(vec![
            Ok(get_info_response()),
            Ok(build_make_credential_response(
                Some(&auth_data),
                Some(-7),
                Some(&sig),
                Some(&cert_der),
            )),
        ]);
        let mut out = Vec::new();
        assert!(cmd_verify(&device, true, &mut out).is_err());
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["cert_expired"], true);
    }
}
