//! Cryptographic utilities: key generation, signing, verification, and
//! attestation fingerprint checking.

use std::path::Path;

use p256::{
    SecretKey,
    ecdsa::{SigningKey, VerifyingKey},
    elliptic_curve::Generate,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use zeroize::Zeroizing;

use crate::error::{Error, Result, io_with_path};

/// Known attestation certificate fingerprints (SHA-256 of the DER cert bytes).
/// These are the same fingerprints that the `verify` command in the Python
/// reference (key.py) checks.
pub const SOLO_V3_FINGERPRINT: &str = "72d5833126acfce9a8e8266018e6414934c8be4ab8685f91b0992113bbd43295";
pub const SOLO_HACKER_FINGERPRINT: &str = "d06d6ccbda7de56a1627c2a7899c35a2a316c851b36ad8ed7ed78479bb787ef7";
pub const SOLO_EMULATION_FINGERPRINT: &str = "0592e1b2ba8e610d629a9bc015197e4adadc3136e0a0a176d9b57d17a6b80b38";
pub const SOLO_TAP_FINGERPRINT: &str = "b36b03211164db1d60413ec0f8d827e0eec204be29065300940ed9c59b90533f";
pub const SOMU_FINGERPRINT: &str = "8dde12db98e87c90c9d6231a9cd8fe3f54df82b73d732e8e72ec9f98f8b5c6c1";
pub const SOLO_FINGERPRINT: &str = "327585e49e496cffdebc4b280608183134e7cbf4c01670679476291cd9b98104";

/// Known attestation fingerprints and what [`check_attestation_fingerprint`]
/// returns for each one. This is the only list; add new fingerprints here.
pub const KNOWN_FINGERPRINTS: &[(&str, AttestationResult)] = &[
    (SOLO_V3_FINGERPRINT, AttestationResult::GenuineConsumer("Solo v3")),
    (SOLO_TAP_FINGERPRINT, AttestationResult::GenuineConsumer("Solo Tap")),
    (SOMU_FINGERPRINT, AttestationResult::GenuineConsumer("Solo Mu")),
    (SOLO_FINGERPRINT, AttestationResult::GenuineConsumer("Solo 1")),
    (
        SOLO_HACKER_FINGERPRINT,
        AttestationResult::DeveloperDevice("Solo Hacker"),
    ),
    (
        SOLO_EMULATION_FINGERPRINT,
        AttestationResult::DeveloperDevice("Solo Emulation"),
    ),
];

/// Generate a new ECDSA P-256 key pair.
/// Returns (`private_key_pem`, `public_key_pem`). The private key text is wiped
/// from memory when it is dropped.
///
/// # Errors
/// Returns [`Error::Crypto`] if the generated private or public key
/// cannot be PEM-encoded.
pub fn generate_keypair() -> Result<(Zeroizing<String>, String)> {
    let signing_key = SigningKey::generate_from_rng(&mut rand::rng());
    let secret_key = SecretKey::from(*signing_key.as_nonzero_scalar());
    let private_pem = secret_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| Error::Crypto(format!("PEM encode error: {e}")))?;
    let verifying_key = VerifyingKey::from(&signing_key);
    let public_pem = verifying_key
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| Error::Crypto(format!("Public key PEM encode error: {e}")))?;
    Ok((private_pem, public_pem))
}

/// Load a signing key from a PEM file path. Once read, the PEM text is held in
/// memory that is wiped on drop (best effort).
///
/// # Errors
/// Returns an error if the file cannot be read, or its contents are not a valid
/// PKCS#8 PEM-encoded P-256 signing key.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let pem = Zeroizing::new(std::fs::read_to_string(path).map_err(io_with_path(path))?);
    SigningKey::from_pkcs8_pem(&pem).map_err(|e| Error::Crypto(format!("Failed to load key: {e}")))
}

/// Sign the firmware bytes with the given key.
///
/// The firmware is hashed once with SHA-256 and that digest is signed. This is
/// what the Solo 1 bootloader checks. Returns the raw 64-byte `r || s`
/// signature, not DER.
///
/// # Errors
/// Returns an error if the signing operation fails.
pub fn sign_firmware(key: &SigningKey, firmware_bytes: &[u8]) -> Result<Vec<u8>> {
    use p256::ecdsa::Signature;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let hash = Sha256::digest(firmware_bytes);
    let sig: Signature = key
        .sign_prehash(&hash)
        .map_err(|e| Error::Crypto(format!("Failed to sign firmware: {e}")))?;
    Ok(sig.to_bytes().to_vec())
}

/// Compute SHA-256 of the given bytes, returning hex string.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let hash = Sha256::digest(data);
    hex::encode(hash)
}

/// Compute SHA-256 of a file.
///
/// # Errors
/// Returns an error if the file cannot be read.
pub fn sha256_file(path: &Path) -> Result<Vec<u8>> {
    let data = std::fs::read(path).map_err(io_with_path(path))?;
    Ok(Sha256::digest(&data).to_vec())
}

/// The result of checking an attestation certificate fingerprint.
///
/// Variants carry the device name as a `&'static str`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationResult {
    /// The certificate fingerprint matched a known genuine consumer device.
    GenuineConsumer(&'static str),
    /// The certificate fingerprint matched a developer or non-production device.
    /// These devices are real `SoloKeys` builds but are not genuine consumer hardware.
    /// This variant is included for developer convenience and does **not** indicate
    /// that the device is a genuine end-user product.
    DeveloperDevice(&'static str),
    /// The certificate fingerprint did not match any known fingerprint.
    Unknown,
}

/// Check whether a DER-encoded attestation certificate matches a known `SoloKeys` fingerprint.
///
/// ## What this check does
///
/// Computes `SHA-256(cert_der)` and compares it against a hardcoded list of
/// known-good fingerprints.  If a match is found the function returns the
/// device category (`GenuineConsumer` or `DeveloperDevice`) together with the
/// device name string.  If no match is found it returns `Unknown`.
///
/// ## What this check does NOT prove
///
/// - **No certificate chain validation.** The attestation certificate is not
///   verified against a trusted root CA. In `WebAuthn` §7.1 "Registering a New Credential", step 21, a relying
///   party checks that the trust path chains up to an acceptable root (see also §6.5.3 "Attestation Types").
/// - **No validity date check.** An expired attestation certificate will still
///   match if its full DER bytes are identical to the known fingerprint.
/// - **No revocation check.** There is no CRL or OCSP query.
/// - **Fingerprints cover the full certificate DER, not just the public key.**
///   Any change to the certificate — e.g., updated validity dates or extensions —
///   will cause a mismatch even for a device with a genuine `SoloKeys` attestation
///   key.  Newer firmware builds may produce certificates whose fingerprints are
///   not yet listed here.
///
/// ## Developer device fingerprints
///
/// `SOLO_HACKER_FINGERPRINT` and `SOLO_EMULATION_FINGERPRINT` match developer /
/// non-production builds.  They are included here for developer convenience but
/// are returned as `DeveloperDevice`, not `GenuineConsumer`.  A
/// `DeveloperDevice` result does **not** indicate genuine consumer hardware.
#[must_use]
pub fn check_attestation_fingerprint(cert_der: &[u8]) -> AttestationResult {
    let fp = sha256_hex(cert_der);
    KNOWN_FINGERPRINTS
        .iter()
        .find(|(known, _)| *known == fp)
        .map_or(AttestationResult::Unknown, |(_, result)| *result)
}

// ---------------------------------------------------------------------------
// SPKI fingerprint constants
// ---------------------------------------------------------------------------
//
// An SPKI fingerprint is `sha256_hex` of the DER bytes of the certificate's
// `SubjectPublicKeyInfo` (see `extract_spki_fingerprint`). A value is added
// here only when it is known. Nothing in the workspace uses these values yet:
// `check_attestation_fingerprint` compares the full-DER fingerprint.
//
// See docs/reviews/20260414_001/0003-attestation_chain_validation.md (TODO(0003)).

/// Solo 1: SPKI fingerprint of the certificate `SOLO_ATTESTATION_CERT` in
/// `firmware.rs`.
///
/// A test computes it from that certificate. It is the same value as
/// the Solo Tap and Somu values. The older Solo <= v3.0.0 certificate
/// (`SOLO_V3_ATTESTATION_CERT`) has the same key, so it has the same value.
pub const SOLO_SPKI_FINGERPRINT: &str = "6b50560fef4c768b6e9a7a7749415a7c01d39842be3e4f7b8e859ba2a4be7049";

/// Solo Tap: SPKI fingerprint.
///
/// Solo Tap and Somu certificates are made at run time from the Solo 1
/// certificate (`SOLO_ATTESTATION_CERT`) by changing a few bytes, and the key is
/// not changed. A test builds the Solo Tap certificate this way, checks its
/// full-DER fingerprint against `SOLO_TAP_FINGERPRINT`, and computes this value
/// from it. It is the same value as `SOLO_SPKI_FINGERPRINT`.
pub const SOLO_TAP_SPKI_FINGERPRINT: &str = "6b50560fef4c768b6e9a7a7749415a7c01d39842be3e4f7b8e859ba2a4be7049";

/// Solo Hacker: SPKI fingerprint of the default certificate
/// `HACKER_ATTESTATION_CERT` in `firmware.rs`.
///
/// A test computes it from that certificate. A hacker build with its own `--attestation-cert` has a
/// different value.
pub const SOLO_HACKER_SPKI_FINGERPRINT: &str = "ac2fb933d680b1f427be5f197856c0ef827b8987d3b5d9546d8030ad8b8e8ac5";

/// Solo Mu (Somu): SPKI fingerprint.
///
/// A test builds the Somu certificate from `SOLO_ATTESTATION_CERT` (see
/// `SOLO_TAP_SPKI_FINGERPRINT`) and computes this value from it. It is the same
/// value as `SOLO_SPKI_FINGERPRINT`.
pub const SOMU_SPKI_FINGERPRINT: &str = "6b50560fef4c768b6e9a7a7749415a7c01d39842be3e4f7b8e859ba2a4be7049";

/// Emulation/simulation: SPKI fingerprint of the certificate
/// `EMULATION_ATTESTATION_CERT` in `firmware.rs`.
///
/// A test computes it from that certificate.
pub const SOLO_EMULATION_SPKI_FINGERPRINT: &str = "fb1031253281d4838235bc33599913ccb2bb6afb5b280bf947c804fdc5e2786d";

// ---------------------------------------------------------------------------
// New certificate utility functions
// ---------------------------------------------------------------------------

/// Extract the SHA-256 fingerprint of the Subject Public Key Info (SPKI)
/// from a DER-encoded X.509 certificate.
///
/// Unlike `sha256_hex(cert_der)` (which fingerprints the entire certificate),
/// this function fingerprints only the `SubjectPublicKeyInfo` structure inside
/// the `TBSCertificate`.  Two certificates for the same attestation key but with
/// different validity dates or extensions will produce the **same** SPKI
/// fingerprint and **different** full-DER fingerprints.
///
/// This is the building block for future SPKI pinning (see TODO(0003) above).
///
/// # Errors
/// Returns [`Error::Crypto`] if `cert_der` is not a parseable X.509
/// certificate, or its `SubjectPublicKeyInfo` cannot be re-encoded to DER.
pub fn extract_spki_fingerprint(cert_der: &[u8]) -> Result<String> {
    let cert = Certificate::from_der(cert_der).map_err(|e| Error::Crypto(format!("Certificate parse error: {e}")))?;
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| Error::Crypto(format!("SPKI encode error: {e}")))?;
    Ok(sha256_hex(&spki_der))
}

/// Check whether the current system time falls within the certificate's
/// `notBefore`..=`notAfter` validity window.
///
/// Returns `Ok(())` if the certificate is valid now.
/// Returns `Err(Error::Crypto(...))` if:
/// - The certificate has expired (now > notAfter).
/// - The certificate is not yet valid (now < notBefore).
/// - The certificate cannot be parsed.
///
/// This check uses the local system clock. It does not ask any time service.
/// If the host clock is wrong, the result can be wrong.
///
/// # Errors
/// Returns [`Error::Crypto`] if the certificate cannot be parsed, has
/// expired (now > `notAfter`), or is not yet valid (now < `notBefore`).
pub fn check_cert_validity(cert_der: &[u8]) -> Result<()> {
    let cert = Certificate::from_der(cert_der).map_err(|e| Error::Crypto(format!("Certificate parse error: {e}")))?;

    let validity = cert.tbs_certificate().validity();
    let now = std::time::SystemTime::now();
    let not_before = validity.not_before.to_system_time();
    let not_after = validity.not_after.to_system_time();

    if now < not_before {
        return Err(Error::Crypto(format!(
            "Certificate is not yet valid (notBefore: {})",
            validity.not_before
        )));
    }
    if now > not_after {
        return Err(Error::Crypto(format!(
            "Certificate has expired (notAfter: {})",
            validity.not_after
        )));
    }
    Ok(())
}

/// Verify a packed-attestation ECDSA signature (`WebAuthn` §8.2, ES256 only).
///
/// Checks that `sig_der` is a valid DER-encoded ECDSA P-256 signature, made by
/// the key certified in `cert_der`, over the message
/// `auth_data || client_data_hash` (SHA-256 hashed, per ES256).
///
/// This is the proof-of-possession step that a bare certificate fingerprint
/// comparison cannot provide: a counterfeit device can replay a copied genuine
/// certificate, but it cannot produce a valid signature without the private
/// attestation key.
///
/// Returns `Ok(())` only if the signature verifies.  Any parse failure
/// (certificate, public key, or signature DER) or signature mismatch returns
/// `Err(Error::Crypto(...))`.
///
/// # Errors
/// Returns [`Error::Crypto`] if the certificate, its public key, or the
/// signature DER cannot be parsed, the message length overflows, or the
/// signature does not verify.
pub fn verify_attestation_signature(
    cert_der: &[u8],
    auth_data: &[u8],
    client_data_hash: &[u8],
    sig_der: &[u8],
) -> Result<()> {
    use p256::ecdsa::{DerSignature, signature::Verifier};

    let cert = Certificate::from_der(cert_der).map_err(|e| Error::Crypto(format!("Certificate parse error: {e}")))?;
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| Error::Crypto(format!("SPKI encode error: {e}")))?;
    let verifying_key = VerifyingKey::from_public_key_der(&spki_der)
        .map_err(|e| Error::Crypto(format!("Attestation public key is not ECDSA P-256: {e}")))?;

    let sig = DerSignature::try_from(sig_der).map_err(|e| Error::Crypto(format!("Malformed DER signature: {e}")))?;

    let capacity = auth_data
        .len()
        .checked_add(client_data_hash.len())
        .ok_or_else(|| Error::Crypto("Attestation message length overflow".into()))?;
    let mut message = Vec::with_capacity(capacity);
    message.extend_from_slice(auth_data);
    message.extend_from_slice(client_data_hash);

    verifying_key
        .verify(&message, &sig)
        .map_err(|_| Error::Crypto("Attestation signature verification failed".into()))
}

/// Websafe base64 encoding (RFC 4648 URL-safe, no padding).
#[must_use]
pub fn websafe_b64_encode(data: &[u8]) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(data)
}

/// Websafe base64 decoding. Input with or without `=` padding is accepted.
/// Padding that is too long or in the wrong place is refused.
///
/// # Errors
/// Returns [`Error::Firmware`] if `s` is not valid websafe base64
/// (RFC 4648 URL-safe).
pub fn websafe_b64_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD_INDIFFERENT;
    URL_SAFE_NO_PAD_INDIFFERENT
        .decode(s)
        .map_err(|e| Error::Firmware(format!("Base64 decode error: {e}")))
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

    #[test]
    fn load_signing_key_reads_generated_key() {
        let (priv_pem, _) = generate_keypair().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.pem");
        std::fs::write(&path, priv_pem.as_bytes()).unwrap();
        let loaded = load_signing_key(&path).unwrap();
        let expected = SigningKey::from_pkcs8_pem(&priv_pem).unwrap();
        assert_eq!(loaded.to_bytes(), expected.to_bytes());
    }

    #[test]
    fn load_signing_key_rejects_bad_pem_and_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.pem");
        std::fs::write(&bad, "not a pem").unwrap();
        assert!(matches!(load_signing_key(&bad), Err(Error::Crypto(_))));
        let missing = dir.path().join("missing.pem");
        let Err(Error::Io(e)) = load_signing_key(&missing) else {
            panic!("expected Error::Io")
        };
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(e.to_string().starts_with(&format!("{}: ", missing.display())), "{e}");
    }

    #[test]
    fn test_websafe_b64_roundtrip() {
        let data = b"Hello, SoloKey! \x00\x01\x02\xff";
        let encoded = websafe_b64_encode(data);
        // Should not contain + or / or =
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains('='));
        let decoded = websafe_b64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_websafe_b64_known() {
        // "Man" in standard base64 is "TWFu"; URL-safe no pad is same
        let encoded = websafe_b64_encode(b"Man");
        assert_eq!(encoded, "TWFu");
        let decoded = websafe_b64_decode("TWFu").unwrap();
        assert_eq!(decoded, b"Man");
    }

    #[test]
    fn test_websafe_b64_with_special_chars() {
        // bytes that would produce + and / in standard base64
        // 0xFB 0xFF -> standard "+/" equivalent area
        let data = vec![0xfb, 0xff, 0xfe];
        let encoded = websafe_b64_encode(&data);
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        let decoded = websafe_b64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_websafe_b64_padded_and_unpadded_agree() {
        // "Ma" needs one `=`, "M" needs two.
        assert_eq!(websafe_b64_decode("TWE").unwrap(), b"Ma");
        assert_eq!(websafe_b64_decode("TWE=").unwrap(), b"Ma");
        assert_eq!(websafe_b64_decode("TQ").unwrap(), b"M");
        assert_eq!(websafe_b64_decode("TQ==").unwrap(), b"M");
    }

    #[test]
    fn test_websafe_b64_bad_padding_refused() {
        // Too few `=` for the length is accepted (indifferent), but too many,
        // `=` in the middle, and `=` after a full group are refused.
        assert!(websafe_b64_decode("TWE==").is_err());
        assert!(websafe_b64_decode("TWFu=").is_err());
        assert!(websafe_b64_decode("TQ=A").is_err());
        assert!(websafe_b64_decode("T===").is_err());
        assert!(websafe_b64_decode("=").is_err());
        // Non-zero trailing bits.
        assert!(websafe_b64_decode("TR").is_err());
        assert!(websafe_b64_decode("TR==").is_err());
    }

    #[test]
    fn test_websafe_b64_one_pad_where_two_needed() {
        assert_eq!(websafe_b64_decode("TQ=").unwrap(), b"M");
    }

    #[test]
    fn test_generate_keypair() {
        let (priv_pem, pub_pem) = generate_keypair().unwrap();
        assert!(priv_pem.contains("PRIVATE KEY"));
        assert!(pub_pem.contains("PUBLIC KEY"));
    }

    #[test]
    fn test_sign_and_verify_firmware() {
        use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
        let signing_key = SigningKey::generate_from_rng(&mut rand::rng());
        let firmware = b"fake firmware data for testing";
        let sig_raw = sign_firmware(&signing_key, firmware).unwrap();
        // Raw r || s, as the bootloader expects (not DER).
        assert_eq!(sig_raw.len(), 64);

        // The signature is over one SHA-256 digest of the firmware.
        let vk = VerifyingKey::from(&signing_key);
        let hash = Sha256::digest(firmware);
        let sig = Signature::try_from(sig_raw.as_slice()).unwrap();
        assert!(vk.verify_prehash(&hash, &sig).is_ok());
    }

    #[test]
    fn test_sha256_hex() {
        // SHA-256 of empty string
        let result = sha256_hex(b"");
        assert_eq!(
            result,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_attestation_fingerprint_no_match() {
        let data = b"not a real certificate";
        let result = check_attestation_fingerprint(data);
        assert_eq!(result, AttestationResult::Unknown);
    }

    #[test]
    fn test_attestation_fingerprint_constants_valid_hex() {
        assert_eq!(KNOWN_FINGERPRINTS.len(), 6);
        for (fp, _) in KNOWN_FINGERPRINTS {
            assert_eq!(fp.len(), 64, "fingerprint should be 64 digits: {fp}");
            assert!(
                fp.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "fingerprint should be lower-case hex: {fp}"
            );
        }
    }

    #[test]
    fn test_attestation_fingerprint_match() {
        let lookup = |fp: &str| KNOWN_FINGERPRINTS.iter().find(|(k, _)| *k == fp).map(|(_, r)| *r);
        assert_eq!(
            lookup(SOLO_V3_FINGERPRINT),
            Some(AttestationResult::GenuineConsumer("Solo v3"))
        );
        assert_eq!(
            lookup(SOLO_TAP_FINGERPRINT),
            Some(AttestationResult::GenuineConsumer("Solo Tap"))
        );
        assert_eq!(
            lookup(SOMU_FINGERPRINT),
            Some(AttestationResult::GenuineConsumer("Solo Mu"))
        );
        assert_eq!(
            lookup(SOLO_FINGERPRINT),
            Some(AttestationResult::GenuineConsumer("Solo 1"))
        );
        assert_eq!(
            lookup(SOLO_HACKER_FINGERPRINT),
            Some(AttestationResult::DeveloperDevice("Solo Hacker"))
        );
        assert_eq!(
            lookup(SOLO_EMULATION_FINGERPRINT),
            Some(AttestationResult::DeveloperDevice("Solo Emulation"))
        );
        // No fingerprint appears twice.
        for (i, (fp, _)) in KNOWN_FINGERPRINTS.iter().enumerate() {
            assert_eq!(KNOWN_FINGERPRINTS.iter().position(|(k, _)| k == fp), Some(i));
        }
    }

    // -----------------------------------------------------------------------
    // Helpers and tests for extract_spki_fingerprint / check_cert_validity
    // -----------------------------------------------------------------------

    /// Generate a self-signed DER certificate with the given validity window,
    /// using a freshly generated key pair.
    ///
    /// Returns `(der_bytes, key_pem)` so callers can reuse the same key.
    #[cfg(test)]
    fn make_test_cert_with_key(not_before: time::OffsetDateTime, not_after: time::OffsetDateTime) -> (Vec<u8>, String) {
        use rcgen::{CertificateParams, KeyPair};

        let key_pair = KeyPair::generate().expect("key gen failed");
        let key_pem = key_pair.serialize_pem();
        let mut params = CertificateParams::default();
        params.not_before = not_before;
        params.not_after = not_after;
        let cert = params.self_signed(&key_pair).expect("self_signed failed");
        (cert.der().to_vec(), key_pem)
    }

    /// Generate a self-signed DER certificate with a given validity window,
    /// reusing a specific PEM-encoded key pair.
    #[cfg(test)]
    fn make_test_cert_from_key(
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
        key_pem: &str,
    ) -> Vec<u8> {
        use rcgen::{CertificateParams, KeyPair};

        let key_pair = KeyPair::from_pem(key_pem).expect("key load failed");
        let mut params = CertificateParams::default();
        params.not_before = not_before;
        params.not_after = not_after;
        let cert = params.self_signed(&key_pair).expect("self_signed failed");
        cert.der().to_vec()
    }

    #[test]
    fn extract_spki_fingerprint_is_stable() {
        // Two certs with the SAME key but DIFFERENT validity windows should
        // have the same SPKI fingerprint but different full-DER fingerprints.
        let now = time::OffsetDateTime::now_utc();
        let past = now - time::Duration::days(365);
        let future = now + time::Duration::days(365);
        let far_future = now + time::Duration::days(730);

        let (der1, key_pem) = make_test_cert_with_key(past, future);
        let der2 = make_test_cert_from_key(past - time::Duration::days(10), far_future, &key_pem);

        let spki_fp1 = extract_spki_fingerprint(&der1).expect("spki extract failed");
        let spki_fp2 = extract_spki_fingerprint(&der2).expect("spki extract failed");

        // Same key → same SPKI fingerprint
        assert_eq!(spki_fp1, spki_fp2, "SPKI fingerprint should be key-stable");

        // Different validity window → different full-DER fingerprint
        let der_fp1 = sha256_hex(&der1);
        let der_fp2 = sha256_hex(&der2);
        assert_ne!(
            der_fp1, der_fp2,
            "Full DER fingerprint should differ between re-issued certs"
        );
    }

    #[test]
    fn check_cert_validity_valid() {
        let now = time::OffsetDateTime::now_utc();
        let (der, _) = make_test_cert_with_key(now - time::Duration::days(1), now + time::Duration::days(365));
        assert!(check_cert_validity(&der).is_ok(), "Currently-valid cert should pass");
    }

    #[test]
    fn check_cert_validity_expired() {
        let now = time::OffsetDateTime::now_utc();
        let (der, _) = make_test_cert_with_key(now - time::Duration::days(730), now - time::Duration::days(365));
        let err = check_cert_validity(&der).expect_err("Expired cert should fail");
        let msg = err.to_string();
        assert!(
            msg.contains("expired") || msg.contains("Expired"),
            "Error should mention expiry, got: {msg}"
        );
    }

    #[test]
    fn check_cert_validity_not_yet_valid() {
        let now = time::OffsetDateTime::now_utc();
        let (der, _) = make_test_cert_with_key(now + time::Duration::days(1), now + time::Duration::days(366));
        let err = check_cert_validity(&der).expect_err("Not-yet-valid cert should fail");
        let msg = err.to_string();
        assert!(
            msg.contains("not yet valid") || msg.contains("Not yet valid"),
            "Error should mention not-yet-valid, got: {msg}"
        );
    }

    #[test]
    fn hacker_spki_fingerprint_matches_hacker_cert() {
        use crate::firmware::HACKER_ATTESTATION_CERT;
        // The cert is the one behind SOLO_HACKER_FINGERPRINT.
        assert_eq!(sha256_hex(HACKER_ATTESTATION_CERT), SOLO_HACKER_FINGERPRINT);
        assert_eq!(
            extract_spki_fingerprint(HACKER_ATTESTATION_CERT).expect("spki extract failed"),
            SOLO_HACKER_SPKI_FINGERPRINT
        );
    }

    #[test]
    fn solo_spki_fingerprint_matches_solo_cert() {
        use crate::firmware::SOLO_ATTESTATION_CERT;
        // The cert is the one behind SOLO_FINGERPRINT.
        assert_eq!(sha256_hex(SOLO_ATTESTATION_CERT), SOLO_FINGERPRINT);
        assert_eq!(
            extract_spki_fingerprint(SOLO_ATTESTATION_CERT).expect("spki extract failed"),
            SOLO_SPKI_FINGERPRINT
        );
    }

    #[test]
    fn solo_v3_spki_fingerprint_matches_solo_v3_cert() {
        use crate::firmware::SOLO_V3_ATTESTATION_CERT;
        // The cert is the one behind SOLO_V3_FINGERPRINT.
        assert_eq!(sha256_hex(SOLO_V3_ATTESTATION_CERT), SOLO_V3_FINGERPRINT);
        // The key is the same as in the newer Solo 1 certificate.
        assert_eq!(
            extract_spki_fingerprint(SOLO_V3_ATTESTATION_CERT).expect("spki extract failed"),
            SOLO_SPKI_FINGERPRINT
        );
    }

    #[test]
    fn emulation_spki_fingerprint_matches_emulation_cert() {
        use crate::firmware::EMULATION_ATTESTATION_CERT;
        // The cert is the one behind SOLO_EMULATION_FINGERPRINT.
        assert_eq!(sha256_hex(EMULATION_ATTESTATION_CERT), SOLO_EMULATION_FINGERPRINT);
        assert_eq!(
            extract_spki_fingerprint(EMULATION_ATTESTATION_CERT).expect("spki extract failed"),
            SOLO_EMULATION_SPKI_FINGERPRINT
        );
    }

    // The firmware makes the Solo Tap and Somu certificates from the Solo 1 one. The
    // function `device_attestation_read_cert_der` in solokeys/solo1,
    // `targets/stm32l432/src/attestation.c` at tag 4.1.5 (lines 114-131), does this when the
    // signature bytes at 0x2c6 match the Solo 1 certificate:
    //   byte 0x2a2 (the first AAGUID byte): 0x89 for Tap, 0x98 for Somu,
    //   20 bytes at 0xac (the end of notBefore and nearly all of notAfter), different for each,
    //   66 bytes at 0x2c5 (the signature), different for each.
    // Tap takes priority: the firmware checks `device_is_nfc()` before `tsc_sensor_exists()`.
    // The public key is not touched.
    const TAP_ID: [u8; 20] = [
        0x34, 0x33, 0x38, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x36, 0x39, 0x31, 0x31, 0x31, 0x38, 0x31, 0x39, 0x32, 0x34,
        0x33, 0x38,
    ];
    const TAP_SIG: [u8; 66] = [
        0x6d, 0x7b, 0x41, 0x2b, 0xff, 0x57, 0xf0, 0x03, 0xbd, 0x5b, 0x39, 0x4a, 0xf7, 0xa9, 0x2d, 0x6d, 0xcb, 0x9e,
        0x2d, 0x88, 0xbf, 0xb3, 0x93, 0xc5, 0x66, 0x3b, 0xd1, 0xbc, 0x34, 0xfa, 0x5c, 0x4c, 0x02, 0x20, 0x59, 0x01,
        0x49, 0x39, 0x1b, 0xb7, 0xa9, 0x1c, 0xed, 0x49, 0x78, 0x4f, 0x92, 0xa9, 0x61, 0x14, 0xa5, 0x6e, 0x96, 0x3f,
        0x29, 0x02, 0x93, 0xe0, 0x5d, 0xe2, 0x75, 0xd0, 0x60, 0xd9, 0x74, 0xc2,
    ];
    const SOMU_ID: [u8; 20] = [
        0x35, 0x30, 0x32, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x36, 0x39, 0x31, 0x31, 0x31, 0x38, 0x31, 0x39, 0x32, 0x35,
        0x30, 0x32,
    ];
    const SOMU_SIG: [u8; 66] = [
        0x4d, 0x08, 0xc8, 0x9d, 0xc4, 0x50, 0x49, 0x70, 0x48, 0x4d, 0xd0, 0x12, 0xd9, 0x7c, 0x62, 0x5e, 0x6b, 0xd3,
        0x84, 0xd5, 0x36, 0x42, 0xfe, 0x86, 0x8e, 0x7a, 0x23, 0x59, 0xa0, 0x20, 0xf0, 0xc5, 0x02, 0x20, 0x5f, 0x70,
        0x93, 0x61, 0x5a, 0xe4, 0x20, 0xcf, 0xb9, 0x8a, 0xf5, 0xdd, 0x87, 0xd0, 0x48, 0x6d, 0x7d, 0x59, 0xef, 0x9e,
        0x0e, 0x11, 0xa3, 0x8e, 0xf7, 0xe3, 0xe2, 0xf5, 0x35, 0x37, 0x99, 0x1a,
    ];

    fn firmware_patched_solo_cert(aaguid_byte: u8, id: &[u8; 20], sig: &[u8; 66]) -> Vec<u8> {
        use crate::firmware::SOLO_ATTESTATION_CERT;
        let mut der = SOLO_ATTESTATION_CERT.to_vec();
        assert_eq!(
            der[0x2c6..0x2c6 + 10],
            [0xea, 0x09, 0x15, 0x6c, 0x86, 0x48, 0x57, 0x2a, 0xa8, 0x8d]
        );
        der[0x2a2] = aaguid_byte;
        der[0xac..0xac + 20].copy_from_slice(id);
        der[0x2c5..0x2c5 + 66].copy_from_slice(sig);
        der
    }

    #[test]
    fn tap_spki_fingerprint_matches_patched_solo_cert() {
        let der = firmware_patched_solo_cert(0x89, &TAP_ID, &TAP_SIG);
        assert_eq!(sha256_hex(&der), SOLO_TAP_FINGERPRINT);
        assert_eq!(
            extract_spki_fingerprint(&der).expect("spki extract failed"),
            SOLO_TAP_SPKI_FINGERPRINT
        );
    }

    #[test]
    fn somu_spki_fingerprint_matches_patched_solo_cert() {
        let der = firmware_patched_solo_cert(0x98, &SOMU_ID, &SOMU_SIG);
        assert_eq!(sha256_hex(&der), SOMU_FINGERPRINT);
        assert_eq!(
            extract_spki_fingerprint(&der).expect("spki extract failed"),
            SOMU_SPKI_FINGERPRINT
        );
    }

    #[test]
    fn spki_fingerprint_differs_from_der_fingerprint() {
        let now = time::OffsetDateTime::now_utc();
        let (der, _) = make_test_cert_with_key(now - time::Duration::days(1), now + time::Duration::days(365));
        let spki_fp = extract_spki_fingerprint(&der).expect("spki extract failed");
        let der_fp = sha256_hex(&der);
        assert_ne!(
            spki_fp, der_fp,
            "SPKI fingerprint must differ from full-DER fingerprint"
        );
    }

    #[test]
    fn extract_spki_fingerprint_rejects_garbage() {
        let result = extract_spki_fingerprint(b"not a certificate at all");
        assert!(result.is_err(), "Garbage input should return Err");
    }

    #[test]
    fn check_cert_validity_rejects_garbage() {
        let result = check_cert_validity(b"not a certificate at all");
        assert!(result.is_err(), "Garbage input should return Err");
    }

    // -----------------------------------------------------------------------
    // verify_attestation_signature tests
    // -----------------------------------------------------------------------

    /// Build a synthetic packed-attestation fixture: a self-signed P-256 cert,
    /// authenticator data, a client data hash, and a valid DER signature over
    /// `auth_data || client_data_hash` made with the certified key.
    ///
    /// Returns `(cert_der, auth_data, client_data_hash, sig_der)`.
    fn make_attestation_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        use p256::ecdsa::{DerSignature, signature::Signer};

        let now = time::OffsetDateTime::now_utc();
        let (cert_der, key_pem) =
            make_test_cert_with_key(now - time::Duration::days(1), now + time::Duration::days(365));
        let signing_key = SigningKey::from_pkcs8_pem(&key_pem).expect("rcgen PEM should load as p256 key");

        let auth_data: Vec<u8> = (0u8..37).collect();
        let client_data_hash = Sha256::digest(b"attestation fixture client data").to_vec();

        let mut message = auth_data.clone();
        message.extend_from_slice(&client_data_hash);
        let sig: DerSignature = signing_key.sign(&message);

        (cert_der, auth_data, client_data_hash, sig.as_bytes().to_vec())
    }

    #[test]
    fn verify_attestation_signature_accepts_valid() {
        let (cert_der, auth_data, client_data_hash, sig_der) = make_attestation_fixture();
        verify_attestation_signature(&cert_der, &auth_data, &client_data_hash, &sig_der)
            .expect("valid attestation signature should verify");
    }

    #[test]
    fn verify_attestation_signature_rejects_tampered_sig() {
        let (cert_der, auth_data, client_data_hash, mut sig_der) = make_attestation_fixture();
        // Flip one bit in the last byte (signature value, not DER structure).
        *sig_der.last_mut().unwrap() ^= 0x01;
        assert!(
            verify_attestation_signature(&cert_der, &auth_data, &client_data_hash, &sig_der).is_err(),
            "tampered signature must be rejected"
        );
    }

    #[test]
    fn verify_attestation_signature_rejects_tampered_auth_data() {
        let (cert_der, mut auth_data, client_data_hash, sig_der) = make_attestation_fixture();
        auth_data[0] ^= 0x01;
        assert!(
            verify_attestation_signature(&cert_der, &auth_data, &client_data_hash, &sig_der).is_err(),
            "tampered authData must be rejected"
        );
    }

    #[test]
    fn verify_attestation_signature_rejects_tampered_client_data_hash() {
        let (cert_der, auth_data, mut client_data_hash, sig_der) = make_attestation_fixture();
        client_data_hash[0] ^= 0x01;
        assert!(
            verify_attestation_signature(&cert_der, &auth_data, &client_data_hash, &sig_der).is_err(),
            "tampered clientDataHash must be rejected"
        );
    }

    #[test]
    fn verify_attestation_signature_rejects_wrong_key_cert() {
        // Signature made with the fixture key, but presented with a cert for a
        // DIFFERENT key — models a counterfeit device replaying a genuine cert.
        let (_, auth_data, client_data_hash, sig_der) = make_attestation_fixture();
        let now = time::OffsetDateTime::now_utc();
        let (other_cert_der, _) =
            make_test_cert_with_key(now - time::Duration::days(1), now + time::Duration::days(365));
        assert!(
            verify_attestation_signature(&other_cert_der, &auth_data, &client_data_hash, &sig_der).is_err(),
            "signature must not verify against a different key's cert"
        );
    }

    #[test]
    fn verify_attestation_signature_rejects_garbage_cert() {
        let (_, auth_data, client_data_hash, sig_der) = make_attestation_fixture();
        assert!(verify_attestation_signature(b"not a certificate", &auth_data, &client_data_hash, &sig_der).is_err());
    }

    #[test]
    fn verify_attestation_signature_rejects_garbage_sig() {
        let (cert_der, auth_data, client_data_hash, _) = make_attestation_fixture();
        assert!(
            verify_attestation_signature(&cert_der, &auth_data, &client_data_hash, b"not a der signature").is_err()
        );
    }
}
