use crate::error::Result;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct MakeCredentialOutput {
    pub credential_id: String, // hex
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
}

#[derive(Serialize)]
pub struct ChallengeResponseOutput {
    pub hmac_output: String, // hex, 32 bytes
}

#[derive(Serialize)]
pub struct CredentialEntry {
    pub rp_id: String,
    pub user_name: String,
    pub credential_id: String, // base64, matching the human display
    /// PEM text. Absent if the key did not send the public key or it could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
}

#[derive(Serialize)]
pub struct CredentialListOutput {
    pub credentials: Vec<CredentialEntry>,
}

#[derive(Serialize)]
pub struct DeviceInfo {
    pub model: String,
    pub path: String,
    pub serial: Option<String>,
    pub product: Option<String>,
    pub manufacturer: Option<String>,
}

#[derive(Serialize)]
pub struct ListOutput {
    pub devices: Vec<DeviceInfo>,
}

#[derive(Serialize)]
pub struct VerifyOutput {
    /// "genuine", "developer", "unknown", or "invalid" (attestation signature
    /// verification failed, so the device may be counterfeit).
    pub device_type: String,
    pub device_name: Option<String>,
    /// SHA-256 of the full certificate DER bytes.
    pub fingerprint: String,
    /// SHA-256 of the `SubjectPublicKeyInfo` (SPKI) only — stable across certificate re-issuance.
    pub spki_fingerprint: String,
    /// Whether the attestation certificate's validity period has expired.
    /// A genuine device may still have an expired cert; expiry is reported as
    /// a warning rather than an authentication failure.
    pub cert_expired: bool,
    /// Whether the packed attestation signature (attStmt.sig over
    /// authData || clientDataHash) verified against the certificate's public
    /// key.  `false` means the device did not prove possession of the
    /// attestation key and the fingerprint result cannot be trusted.
    pub signature_valid: bool,
}

#[derive(Serialize)]
pub struct VersionOutput {
    pub firmware_version: String,
}

/// Output of `solo key version` for a Solo 1. The `mode` field says which variant it is.
#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum Solo1VersionOutput {
    Normal {
        firmware_version: String,
        /// The fourth byte of the answer, when it is 0 or 1. Absent otherwise.
        #[serde(skip_serializing_if = "Option::is_none")]
        locked: Option<bool>,
    },
    Bootloader {
        bootloader_version: String,
    },
}

#[derive(Serialize)]
pub struct CliVersionOutput {
    pub name: String,
    pub version: String,
}

#[derive(Serialize)]
pub struct GenKeyOutput<'a> {
    /// Left out when the private key went to a file (`--output`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<&'a str>,
    pub public_key: &'a str,
    /// The file the private key was written to. Left out without `--output`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key_path: Option<String>,
}

#[derive(Serialize)]
pub struct RngOutput {
    pub bytes: String,
}

#[derive(Serialize)]
pub struct CredentialInfoOutput {
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    pub aaguid: String,
    pub options: std::collections::HashMap<String, bool>,
    pub max_msg_size: Option<u64>,
    pub pin_uv_auth_protocols: Vec<u64>,
    pub max_credential_count_in_list: Option<u64>,
    pub max_credential_id_length: Option<u64>,
    pub remaining_discoverable_credentials: Option<u64>,
}

#[derive(Serialize)]
pub struct PingOutput {
    pub index: u32,
    pub data_len: usize,
    pub duration_ms: f64,
}

/// The result of `key sign-file --json`.
#[derive(Debug, Serialize)]
pub struct SignFileOutput {
    pub file_hash: String,      // hex, SHA-256 of the file
    pub signature: String,      // hex
    pub signature_file: String, // path of the `.sig` file
    pub authdata_file: String,  // path of the `.authdata` file
}

/// The result of `verify-file --json` for a good signature.
///
/// A failed check prints nothing to stdout: the error goes to stderr and the exit code is 1. The exit
/// code is the result, so there is no `valid` field. This differs from `key verify --json`, which
/// prints a report with `signature_valid: false` and then fails. `check_file_signature` stops at the
/// first failed check and returns no facts, so there is no report to print.
#[derive(Debug, Serialize)]
pub struct VerifyFileOutput {
    pub rp_id: String,
    pub user_verified: bool,
    pub sign_count: u32,
}

/// The result of `key probe --json`.
#[derive(Debug, Serialize)]
pub struct ProbeOutput {
    pub hash_type: String, // as sent to the key, for example `Ed25519`
    pub response: String,  // hex, the whole response
    /// Ed25519 only, when the response is longer than 64 bytes: hex of the first 64 bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Ed25519 only, when the response is longer than 64 bytes: hex of the bytes after the signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Serialize `value` to pretty JSON and print to stdout.
///
/// # Errors
/// Returns an error if `value` cannot be serialized to JSON or if writing to stdout fails.
pub fn print_json<T: Serialize>(value: &T) -> Result<()> {
    write_json(&mut std::io::stdout().lock(), value)
}

/// Serialize `value` to pretty JSON and write it to `out`, with a newline.
///
/// # Errors
/// Returns an error if `value` cannot be serialized to JSON, or if writing to
/// `out` fails (`SoloError::Stdout`).
pub fn write_json<T: Serialize>(mut out: impl std::io::Write, value: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(value).map_err(crate::error::SoloError::JsonError)?;
    outln!(out, "{text}");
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

    #[test]
    fn make_credential_output_serializes() {
        let out = MakeCredentialOutput {
            credential_id: "deadbeef".into(),
            public_key_pem: Some("-----BEGIN PUBLIC KEY-----\n".into()),
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["credential_id"], "deadbeef");
        assert_eq!(v["public_key_pem"], "-----BEGIN PUBLIC KEY-----\n");
        // The new field comes after credential_id.
        assert!(json.find("credential_id").unwrap() < json.find("public_key_pem").unwrap());
    }

    #[test]
    fn credential_list_output_serializes() {
        let out = CredentialListOutput {
            credentials: vec![CredentialEntry {
                rp_id: "example.com".into(),
                user_name: "alice".into(),
                credential_id: "abc123==".into(),
                public_key_pem: None,
            }],
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["credentials"][0]["rp_id"], "example.com");
        assert!(v["credentials"][0].get("public_key_pem").is_none());
    }

    #[test]
    fn credential_entry_with_public_key_serializes_last() {
        let e = CredentialEntry {
            rp_id: "example.com".into(),
            user_name: "alice".into(),
            credential_id: "abc123==".into(),
            public_key_pem: Some("PEM\n".into()),
        };
        let json = serde_json::to_string(&e).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["public_key_pem"], "PEM\n");
        assert!(json.find("credential_id").unwrap() < json.find("public_key_pem").unwrap());
    }

    #[test]
    fn verify_output_genuine_serializes() {
        let out = VerifyOutput {
            device_type: "genuine".into(),
            device_name: Some("Solo v3".into()),
            fingerprint: "aabbcc".into(),
            spki_fingerprint: "ddeeff".into(),
            cert_expired: false,
            signature_valid: true,
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["device_type"], "genuine");
        assert_eq!(v["device_name"], "Solo v3");
        assert_eq!(v["cert_expired"], false);
        assert_eq!(v["signature_valid"], true);
    }

    #[test]
    fn verify_output_expired_cert_serializes() {
        let out = VerifyOutput {
            device_type: "genuine".into(),
            device_name: Some("Solo v3".into()),
            fingerprint: "aabbcc".into(),
            spki_fingerprint: "ddeeff".into(),
            cert_expired: true,
            signature_valid: true,
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["cert_expired"], true);
    }

    #[test]
    fn verify_output_invalid_signature_serializes() {
        let out = VerifyOutput {
            device_type: "invalid".into(),
            device_name: None,
            fingerprint: "aabbcc".into(),
            spki_fingerprint: "ddeeff".into(),
            cert_expired: false,
            signature_valid: false,
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["device_type"], "invalid");
        assert_eq!(v["device_name"], serde_json::Value::Null);
        assert_eq!(v["signature_valid"], false);
    }

    #[test]
    fn list_output_empty_serializes() {
        let out = ListOutput { devices: vec![] };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["devices"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn challenge_response_output_serializes() {
        let out = ChallengeResponseOutput {
            hmac_output: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20".into(),
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            v["hmac_output"],
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        );
    }

    #[test]
    fn version_output_serializes() {
        let out = VersionOutput {
            firmware_version: "4.1.2".into(),
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["firmware_version"], "4.1.2");
    }

    #[test]
    fn list_output_non_empty_serializes() {
        let out = ListOutput {
            devices: vec![DeviceInfo {
                model: "Solo 2".into(),
                path: "/dev/hid123".into(),
                serial: Some("ABC-123".into()),
                product: Some("SoloKeys Solo".into()),
                manufacturer: Some("SoloKeys".into()),
            }],
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["devices"][0]["model"], "Solo 2");
        assert_eq!(v["devices"][0]["path"], "/dev/hid123");
        assert_eq!(v["devices"][0]["serial"], "ABC-123");
        assert_eq!(v["devices"][0]["product"], "SoloKeys Solo");
        assert_eq!(v["devices"][0]["manufacturer"], "SoloKeys");
    }

    #[test]
    fn cli_version_output_serializes() {
        let out = CliVersionOutput {
            name: "solo1-cli-rs".into(),
            version: "1.2.3".into(),
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["name"], "solo1-cli-rs");
        assert_eq!(v["version"], "1.2.3");
    }

    #[test]
    fn gen_key_output_serializes() {
        let out = GenKeyOutput {
            private_key: Some("-----BEGIN PRIVATE KEY-----..."),
            public_key: "-----BEGIN PUBLIC KEY-----...",
            private_key_path: None,
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["private_key"], "-----BEGIN PRIVATE KEY-----...");
        assert_eq!(v["public_key"], "-----BEGIN PUBLIC KEY-----...");
        assert!(v.get("private_key_path").is_none());
    }

    #[test]
    fn gen_key_output_with_path_has_no_private_key() {
        let out = GenKeyOutput {
            private_key: None,
            public_key: "-----BEGIN PUBLIC KEY-----...",
            private_key_path: Some("k.pem".into()),
        };
        let json = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v.get("private_key").is_none());
        assert_eq!(v["private_key_path"], "k.pem");
    }
}
