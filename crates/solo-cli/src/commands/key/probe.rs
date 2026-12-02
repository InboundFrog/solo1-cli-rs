use std::io::Write;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::common::with_host_hint;
use crate::error::{Result, SoloError};
use crate::output::{ProbeOutput, SignFileOutput, write_json};
use solo_ctaphid::HidDevice;
use solo1::io_with_path;
use solo1::protocol::CMD_PROBE;

/// Check the input of `key probe` and read the file.
///
/// Returns the canonical hash type and the file bytes. It does not touch a device,
/// so the caller can run it before the device is opened. At most 6145 bytes of the
/// file are read, so a huge file is not loaded into memory.
///
/// # Errors
/// Returns `Usage` if `hash_type` is unknown or the file is larger than 6144 bytes,
/// and an I/O error if the file cannot be read.
pub fn read_probe_input(hash_type: &str, filename: &Path) -> Result<(&'static str, Vec<u8>)> {
    use std::io::Read;
    const MAX: u64 = 6 * 1024;
    let hash_type_str = normalize_hash_type(hash_type).ok_or_else(|| {
        SoloError::Usage(format!(
            "Unknown hash type: {}. Valid: SHA256, SHA512, RSA2048, Ed25519",
            hash_type.to_lowercase()
        ))
    })?;
    let mut file_bytes = Vec::new();
    std::fs::File::open(filename)
        .and_then(|f| f.take(MAX.saturating_add(1)).read_to_end(&mut file_bytes))
        .map_err(io_with_path(filename))?;
    if u64::try_from(file_bytes.len()).is_ok_and(|n| n > MAX) {
        return Err(SoloError::Usage(format!(
            "File too large (max {MAX} bytes): {}",
            filename.display()
        )));
    }
    Ok((hash_type_str, file_bytes))
}

/// Run a hash probe on the device.
///
/// Sends a CBOR-encoded command to `CMD_PROBE` (0x70):
///   {"subcommand": `hash_type_str`, "data": `data`}
///
/// `hash_type_str` and `data` come from [`read_probe_input`], which checks them
/// (hash types SHA256, SHA512, RSA2048, Ed25519; at most 6144 bytes of data).
/// The file is read there once, so a pipe or `/dev/stdin` works.
///
/// With `json`, writes one JSON object (see [`ProbeOutput`]) to `out` instead of the text.
///
/// # Errors
/// Returns an error if the device request fails or if writing to `out` fails.
pub fn cmd_probe(
    hid: &impl HidDevice,
    hash_type_str: &str,
    data: &[u8],
    json: bool,
    out: &mut impl Write,
) -> Result<()> {
    use ciborium::value::Value;

    // CBOR-encode: {"subcommand": hash_type_str, "data": file_bytes}
    let cbor_val = Value::Map(vec![
        (Value::Text("subcommand".into()), Value::Text(hash_type_str.into())),
        (Value::Text("data".into()), Value::Bytes(data.to_vec())),
    ]);
    let mut cbor_bytes = Vec::new();
    ciborium::ser::into_writer(&cbor_val, &mut cbor_bytes)?;

    let response = hid.send_recv(CMD_PROBE, &cbor_bytes)?;
    let result_hex = hex::encode(&response);
    if json {
        return write_json(out, &probe_output(hash_type_str, &response));
    }
    outln!(out, "{result_hex}");

    if hash_type_str == "Ed25519" {
        // The first 64 bytes are the signature (128 hex characters). The rest is the content.
        if response.len() > 64 {
            let content = response
                .get(64..)
                .ok_or_else(|| SoloError::ProtocolError("Probe response too short".into()))?;
            outln!(out, "content: {content:?}");
            let sig_hex = result_hex
                .get(..128.min(result_hex.len()))
                .unwrap_or(result_hex.as_str());
            outln!(out, "signature: {sig_hex}");
        }
    }

    Ok(())
}

/// Build the JSON object for a probe response. Prints nothing.
fn probe_output(hash_type: &str, response: &[u8]) -> ProbeOutput {
    // For Ed25519 the first 64 bytes are the signature. The rest is the content.
    let (signature, content) = match response.split_at_checked(64) {
        Some((sig, content)) if hash_type == "Ed25519" && !content.is_empty() => {
            (Some(hex::encode(sig)), Some(hex::encode(content)))
        }
        _ => (None, None),
    };
    ProbeOutput {
        hash_type: hash_type.to_owned(),
        response: hex::encode(response),
        signature,
        content,
    }
}

/// Convert a probe hash type to the canonical form that the device expects.
///
/// Matching is not case-sensitive. Returns `None` for unknown hash types.
fn normalize_hash_type(hash_type: &str) -> Option<&'static str> {
    match hash_type.to_lowercase().as_str() {
        "sha256" => Some("SHA256"),
        "sha512" => Some("SHA512"),
        "rsa2048" => Some("RSA2048"),
        "ed25519" => Some("Ed25519"),
        _ => None,
    }
}

/// The relying party id that `sign-file` and `verify-file` use when `--host` is not given.
pub const SIGN_FILE_RP_ID: &str = "solokeys.dev";

/// Sign a file using CTAP2 getAssertion with the file's SHA-256 as clientDataHash.
///
/// Protocol:
///   1. SHA-256 the file contents → clientDataHash
///   2. getAssertion (0x02) with `host` as the rpId, clientDataHash, allowList[`credential_id`]
///   3. Extract authData (key 0x02) and signature (key 0x03) from the CBOR response
///   4. Save raw signature bytes to `{filename}.sig`
///   5. Save raw authData bytes to `{filename}.authdata`
///   6. Print signature hex to stdout (with `json`: one JSON object, see [`SignFileOutput`])
///
/// The result goes to `out` (stdout in the program): the hash line and the signature
/// hex, or with `json` only the JSON object. The button prompt and the "Saving" lines
/// always go to `err` (stderr in the program). With `json` the hash line goes to `err`
/// too, because the hash is in the object.
///
/// The key does not sign the file hash alone. It signs `authData || SHA-256(file)`
/// with ECDSA over P-256 and SHA-256 (ES256). To check a signature, a verifier
/// needs the file, both output files and the public key of the credential.
/// `credential create --public-key-out` saves that public key.
///
/// `host` is the rpId. It must be the rpId that the credential was made with.
///
/// # Errors
/// Returns an error if the file cannot be read, if the getAssertion request fails, if the
/// response is missing the authData or the signature, if the authData is malformed, is not
/// for `host` or lacks the user-present flag (no file is written then), if writing the
/// `.sig` or `.authdata` file fails, or if writing to `out` fails.
pub fn cmd_sign_file(
    hid: &impl HidDevice,
    credential_id: &[u8],
    host: &str,
    filename: &Path,
    json: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<()> {
    use ciborium::value::Value;

    let cred_id_bytes = credential_id.to_vec();

    // Read the file. Use its SHA-256 hash as the clientDataHash.
    let file_hash = sha256_file(filename).map_err(io_with_path(filename))?.to_vec();

    // The hash line is data in text mode. In JSON mode the hash is in the object.
    let hash_line = format!("{}  {}", hex::encode(&file_hash), filename.display());
    if json {
        let _ = writeln!(err, "{hash_line}");
    } else {
        outln!(out, "{hash_line}");
    }
    let _ = writeln!(err, "Please press the button on your Solo key");

    // Build the CTAP2 getAssertion CBOR request map:
    //   0x01: rpId  (must be the same rp that made the credential)
    //   0x02: clientDataHash  (SHA-256 of file)
    //   0x03: allowList  [{type: "public-key", id: cred_id_bytes}]
    let get_assertion_cbor = Value::Map(vec![
        (Value::Integer(0x01u64.into()), Value::Text(host.into())),
        (Value::Integer(0x02u64.into()), Value::Bytes(file_hash.clone())),
        (
            Value::Integer(0x03u64.into()),
            Value::Array(vec![Value::Map(vec![
                (Value::Text("type".into()), Value::Text("public-key".into())),
                (Value::Text("id".into()), Value::Bytes(cred_id_bytes)),
            ])]),
        ),
    ]);

    // CTAP2 getAssertion (0x02)
    let ga_response = solo_ctap2::ctap2_call(hid, 0x02, &get_assertion_cbor)?;
    check_ga_response(&ga_response, host, filename, &file_hash, json, out, err).map_err(|e| with_host_hint(e, host))
}

/// SHA-256 of a file, hashed in blocks so that the file is never held in memory.
///
/// # Errors
/// Returns the I/O error if the file cannot be opened or read.
pub fn sha256_file(path: &Path) -> std::io::Result<[u8; 32]> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut block = [0_u8; 8 * 1024];
    loop {
        let n = match file.read(&mut block) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(block.get(..n).unwrap_or_default());
    }
    Ok(hasher.finalize().into())
}

/// Return `path` with `suffix` added at the end of the file name (`file.bin` and `.sig` give `file.bin.sig`).
#[must_use]
pub fn with_suffix(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    std::path::PathBuf::from(p)
}

/// Build the JSON object for a signed file. Prints nothing.
fn sign_file_output(file_hash: &[u8], signature: &[u8], filename: &Path) -> SignFileOutput {
    SignFileOutput {
        file_hash: hex::encode(file_hash),
        signature: hex::encode(signature),
        signature_file: with_suffix(filename, ".sig").display().to_string(),
        authdata_file: with_suffix(filename, ".authdata").display().to_string(),
    }
}

fn check_ga_response(
    ga_response: &[u8],
    host: &str,
    filename: &Path,
    file_hash: &[u8],
    json: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<()> {
    use ciborium::value::Value;
    use solo_ctap2::authdata::{AuthenticatorData, FLAG_UP};
    use solo_ctap2::cbor::find_int_key;

    let ga_pairs = solo_ctap2::parse_cbor_map_response(ga_response, "getAssertion")?;

    // 0x02: authData bytes. The signature covers them, so a verifier needs them.
    let Some(Value::Bytes(auth_data)) = find_int_key(&ga_pairs, 0x02) else {
        return Err(SoloError::MalformedResponse(
            "getAssertion response missing authData (key 0x02)".into(),
        ));
    };

    // Same checks as verify-file: authData parses, is for `host`, and has the user-present flag.
    let parsed = AuthenticatorData::parse(auth_data)?;
    if parsed.rp_id_hash[..] != Sha256::digest(host.as_bytes())[..] {
        return Err(SoloError::MalformedResponse(format!(
            "getAssertion authData is not for the rpId {host} (rpIdHash does not match)"
        )));
    }
    if parsed.flags & FLAG_UP == 0 {
        return Err(SoloError::MalformedResponse(
            "getAssertion authData does not have the user-present flag set".into(),
        ));
    }

    // 0x03: signature bytes
    let signature = match find_int_key(&ga_pairs, 0x03) {
        Some(Value::Bytes(b)) => b.clone(),
        _ => {
            return Err(SoloError::MalformedResponse(
                "getAssertion response missing signature (key 0x03)".into(),
            ));
        }
    };

    // A failed stderr write must not stop the signature from being saved.
    // Save raw signature to {filename}.sig
    let sig_path = with_suffix(filename, ".sig");
    let _ = writeln!(err, "Saving signature to {}", sig_path.display());
    std::fs::write(&sig_path, &signature).map_err(io_with_path(&sig_path))?;

    // Save raw authData to {filename}.authdata
    let authdata_path = with_suffix(filename, ".authdata");
    let _ = writeln!(err, "Saving authenticator data to {}", authdata_path.display());
    std::fs::write(&authdata_path, auth_data).map_err(io_with_path(&authdata_path))?;

    // Print hex signature (or the JSON object) to stdout
    if json {
        write_json(out, &sign_file_output(file_hash, &signature, filename))?;
    } else {
        outln!(out, "{}", hex::encode(&signature));
    }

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
    use tempfile::NamedTempFile;

    #[test]
    fn sha256_file_matches_the_hash_of_the_bytes_for_a_file_larger_than_one_block() {
        // The file has many blocks and one partial block.
        let data: Vec<u8> = (0..(100 * 1024 + 123_u32)).map(|i| (i % 251) as u8).collect();
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(&data).unwrap();
        assert_eq!(
            sha256_file(f.path()).unwrap().as_slice(),
            Sha256::digest(&data).as_slice()
        );
    }

    #[test]
    fn sha256_file_of_a_missing_file_is_an_error() {
        assert!(sha256_file(Path::new("/nonexistent/solo-test-file")).is_err());
    }

    #[test]
    fn test_normalize_hash_type_known_types() {
        let cases: &[(&str, &str)] = &[
            ("sha256", "SHA256"),
            ("SHA256", "SHA256"),
            ("Sha256", "SHA256"),
            ("sha512", "SHA512"),
            ("SHA512", "SHA512"),
            ("rsa2048", "RSA2048"),
            ("RSA2048", "RSA2048"),
            ("ed25519", "Ed25519"),
            ("Ed25519", "Ed25519"),
            ("ED25519", "Ed25519"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                normalize_hash_type(input),
                Some(*expected),
                "hash type '{input}' should normalize to '{expected}'"
            );
        }
    }

    #[test]
    fn test_normalize_hash_type_unknown_types() {
        for input in ["md5", "sha1", "blake3", ""] {
            assert_eq!(
                normalize_hash_type(input),
                None,
                "hash type '{input}' should be rejected"
            );
        }
    }

    /// `read_probe_input` must reject an unknown hash type before touching the file.
    #[test]
    fn test_read_probe_input_rejects_unknown_hash_type() {
        let err = read_probe_input("md5", Path::new("/nonexistent")).unwrap_err();
        assert!(matches!(err, SoloError::Usage(_)), "unexpected error: {err}");
        assert!(err.to_string().contains("Unknown hash type"));
    }

    /// An oversized file is a usage error. `read_probe_input` has no device, so none is called.
    #[test]
    fn test_read_probe_input_rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.bin");
        std::fs::write(&path, vec![0_u8; 6 * 1024 + 1]).unwrap();
        let err = read_probe_input("sha256", &path).unwrap_err();
        assert!(matches!(err, SoloError::Usage(_)), "unexpected error: {err}");
        assert!(err.to_string().contains("File too large"), "{err}");
        // Exactly 6144 bytes is accepted.
        std::fs::write(&path, vec![0_u8; 6 * 1024]).unwrap();
        assert!(read_probe_input("sha256", &path).is_ok());
    }

    /// Build a getAssertion response (status 0x00) with the given optional fields.
    fn ga_response(auth_data: Option<&[u8]>, signature: Option<&[u8]>) -> Vec<u8> {
        use ciborium::value::Value;
        let mut pairs = Vec::new();
        if let Some(a) = auth_data {
            pairs.push((Value::Integer(0x02u64.into()), Value::Bytes(a.to_vec())));
        }
        if let Some(s) = signature {
            pairs.push((Value::Integer(0x03u64.into()), Value::Bytes(s.to_vec())));
        }
        let mut out = vec![0x00u8];
        ciborium::ser::into_writer(&Value::Map(pairs), &mut out).unwrap();
        out
    }

    /// Read and write errors name the file and keep the `ErrorKind`.
    #[test]
    fn file_errors_name_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.bin");
        let SoloError::IoError(e) = read_probe_input("sha256", &missing).unwrap_err() else {
            panic!("expected IoError")
        };
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(e.to_string().starts_with(&format!("{}: ", missing.display())), "{e}");

        // The input read of `sign-file`.
        let device = solo_ctaphid::mock::MockDevice::new(vec![]);
        let r = cmd_sign_file(
            &device,
            &[1],
            SIGN_FILE_RP_ID,
            &missing,
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        let Err(SoloError::IoError(e)) = r else {
            panic!("expected IoError")
        };
        assert!(e.to_string().starts_with(&format!("{}: ", missing.display())), "{e}");

        // A directory in place of the `.sig` file makes the write fail.
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"x").unwrap();
        let sig = with_suffix(&path, ".sig");
        std::fs::create_dir(&sig).unwrap();
        let r = check_ga_response(
            &ga_response(Some(&auth_data_for(SIGN_FILE_RP_ID)), Some(&[1])),
            SIGN_FILE_RP_ID,
            &path,
            &[0; 32],
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        let Err(SoloError::IoError(e)) = r else {
            panic!("expected IoError")
        };
        assert!(e.to_string().starts_with(&format!("{}: ", sig.display())), "{e}");
    }

    /// A 37-byte authData whose rpIdHash is the SHA-256 of `host`.
    fn auth_data_for(host: &str) -> Vec<u8> {
        let mut v = Sha256::digest(host.as_bytes()).to_vec();
        v.extend_from_slice(&[0x01, 0, 0, 0, 1]);
        v
    }

    #[test]
    fn test_check_ga_response_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"test data\n").unwrap();

        let auth_data = auth_data_for("example.com");
        let result = check_ga_response(
            &ga_response(Some(&auth_data), Some(&[0xAA, 0xBB])),
            "example.com",
            &path,
            &[0; 32],
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(result.is_ok());

        assert_eq!(std::fs::read(with_suffix(&path, ".sig")).unwrap(), vec![0xAA, 0xBB]);
        assert_eq!(std::fs::read(with_suffix(&path, ".authdata")).unwrap(), auth_data);
    }

    /// A stderr writer that always fails.
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    /// A failed stderr write does not stop the files from being written.
    #[test]
    fn test_check_ga_response_ignores_stderr_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"test data\n").unwrap();
        let auth_data = auth_data_for("example.com");
        let mut out = Vec::new();
        check_ga_response(
            &ga_response(Some(&auth_data), Some(&[0xAA, 0xBB])),
            "example.com",
            &path,
            &[0; 32],
            false,
            &mut out,
            &mut FailingWriter,
        )
        .unwrap();
        assert_eq!(std::fs::read(with_suffix(&path, ".sig")).unwrap(), vec![0xAA, 0xBB]);
        assert_eq!(std::fs::read(with_suffix(&path, ".authdata")).unwrap(), auth_data);
        assert_eq!(out, b"aabb\n");
    }

    #[test]
    fn test_check_ga_response_missing_authdata_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        let err = check_ga_response(
            &ga_response(None, Some(&[0xAA])),
            "example.com",
            &path,
            &[0; 32],
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SoloError::MalformedResponse(_)),
            "unexpected error: {err}"
        );
        assert!(!with_suffix(&path, ".sig").exists());
        assert!(!with_suffix(&path, ".authdata").exists());
    }

    #[test]
    fn test_check_ga_response_missing_signature_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        let err = check_ga_response(
            &ga_response(Some(&auth_data_for("example.com")), None),
            "example.com",
            &path,
            &[0; 32],
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SoloError::MalformedResponse(_)),
            "unexpected error: {err}"
        );
        assert!(!with_suffix(&path, ".sig").exists());
        assert!(!with_suffix(&path, ".authdata").exists());
    }

    /// Run `check_ga_response` on `auth_data` and check that it fails with `needle` and writes no file.
    fn assert_rejected(auth_data: &[u8], needle: &str) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        let err = check_ga_response(
            &ga_response(Some(auth_data), Some(&[0xAA])),
            "example.com",
            &path,
            &[0; 32],
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(
            matches!(&err, SoloError::MalformedResponse(m) if m.contains(needle)),
            "unexpected error: {err}"
        );
        assert!(!with_suffix(&path, ".sig").exists());
        assert!(!with_suffix(&path, ".authdata").exists());
    }

    #[test]
    fn test_check_ga_response_wrong_rp_id_hash_writes_nothing() {
        assert_rejected(&auth_data_for("evil.example"), "rpIdHash");
    }

    /// authData under 37 bytes is rejected, even when the first 32 bytes are the right hash.
    #[test]
    fn test_check_ga_response_short_auth_data_writes_nothing() {
        let right = auth_data_for("example.com");
        assert_rejected(right.get(..36).unwrap(), "too short");
        assert_rejected(&[0x11; 31], "too short");
        assert_rejected(&[], "too short");
    }

    #[test]
    fn test_check_ga_response_missing_user_present_writes_nothing() {
        let mut auth_data = auth_data_for("example.com");
        auth_data[32] = 0x00;
        assert_rejected(&auth_data, "user-present");
    }

    #[test]
    fn test_check_ga_response_error_status() {
        let file = NamedTempFile::new().unwrap();
        let path = file.path();
        let ga_response = vec![0x01u8]; // error status
        let result = check_ga_response(
            &ga_response,
            "example.com",
            path,
            &[0; 32],
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, SoloError::AuthenticatorError { code: 0x01, .. }),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_sign_file_output_fields() {
        let out = sign_file_output(&[0x01, 0x02], &[0xAA, 0xBB], Path::new("dir/file.bin"));
        let v = serde_json::to_value(&out).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "file_hash": "0102",
                "signature": "aabb",
                "signature_file": "dir/file.bin.sig",
                "authdata_file": "dir/file.bin.authdata",
            })
        );
    }

    #[test]
    fn test_probe_output_ed25519_splits_signature_and_content() {
        let mut response = vec![0xAA; 64];
        response.extend_from_slice(b"hi");
        let v = serde_json::to_value(probe_output("Ed25519", &response)).unwrap();
        assert_eq!(v["hash_type"], "Ed25519");
        assert_eq!(v["response"], hex::encode(&response));
        assert_eq!(v["signature"], "aa".repeat(64));
        assert_eq!(v["content"], "6869");
    }

    #[test]
    fn test_probe_output_without_content_or_other_hash_has_only_response() {
        // Ed25519 with exactly 64 bytes: no content, so the text mode prints no signature line either.
        for (hash_type, response) in [("Ed25519", vec![0xAA; 64]), ("SHA256", vec![0xBB; 100])] {
            let v = serde_json::to_value(probe_output(hash_type, &response)).unwrap();
            assert_eq!(v["response"], hex::encode(&response));
            assert!(
                v.get("signature").is_none() && v.get("content").is_none(),
                "{hash_type}"
            );
        }
    }

    /// Run `cmd_sign_file` against a mock key. Returns what went to stdout and to stderr.
    fn run_sign_file(json: bool, path: &Path) -> (String, String) {
        use solo_ctaphid::mock::MockDevice;
        let device = MockDevice::new(vec![Ok(ga_response(
            Some(&auth_data_for(SIGN_FILE_RP_ID)),
            Some(&[0xAA, 0xBB]),
        ))]);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        cmd_sign_file(&device, &[0xab, 0xcd], SIGN_FILE_RP_ID, path, json, &mut out, &mut err).unwrap();
        (String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    /// A failed stderr write does not stop `cmd_sign_file`, before or after the button press.
    #[test]
    fn test_sign_file_ignores_stderr_failure() {
        use solo_ctaphid::mock::MockDevice;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"test data\n").unwrap();
        let auth_data = auth_data_for(SIGN_FILE_RP_ID);
        let device = MockDevice::new(vec![Ok(ga_response(Some(&auth_data), Some(&[0xAA, 0xBB])))]);
        let mut out = Vec::new();
        // JSON mode, so the hash line also goes to `err`.
        cmd_sign_file(
            &device,
            &[1],
            SIGN_FILE_RP_ID,
            &path,
            true,
            &mut out,
            &mut FailingWriter,
        )
        .unwrap();
        assert_eq!(std::fs::read(with_suffix(&path, ".sig")).unwrap(), vec![0xAA, 0xBB]);
        assert_eq!(std::fs::read(with_suffix(&path, ".authdata")).unwrap(), auth_data);
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["signature"], "aabb");
    }

    #[test]
    fn test_sign_file_no_credentials_hints_at_host() {
        use solo_ctaphid::mock::MockDevice;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"test data\n").unwrap();
        let device = MockDevice::new(vec![Ok(vec![0x2E])]);
        let err = cmd_sign_file(
            &device,
            &[0xab],
            "other.example",
            &path,
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(err, SoloError::AuthenticatorError { code: 0x2E, .. }), "{err}");
        let text = err.to_string();
        assert!(
            text.ends_with("no credentials for this id and host 'other.example'. Was it made with another --host?"),
            "{text}"
        );
    }

    /// A device that keeps the data of the last request that it got.
    struct Recorder(std::cell::RefCell<Vec<u8>>, Vec<u8>);

    impl HidDevice for Recorder {
        fn recv_timeout(&self, _cmd: u8, _timeout: std::time::Duration) -> solo_ctaphid::Result<Vec<u8>> {
            Err(solo_ctaphid::Error::Timeout)
        }

        fn send_recv(&self, _cmd: u8, data: &[u8]) -> solo_ctaphid::Result<Vec<u8>> {
            *self.0.borrow_mut() = data.to_vec();
            Ok(self.1.clone())
        }

        fn send(&self, _cmd: u8, _data: &[u8]) -> solo_ctaphid::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_sign_file_sends_the_given_host_as_rp_id() {
        use ciborium::value::Value;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"test data\n").unwrap();
        for host in ["example.com", SIGN_FILE_RP_ID] {
            let device = Recorder(
                std::cell::RefCell::default(),
                ga_response(Some(&auth_data_for(host)), Some(&[0xAA])),
            );
            cmd_sign_file(
                &device,
                &[0xab, 0xcd],
                host,
                &path,
                false,
                &mut Vec::new(),
                &mut Vec::new(),
            )
            .unwrap();
            let sent = device.0.borrow();
            // The first byte is the CTAP2 command number, the rest is the CBOR request.
            let request: Value = ciborium::de::from_reader(&sent[1..]).unwrap();
            let Value::Map(pairs) = request else {
                panic!("not a map")
            };
            let rp_id = pairs.iter().find(|(k, _)| *k == Value::Integer(1u64.into())).unwrap();
            assert_eq!(rp_id.1, Value::Text(host.into()));
        }
    }

    #[test]
    fn test_sign_file_json_stdout_is_one_object_and_progress_goes_to_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"test data\n").unwrap();
        let (out, err) = run_sign_file(true, &path);

        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["signature"], "aabb");
        assert_eq!(v["file_hash"], hex::encode(Sha256::digest(b"test data\n")));
        assert_eq!(v.as_object().unwrap().len(), 4);
        let hash = hex::encode(Sha256::digest(b"test data\n"));
        let expected_err = format!(
            "{hash}  {p}\nPlease press the button on your Solo key\nSaving signature to {p}.sig\nSaving authenticator data to {p}.authdata\n",
            p = path.display()
        );
        assert_eq!(err, expected_err);
    }

    #[test]
    fn test_sign_file_text_stdout_is_hash_and_signature_and_progress_goes_to_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.bin");
        std::fs::write(&path, b"test data\n").unwrap();
        let (out, err) = run_sign_file(false, &path);

        let hash = hex::encode(Sha256::digest(b"test data\n"));
        let p = path.display();
        assert_eq!(out, format!("{hash}  {p}\naabb\n"));
        let expected_err = format!(
            "Please press the button on your Solo key\nSaving signature to {p}.sig\nSaving authenticator data to {p}.authdata\n"
        );
        assert_eq!(err, expected_err);
    }

    #[test]
    fn test_probe_json_stdout_is_one_object() {
        use solo_ctaphid::mock::MockDevice;
        let mut response = vec![0xAA; 64];
        response.extend_from_slice(b"hi");
        let device = MockDevice::new(vec![Ok(response.clone())]);
        let mut out = Vec::new();
        cmd_probe(&device, "Ed25519", b"x", true, &mut out).unwrap();

        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["hash_type"], "Ed25519");
        assert_eq!(v["response"], hex::encode(&response));
        assert_eq!(v["content"], "6869");
    }

    /// `cmd_probe` gets the bytes, not a path, so it cannot read a stream a second time.
    #[test]
    fn test_cmd_probe_sends_the_given_bytes() {
        use ciborium::value::Value;
        let device = Recorder(std::cell::RefCell::default(), vec![1]);
        cmd_probe(&device, "SHA256", b"abc", false, &mut Vec::new()).unwrap();
        let sent = device.0.borrow();
        let Value::Map(pairs) = ciborium::de::from_reader(&sent[..]).unwrap() else {
            panic!("not a map")
        };
        assert_eq!(pairs[0].1, Value::Text("SHA256".into()));
        assert_eq!(pairs[1].1, Value::Bytes(b"abc".to_vec()));
    }

    #[test]
    fn test_probe_text_output_is_unchanged() {
        use solo_ctaphid::mock::MockDevice;
        let mut response = vec![0xAA; 64];
        response.extend_from_slice(b"hi");
        let device = MockDevice::new(vec![Ok(response.clone())]);
        let mut out = Vec::new();
        cmd_probe(&device, "Ed25519", b"x", false, &mut out).unwrap();

        let hex_all = hex::encode(&response);
        let expected = format!("{hex_all}\ncontent: [104, 105]\nsignature: {}\n", "aa".repeat(64));
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }
}
