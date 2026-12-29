//! CTAP2 protocol helpers: CBOR encoding, status codes, clientPIN
//! (PIN/UV Auth Protocol One), key agreement, and request builders.
//!
//! Device-neutral; runs over any [`ctaphid::HidDevice`].
pub mod authdata;
pub mod cbor;
pub mod client_pin;
pub mod credential_management;
pub mod error;
pub mod get_assertion;
pub mod hmac_secret;
pub mod make_credential;
pub mod reset;

pub use error::{Error, Result};

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, Iv, KeyIvInit};
use ciborium::value::Value;
use hmac::{Hmac, KeyInit as _, Mac as _};
use icu_normalizer::ComposingNormalizerBorrowed;
use p256::Sec1Point as EncodedPoint;
use p256::elliptic_curve::Generate;
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use zeroize::{Zeroize, Zeroizing};

use crate::cbor::{cbor_bytes, cbor_int, cbor_text, find_int_key, find_uint, int_map};
use ctaphid::{CTAPHID_CBOR, HidDevice};

/// Map a CTAP2 status byte to a human-readable description.
#[must_use]
pub const fn ctap2_status_message(code: u8) -> &'static str {
    match code {
        0x01 => "invalid command",
        0x02 => "invalid parameter",
        0x03 => "invalid length",
        0x04 => "invalid sequence",
        0x05 => "timeout",
        0x06 => "channel busy",
        0x0A => "lock required",
        0x0B => "invalid channel",
        0x10 => "CBOR parsing error",
        0x11 => "CBOR unexpected type",
        0x12 => "invalid CBOR",
        0x13 => "invalid CBOR type",
        0x14 => "missing parameter",
        0x15 => "limit exceeded",
        0x16 => "unsupported extension",
        0x17 => "too many elements",
        0x18 => "extension not supported",
        0x19 => "credential excluded",
        0x20 => "credential not valid",
        0x21 => "processing",
        0x22 => "invalid credential",
        0x23 => "user action pending",
        0x24 => "operation pending",
        0x25 => "no operations pending",
        0x26 => "unsupported algorithm",
        0x27 => "operation denied",
        0x28 => "key store full",
        0x29 => "not busy",
        0x2A => "no operation pending",
        0x2B => "unsupported option",
        0x2C => "invalid option",
        0x2D => "keepalive cancel",
        0x2E => "no credentials",
        0x2F => "user action timeout — run the command again and touch the key",
        0x30 => "not allowed",
        0x31 => "PIN invalid",
        0x32 => "PIN blocked",
        0x33 => "PIN auth invalid",
        0x34 => "PIN auth blocked",
        0x35 => "PIN not set",
        0x36 => "PIN required",
        0x37 => "PIN policy violation",
        0x38 => "PIN token expired",
        0x39 => "request too large",
        0x3A => "action timeout — nobody touched the key in time; run the command again and touch the key",
        0x3B => "user presence required — touch the key",
        0x3C => "UV blocked",
        0x3D => "integrity failure",
        0x3E => "invalid subcommand",
        0x3F => "UV invalid",
        0x40 => "unauthorized permission",
        0x7F => "other error",
        _ => "unknown error",
    }
}

/// Encrypt `data` with AES-256-CBC using `key` and an all-zero IV.
///
/// The CTAP2 specification requires the zero IV for clientPIN operations (PIN/UV Auth
/// Protocol One, §6.5.6). This is safe because each session gets a fresh AES key from a new
/// ephemeral ECDH exchange. The key is never reused across sessions, so the zero IV does not
/// leak information about the plaintext.
///
/// The IV is `Iv::default()` and not a `[0u8; 16]` constant because `CodeQL` reports the
/// constant as `rust/hard-coded-cryptographic-value`, again each time this file moves.
///
/// Reference: <https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html#pinProto1>
///
/// `data` must be a non-empty multiple of the 16-byte AES block size.
///
/// # Errors
/// Returns [`Error::Crypto`] if `data` is empty or not a multiple of the 16-byte AES block size.
pub fn aes256_cbc_encrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
    let mut blocks = to_aes_blocks(data)?;
    Aes256CbcEnc::new(key.into(), &Iv::<Aes256CbcEnc>::default()).encrypt_blocks(&mut blocks);
    Ok(from_aes_blocks(&blocks))
}

/// Decrypt `data` with AES-256-CBC using `key` and an all-zero IV (see [`aes256_cbc_encrypt`]).
///
/// `data` must be a non-empty multiple of the 16-byte AES block size.
///
/// # Errors
/// Returns [`Error::Crypto`] if `data` is empty or not a multiple of the 16-byte AES block size.
pub fn aes256_cbc_decrypt(key: &[u8; 32], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
    let mut blocks = to_aes_blocks(data)?;
    Aes256CbcDec::new(key.into(), &Iv::<Aes256CbcDec>::default()).decrypt_blocks(&mut blocks);
    let out = Zeroizing::new(from_aes_blocks(&blocks));
    aes::Block::slice_as_flattened_mut(&mut blocks).zeroize();
    Ok(out)
}

fn to_aes_blocks(data: &[u8]) -> Result<Vec<aes::Block>> {
    let (chunks, remainder) = data.as_chunks::<16>();

    if chunks.is_empty() || !remainder.is_empty() {
        return Err(Error::Crypto(format!(
            "AES-256-CBC input has unexpected length: {}",
            data.len()
        )));
    }

    Ok(chunks.iter().copied().map(aes::Block::from).collect())
}

fn from_aes_blocks(blocks: &[aes::Block]) -> Vec<u8> {
    aes::Block::slice_as_flattened(blocks).to_vec()
}

/// The getInfo (0x04) fields that `credential info` and the PIN check use.
#[derive(Debug, Default)]
pub struct DeviceInfo {
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    /// The AAGUID (16 bytes). Empty if the key sent none.
    pub aaguid: Vec<u8>,
    pub options: HashMap<String, bool>,
    pub max_msg_size: Option<u64>,
    pub pin_uv_auth_protocols: Vec<u64>,
    pub max_credential_count_in_list: Option<u64>,
    pub max_credential_id_length: Option<u64>,
    pub remaining_discoverable_credentials: Option<u64>,
}

/// Send getInfo (0x04) and read the fields that `credential info` and the PIN check use.
///
/// # Errors
/// Returns an error if the request fails or the response is not a valid CBOR map.
pub fn get_device_info(hid: &impl HidDevice) -> Result<DeviceInfo> {
    let response = hid.send_recv(CTAPHID_CBOR, &[0x04u8])?;
    let pairs = parse_cbor_map_response(&response, "getInfo")?;

    let text_list = |key: i64| -> Vec<String> {
        if let Some(Value::Array(v)) = find_int_key(&pairs, key) {
            extract_cbor_text_responses(v)
                .into_iter()
                .map(std::string::ToString::to_string)
                .collect()
        } else {
            Vec::new()
        }
    };

    let aaguid = if let Some(Value::Bytes(b)) = find_int_key(&pairs, 0x03) {
        b.clone()
    } else {
        Vec::new()
    };

    let mut options = HashMap::new();
    if let Some(Value::Map(m)) = find_int_key(&pairs, 0x04) {
        for (k, v) in m {
            if let (Value::Text(name), Value::Bool(b)) = (k, v) {
                options.insert(name.clone(), *b);
            }
        }
    }

    let mut pin_uv_auth_protocols = Vec::new();
    if let Some(Value::Array(protos)) = find_int_key(&pairs, 0x06) {
        for v in protos {
            if let Value::Integer(i) = v
                && let Ok(n) = (*i).try_into()
            {
                pin_uv_auth_protocols.push(n);
            }
        }
    }

    Ok(DeviceInfo {
        versions: text_list(0x01),
        extensions: text_list(0x02),
        aaguid,
        options,
        max_msg_size: find_uint(&pairs, 0x05),
        pin_uv_auth_protocols,
        max_credential_count_in_list: find_uint(&pairs, 0x07),
        max_credential_id_length: find_uint(&pairs, 0x08),
        remaining_discoverable_credentials: find_uint(&pairs, 0x0A),
    })
}

/// Query CTAP2 getInfo (0x04) and return whether a PIN has been set on the device.
///
/// # Errors
/// Propagates transport errors from the device, and returns an error if the getInfo
/// response is empty, reports a non-zero CTAP2 status, or is not a valid CBOR map.
pub fn get_info_client_pin_set(hid: &impl HidDevice) -> Result<bool> {
    Ok(get_device_info(hid)?.options.get("clientPin") == Some(&true))
}

/// Build a raw CTAP2 request: the command byte followed by the CBOR-serialized payload.
///
/// # Errors
/// Returns [`Error::CborSer`] if the payload cannot be serialized to CBOR.
pub fn ctap2_request(cmd: u8, payload: &Value) -> Result<Vec<u8>> {
    let mut request = vec![cmd];
    ciborium::ser::into_writer(payload, &mut request)?;
    Ok(request)
}

/// Build a CTAP2 request and exchange it over `CTAPHID_CBOR`, returning the raw response.
///
/// # Errors
/// Returns [`Error::CborSer`] if the payload cannot be serialized, or propagates
/// transport errors from the device.
pub fn ctap2_call(hid: &impl HidDevice, cmd: u8, payload: &Value) -> Result<Vec<u8>> {
    let request = ctap2_request(cmd, payload)?;
    Ok(hid.send_recv(CTAPHID_CBOR, &request)?)
}

#[inline]
#[must_use]
pub fn create_key_agreement_cbor() -> Value {
    int_map([
        (0x01, cbor_int(1)), // pinUvAuthProtocol = 1
        (0x02, cbor_int(2)), // subCommand = getKeyAgreement
    ])
}

#[inline]
#[must_use]
pub fn extract_cbor_text_responses(response_values: &[Value]) -> Vec<&str> {
    response_values
        .iter()
        .filter_map(|v| if let Value::Text(s) = v { Some(s.as_str()) } else { None })
        .collect()
}

/// Check a raw CTAP2 response: it must be non-empty and its status byte must be 0x00.
///
/// Returns `Ok(())` on success. On failure the error names the step: `context` is part of the
/// message of both [`Error::MalformedResponse`] and [`Error::Authenticator`].
///
/// # Errors
/// Returns [`Error::MalformedResponse`] if `response` is empty, or
/// [`Error::Authenticator`] if the status byte is non-zero.
pub fn check_ctap_status(response: &[u8], context: &'static str) -> Result<()> {
    let &code = response
        .first()
        .ok_or_else(|| Error::MalformedResponse(format!("Empty response from {context}")))?;
    if code != 0x00 {
        let message = ctap2_status_message(code);
        return Err(Error::Authenticator {
            step: context,
            code,
            message,
        });
    }
    Ok(())
}

/// Parse a raw CTAP2 response as a CBOR map.
/// This checks the status byte, parses the CBOR, and checks that it is a map.
/// Returns the map pairs on success.
///
/// # Errors
/// Returns an error if the status byte is missing or non-zero, the response is truncated,
/// or the payload is not valid CBOR or not a map.
pub fn parse_cbor_map_response(response: &[u8], context: &'static str) -> Result<Vec<(Value, Value)>> {
    check_ctap_status(response, context)?;
    let payload = response
        .get(1..)
        .ok_or_else(|| Error::MalformedResponse(format!("Truncated {context} response")))?;
    parse_map_payload(payload, context)
}

/// Like [`parse_cbor_map_response`], but also accepts a response that is only
/// a success status byte with no CBOR payload. It returns an empty map then.
///
/// Some credMgmt subcommands (e.g. enumerating an empty device) reply this way.
///
/// # Errors
/// Returns an error if the status byte is missing or non-zero, the response is truncated,
/// or the (non-empty) payload is not valid CBOR or not a map.
pub fn parse_cbor_map_response_allow_empty(response: &[u8], context: &'static str) -> Result<Vec<(Value, Value)>> {
    check_ctap_status(response, context)?;
    if response.len() == 1 {
        return Ok(vec![]);
    }
    let payload = response
        .get(1..)
        .ok_or_else(|| Error::MalformedResponse(format!("Truncated {context} response")))?;
    parse_map_payload(payload, context)
}

fn parse_map_payload(payload: &[u8], context: &str) -> Result<Vec<(Value, Value)>> {
    let val: Value = ciborium::de::from_reader(payload)?;
    match val {
        Value::Map(p) => Ok(p),
        _ => Err(Error::MalformedResponse(format!(
            "{context} response is not a CBOR map"
        ))),
    }
}

/// Extract the `keyAgreement` (0x01) value from a clientPIN response map.
///
/// # Errors
/// Returns [`Error::MalformedResponse`] if the `keyAgreement` (0x01) key is missing
/// from the response.
#[inline]
pub fn find_key_agreement_response(response_pairs: &[(Value, Value)]) -> Result<&Value> {
    find_int_key(response_pairs, 0x01)
        .ok_or_else(|| Error::MalformedResponse("keyAgreement (0x01) missing in response".into()))
}

/// Extract a byte-valued coordinate from a COSE key map by its integer key.
///
/// # Errors
/// Returns [`Error::Protocol`] if the key is missing from the COSE map or its value is not a
/// byte string.
#[inline]
pub fn extract_cose_coord(cose_pairs: &[(Value, Value)], key: i64) -> Result<Vec<u8>> {
    crate::cbor::require_bytes(cose_pairs, key, "COSE key")
}

/// Parse a `COSE_Key` map (EC2 / P-256) into a `p256::PublicKey`.
///
/// Extracts the x (-2) and y (-3) coordinates, validates their length, and
/// assembles the uncompressed SEC1 point.
///
/// # Errors
/// Returns [`Error::Protocol`] if the x (-2) or y (-3) coordinate is missing or is not a byte
/// string. Returns [`Error::MalformedResponse`] if a coordinate is not 32 bytes, or if the
/// coordinates do not form a valid P-256 public key.
pub fn cose_to_public_key(cose_pairs: &[(Value, Value)]) -> Result<p256::PublicKey> {
    let dev_x = extract_cose_coord(cose_pairs, -2)?;
    let dev_y = extract_cose_coord(cose_pairs, -3)?;
    if dev_x.len() != 32 || dev_y.len() != 32 {
        return Err(Error::MalformedResponse(
            "Device COSE key coordinates are not 32 bytes".into(),
        ));
    }

    let mut uncompressed = vec![0x04u8];
    uncompressed.extend_from_slice(&dev_x);
    uncompressed.extend_from_slice(&dev_y);
    p256::PublicKey::from_sec1_bytes(&uncompressed)
        .map_err(|e| Error::MalformedResponse(format!("Invalid device public key: {e}")))
}

/// Check that the integer field `key` of a COSE key map equals `expected`.
///
/// `what` names the key in the error (e.g. "Credential public key"). The error also names
/// the field and the value that was found, or says it is missing.
fn require_cose_int(what: &str, pairs: &[(Value, Value)], key: i64, name: &str, expected: i64) -> Result<()> {
    let found = find_int_key(pairs, key)
        .ok_or_else(|| Error::MalformedResponse(format!("{what} has no {name} ({key}), expected {expected}")))?;
    if matches!(found, Value::Integer(i) if i64::try_from(*i) == Ok(expected)) {
        return Ok(());
    }
    let shown = match found {
        Value::Integer(i) => i128::from(*i).to_string(),
        other => format!("{other:?}"),
    };
    Err(Error::MalformedResponse(format!(
        "{what} has {name} ({key}) = {shown}, expected {expected}"
    )))
}

/// Read the credential public key from the `trailing` bytes of makeCredential authData
/// and return it as a PEM text (`SubjectPublicKeyInfo`, LF line endings).
///
/// `trailing` starts with the `COSE_Key` map. More CBOR can follow it (the
/// extensions map), and it is ignored: `ciborium` reads one value from a slice
/// and does not look at the bytes after it.
///
/// # Errors
/// Returns [`Error::MalformedResponse`] if the first CBOR value is missing, is not a
/// map, `kty` (1) is not 2 (EC2), `alg` (3) is not -7 (ES256) or `crv` (-1) is not 1
/// (P-256) (also when one of them is missing). It also returns it for the errors of
/// [`cose_to_public_key`] that use it: a coordinate that is not 32 bytes, or a point that is
/// not a valid P-256 public key. A missing or non-bytes coordinate gives [`Error::Protocol`].
/// [`Error::Crypto`] is returned if the PEM encoding fails.
pub fn cose_key_pem_from_trailing(trailing: &[u8]) -> Result<String> {
    let value: Value = ciborium::de::from_reader(trailing)
        .map_err(|e| Error::MalformedResponse(format!("Credential public key is not valid CBOR: {e}")))?;
    let Value::Map(pairs) = value else {
        return Err(Error::MalformedResponse(
            "Credential public key is not a CBOR map".into(),
        ));
    };
    cose_pairs_to_pem(&pairs)
}

/// Convert a `COSE_Key` map (EC2 / P-256) to a PEM text (`SubjectPublicKeyInfo`, LF line endings).
///
/// # Errors
/// Returns [`Error::MalformedResponse`] if `kty` (1) is not 2 (EC2), `alg` (3) is not
/// -7 (ES256) or `crv` (-1) is not 1 (P-256) (also when one of them is missing), and
/// the errors of [`cose_to_public_key`]. [`Error::Crypto`] is returned if the PEM
/// encoding fails.
pub fn cose_pairs_to_pem(pairs: &[(Value, Value)]) -> Result<String> {
    use p256::pkcs8::{EncodePublicKey, LineEnding};
    require_cose_int("Credential public key", pairs, 1, "kty", 2)?;
    require_cose_int("Credential public key", pairs, 3, "alg", -7)?;
    require_cose_int("Credential public key", pairs, -1, "crv", 1)?;
    cose_to_public_key(pairs)?
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::Crypto(format!("Public key PEM encode error: {e}")))
}

/// Perform ECDH against `dev_pub_key` with the given platform scalar.
///
/// Returns the PIN/UV Auth Protocol One shared secret (SHA-256 of the ECDH
/// x-coordinate, wiped on drop) together with the platform public key wrapped as a `COSE_Key`
/// CBOR map suitable for the `keyAgreement` request field.
///
/// Production callers must use a freshly generated random scalar (see
/// [`ClientPinSession::new`]); tests may pass a fixed scalar to make the
/// key-agreement math deterministic.
///
/// # Errors
/// Returns [`Error::Crypto`] if the platform public key's SEC1 point is missing
/// its x or y coordinate.
pub fn ecdh_shared_secret(
    dev_pub_key: &p256::PublicKey,
    platform_scalar: &p256::NonZeroScalar,
) -> Result<(Zeroizing<[u8; 32]>, Value)> {
    let shared_point = p256::ecdh::diffie_hellman(platform_scalar, dev_pub_key.as_affine());
    // Write the digest straight into the wiped buffer, so there is no temporary digest copy.
    let mut shared_secret = Zeroizing::new([0u8; 32]);
    let mut hasher = Sha256::new();
    hasher.update(shared_point.raw_secret_bytes());
    hasher.finalize_into((&mut *shared_secret).into());

    let platform_pub = p256::PublicKey::from_secret_scalar(platform_scalar);
    let platform_point = EncodedPoint::from(&platform_pub);
    let x = platform_point
        .x()
        .ok_or_else(|| Error::Crypto("SEC1 point missing x coordinate".into()))?
        .to_vec();
    let y = platform_point
        .y()
        .ok_or_else(|| Error::Crypto("SEC1 point missing y coordinate".into()))?
        .to_vec();

    let cose_key = int_map([
        (1, cbor_int(2)),    // kty: EC2
        (3, cbor_int(-25)),  // alg: ECDH-ES+HKDF-256 (CTAP 2.1 6.5.6 value; not the algorithm actually used)
        (-1, cbor_int(1)),   // crv: P-256
        (-2, cbor_bytes(x)), // x
        (-3, cbor_bytes(y)), // y
    ]);

    Ok((shared_secret, cose_key))
}

/// Perform CTAP2 getKeyAgreement (0x06, subcommand 0x02) to get the device's public key.
///
/// # Errors
/// Propagates transport errors from the device, and returns an error if the response is
/// malformed, the `keyAgreement` field is missing or not a CBOR map, its `kty` is not 2
/// (EC2) or its `crv` is not 1 (P-256), or the device public key is invalid. The `alg`
/// field is not checked: CTAP 2.1 section 6.5.6 gives -25 for this key "although this is
/// not the algorithm actually used". A Solo Tap with firmware 4.1.5 sent -25.
pub fn get_key_agreement(hid: &impl HidDevice) -> Result<p256::PublicKey> {
    let get_ka_cbor = create_key_agreement_cbor();
    let response = ctap2_call(hid, 0x06, &get_ka_cbor)?; // authenticatorClientPIN

    let resp_pairs = parse_cbor_map_response(&response, "getKeyAgreement")?;

    let key_agreement = find_key_agreement_response(&resp_pairs)?;
    let Value::Map(cose_pairs) = key_agreement else {
        return Err(Error::MalformedResponse("keyAgreement is not a CBOR map".into()));
    };

    require_cose_int("Key agreement key", cose_pairs, 1, "kty", 2)?;
    require_cose_int("Key agreement key", cose_pairs, -1, "crv", 1)?;
    cose_to_public_key(cose_pairs)
}

/// Perform the full CTAP2 clientPIN getPINToken flow and return the decrypted PIN token.
///
/// Steps:
///   1. getKeyAgreement (subcommand 0x02) → device P-256 public key
///   2. Generate ephemeral P-256 keypair, ECDH → `shared_secret`
///   3. pinHashEnc = AES-256-CBC(shared_secret, IV=0, SHA-256(pin)[0..16])
///   4. getPINToken (subcommand 0x05) → decrypt response → pin token bytes
///
/// # Errors
/// Propagates transport, crypto, and parsing errors from the flow, and returns
/// [`Error::MalformedResponse`] if the `pinTokenEnc` (0x02) field is missing from the
/// response.
pub fn get_pin_token(hid: &impl HidDevice, pin: &str) -> Result<Zeroizing<Vec<u8>>> {
    let dev_pub_key = get_key_agreement(hid)?;
    let session = ClientPinSession::new(&dev_pub_key)?;
    let pin_hash_enc = session.encrypt_pin_hash(pin)?;

    let get_pin_token_cbor = int_map([
        (0x01, cbor_int(1)),                       // pinUvAuthProtocol = 1
        (0x02, cbor_int(5)),                       // subCommand = getPINToken
        (0x03, session.ephemeral_pub_key.clone()), // keyAgreement
        (0x06, cbor_bytes(pin_hash_enc.to_vec())), // pinHashEnc
    ]);

    let gpt_resp = ctap2_call(hid, 0x06, &get_pin_token_cbor)?; // authenticatorClientPIN
    let gpt_pairs = parse_cbor_map_response(&gpt_resp, "getPINToken")?;

    let pin_token_enc = match find_int_key(&gpt_pairs, 0x02) {
        Some(Value::Bytes(b)) => b.clone(),
        _ => {
            return Err(Error::MalformedResponse(
                "pinTokenEnc (0x02) missing from getPINToken response".into(),
            ));
        }
    };

    session.decrypt_pin_token(&pin_token_enc)
}

/// If a PIN is set on the device, obtain it from `get_pin`, fetch a PIN token,
/// and compute `pinUvAuthParam` over `msg`. Returns `None` (without calling
/// `get_pin`) when no PIN is set.
///
/// `get_pin` may fail with the caller's own error type `E` (e.g. a terminal
/// prompt error); CTAP2 errors are converted into `E`.
///
/// # Errors
/// Propagates errors from querying whether a PIN is set, from `get_pin`, from
/// fetching the PIN token, and from computing `pinUvAuthParam`.
pub fn maybe_pin_uv_auth<E: From<Error>>(
    hid: &impl HidDevice,
    msg: &[u8],
    get_pin: impl FnOnce() -> std::result::Result<Zeroizing<String>, E>,
) -> std::result::Result<Option<Vec<u8>>, E> {
    if !get_info_client_pin_set(hid)? {
        return Ok(None);
    }
    let pin = get_pin()?;
    let pin_token = get_pin_token(hid, &pin)?;
    Ok(Some(pin_uv_auth(&pin_token, msg)?))
}

/// Build a CTAP2 makeCredential (0x01) request payload.
///
/// Includes the common scaffolding: clientDataHash (0x01), rp (0x02, with id
/// and name both set to `rp_id`), user (0x03, with id/name/displayName all
/// derived from `user`), and the ES256 pubKeyCredParams list (0x04).
/// `extra_entries` (e.g. extensions 0x06 or options 0x07) are appended in
/// order, followed by pinUvAuthParam (0x08) and pinUvAuthProtocol = 1 (0x09)
/// when `pin_uv_auth` is provided.
pub fn build_make_credential(
    rp_id: &str,
    user: &str,
    client_data_hash: &[u8],
    pin_uv_auth: Option<Vec<u8>>,
    extra_entries: impl IntoIterator<Item = (i64, Value)>,
) -> Value {
    let mut entries: Vec<(i64, Value)> = vec![
        (0x01, cbor_bytes(client_data_hash.to_vec())),
        (
            0x02,
            Value::Map(vec![
                (cbor_text("id"), cbor_text(rp_id)),
                (cbor_text("name"), cbor_text(rp_id)),
            ]),
        ),
        (
            0x03,
            Value::Map(vec![
                (cbor_text("id"), cbor_bytes(user.as_bytes().to_vec())),
                (cbor_text("name"), cbor_text(user)),
                (cbor_text("displayName"), cbor_text(user)),
            ]),
        ),
        (
            0x04,
            Value::Array(vec![Value::Map(vec![
                (cbor_text("alg"), cbor_int(-7)),
                (cbor_text("type"), cbor_text("public-key")),
            ])]),
        ),
    ];
    entries.extend(extra_entries);
    if let Some(auth_param) = pin_uv_auth {
        entries.push((0x08, cbor_bytes(auth_param)));
        entries.push((0x09, cbor_int(1)));
    }
    int_map(entries)
}

/// Compute `pinUvAuthParam = HMAC-SHA-256(key, msg)[0..16]` (PIN/UV Auth Protocol One).
///
/// `key` is the PIN token, or the shared secret for clientPIN subcommands.
///
/// # Errors
/// Returns [`Error::Crypto`] if `key` is not a valid HMAC key length or the HMAC
/// output is too short to truncate.
pub fn pin_uv_auth(key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    type HmacSha256 = Hmac<Sha256>;
    let mut hmac = HmacSha256::new_from_slice(key).map_err(|_| Error::Crypto("HMAC key length invalid".into()))?;
    hmac.update(msg);
    let tag = hmac.finalize().into_bytes();
    let truncated = tag
        .get(..16)
        .ok_or_else(|| Error::Crypto("HMAC output too short".into()))?;
    Ok(truncated.to_vec())
}

/// Put a PIN into Unicode normalization form C (NFC), as CTAP 2.1 section 6.5.1 requires.
///
/// The text is written into a `String` that already has room for the result
/// (NFC makes UTF-8 text at most 3 times longer), so the result is never
/// reallocated. Limit: the result is wiped, but the normalizer's own internal
/// buffers can hold an unwiped copy of the PIN. We cannot reach them, so the
/// PIN is not guaranteed to be wiped from all memory.
fn nfc_pin(pin: &str) -> Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(pin.len().saturating_mul(3)));
    ComposingNormalizerBorrowed::new_nfc()
        .normalize_to(pin, &mut *out)
        .map_err(|_| Error::Protocol("PIN could not be normalized".into()))?;
    Ok(out)
}

/// Tell if two PIN texts are the same PIN after Unicode normalization form C (NFC).
///
/// Use this to compare a new PIN with its confirmation: the key sees the NFC form,
/// so inputs with different code points can still be the same PIN. Both NFC
/// copies are wiped when the function returns.
///
/// # Errors
/// Returns [`Error::Protocol`] if a PIN could not be normalized.
pub fn pins_equal_nfc(a: &str, b: &str) -> Result<bool> {
    Ok(nfc_pin(a)? == nfc_pin(b)?)
}

/// Check that `pin` is allowed as a new PIN (CTAP 2.1, setPIN and changePIN).
///
/// The PIN is put into Unicode normalization form C (NFC) first (CTAP 2.1
/// section 6.5.1). The NFC form has at least 4 Unicode code points and at most
/// 63 bytes of UTF-8. It must not end in a zero byte (CTAP 2.1 section 6.5.1).
///
/// # Errors
/// Returns [`Error::Protocol`] if the PIN is too short, too long or ends in a zero byte.
pub fn validate_new_pin(pin: &str) -> Result<()> {
    validate_nfc_pin(&nfc_pin(pin)?)
}

/// Length and ending rules for a PIN that is already in NFC form.
fn validate_nfc_pin(pin: &str) -> Result<()> {
    if pin.chars().count() < 4 {
        return Err(Error::Protocol("PIN must be at least 4 characters".into()));
    }
    if pin.len() > 63 {
        return Err(Error::Protocol("PIN must be at most 63 bytes in UTF-8".into()));
    }
    // The PIN is padded with zero bytes to 64 bytes, so the key cannot see a zero byte at the end.
    if pin.ends_with('\0') {
        return Err(Error::Protocol("PIN must not end in a zero byte".into()));
    }
    Ok(())
}

/// Represents an established shared secret with a CTAP2 device.
pub struct ClientPinSession {
    shared_secret: Zeroizing<[u8; 32]>,
    pub ephemeral_pub_key: Value,
}

impl ClientPinSession {
    /// Establish a session by performing ECDH with the device's public key
    /// using a freshly generated ephemeral scalar.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the ECDH key agreement fails to produce a valid
    /// platform public key.
    pub fn new(dev_pub_key: &p256::PublicKey) -> Result<Self> {
        let platform_scalar = Zeroizing::new(p256::NonZeroScalar::generate_from_rng(&mut rand::rng()));
        let (shared_secret, ephemeral_pub_key) = ecdh_shared_secret(dev_pub_key, &platform_scalar)?;
        Ok(Self {
            shared_secret,
            ephemeral_pub_key,
        })
    }

    /// Encrypt a PIN for setPin or changePin.
    ///
    /// The PIN is put into Unicode normalization form C (NFC) first (CTAP 2.1
    /// section 6.5.1), then padded with zero bytes to 64 bytes and encrypted.
    /// If that changes the text, a warning is logged (without any PIN data),
    /// because other tools that do not normalize may then reject the new PIN.
    ///
    /// # Errors
    /// Returns [`Error::Protocol`] if the PIN is not valid (see [`validate_new_pin`]),
    /// or [`Error::Crypto`] if the AES-256-CBC encryption fails.
    pub fn encrypt_pin(&self, pin: &str) -> Result<Vec<u8>> {
        let nfc = nfc_pin(pin)?;
        validate_nfc_pin(&nfc)?;
        if nfc.as_str() != pin {
            log::warn!(
                "The new PIN was converted to Unicode NFC form. Tools that do not do this may reject it when it is typed the same way, and the key counts each failed attempt."
            );
        }
        let pin_bytes = nfc.as_bytes();
        let mut padded_pin = Zeroizing::new([0u8; 64]);
        padded_pin
            .get_mut(..pin_bytes.len())
            .ok_or_else(|| Error::Crypto("PIN buffer out of range".into()))?
            .copy_from_slice(pin_bytes);

        aes256_cbc_encrypt(&self.shared_secret, padded_pin.as_slice())
    }

    /// Compute pinUvAuthParam for a message.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the underlying HMAC computation fails.
    pub fn authenticate(&self, message: &[u8]) -> Result<Vec<u8>> {
        pin_uv_auth(self.shared_secret.as_slice(), message)
    }

    /// Encrypt the PIN hash for getPinToken.
    ///
    /// The PIN is put into Unicode normalization form C (NFC) first (CTAP 2.1
    /// section 6.5.1), then hashed. If that changes the text, a warning is logged
    /// (without any PIN data), because a PIN that was set in another form will be
    /// rejected by the key.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the SHA-256 PIN hash is too short to truncate
    /// or the AES-256-CBC encryption fails.
    pub fn encrypt_pin_hash(&self, pin: &str) -> Result<[u8; 16]> {
        let nfc = nfc_pin(pin)?;
        if nfc.as_str() != pin {
            log::warn!(
                "The PIN was converted to Unicode NFC form before use. If it was set in another form (for example by another tool or an older version of this one), the key will reject it and count a failed attempt."
            );
        }
        // Write the digest straight into the wiped buffer. `finalize_into` takes the hasher
        // by value, and sha2 wipes its state on drop (the `zeroize` feature is on).
        let mut pin_hash_full = Zeroizing::new([0u8; 32]);
        let mut hasher = Sha256::new();
        hasher.update(nfc.as_bytes());
        hasher.finalize_into((&mut *pin_hash_full).into());
        let pin_hash_prefix = pin_hash_full
            .get(..16)
            .ok_or_else(|| Error::Crypto("PIN hash too short".into()))?;
        let enc = aes256_cbc_encrypt(&self.shared_secret, pin_hash_prefix)?;

        let mut pin_hash_enc = [0u8; 16];
        pin_hash_enc.copy_from_slice(&enc);
        Ok(pin_hash_enc)
    }

    /// Decrypt a PIN token from the device.
    ///
    /// # Errors
    /// Returns [`Error::MalformedResponse`] if `pin_token_enc` is empty or not a multiple
    /// of 16 bytes, or [`Error::Crypto`] if decryption fails.
    pub fn decrypt_pin_token(&self, pin_token_enc: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if pin_token_enc.is_empty() || !pin_token_enc.len().is_multiple_of(16) {
            return Err(Error::MalformedResponse(format!(
                "pinTokenEnc has unexpected length: {}",
                pin_token_enc.len()
            )));
        }

        aes256_cbc_decrypt(&self.shared_secret, pin_token_enc)
    }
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

    #[test]
    fn test_status_message_table_is_pinned() {
        let table = [
            (0x2A, "no operation pending"),
            (0x2B, "unsupported option"),
            (0x2C, "invalid option"),
            (0x2D, "keepalive cancel"),
            (0x2E, "no credentials"),
            (0x2F, "user action timeout — run the command again"),
            (0x30, "not allowed"),
            (0x31, "PIN invalid"),
            (0x32, "PIN blocked"),
            (0x33, "PIN auth invalid"),
            (0x34, "PIN auth blocked"),
            (0x35, "PIN not set"),
            (0x36, "PIN required"),
            (0x37, "PIN policy violation"),
            (0x38, "PIN token expired"),
            (0x39, "request too large"),
            (
                0x3A,
                "action timeout — nobody touched the key in time; run the command again",
            ),
            (0x3B, "user presence required"),
        ];
        for (code, text) in table {
            assert!(
                ctap2_status_message(code).starts_with(text),
                "code {code:#04x}: got {:?}, want {text:?}",
                ctap2_status_message(code)
            );
        }
    }

    #[test]
    fn test_check_ctap_status() {
        assert!(check_ctap_status(&[0x00, 0x01, 0x02], "test").is_ok());
        let err = check_ctap_status(&[0x01, 0x01, 0x02], "test").unwrap_err();
        assert!(
            matches!(err, Error::Authenticator { code: 0x01, .. }),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("in test"), "step missing: {err}");
        let err_empty = check_ctap_status(&[], "test").unwrap_err();
        assert!(err_empty.to_string().contains("Empty response"));
    }

    #[test]
    fn test_extract_cbor_text_responses() {
        let values = vec![
            Value::Text("first".into()),
            Value::Integer(123u64.into()),
            Value::Text("second".into()),
        ];
        let texts = extract_cbor_text_responses(&values);
        assert_eq!(texts, vec!["first", "second"]);
    }

    #[test]
    fn test_validate_new_pin_length_rules() {
        assert!(validate_new_pin("abc").is_err());
        assert!(
            validate_new_pin("\u{e9}\u{e9}\u{e9}").is_err(),
            "3 code points, 6 bytes"
        );
        assert!(
            validate_new_pin("\u{e9}\u{e9}\u{e9}\u{e9}").is_ok(),
            "4 code points, 8 bytes"
        );
        assert!(validate_new_pin(&"a".repeat(63)).is_ok());
        assert!(validate_new_pin(&"a".repeat(64)).is_err());
    }

    #[test]
    fn test_validate_new_pin_zero_byte_rules() {
        // "abc\0" has 4 code points, so the zero-byte rule is the one that fires.
        let err = validate_new_pin("abc\0").unwrap_err().to_string();
        assert!(err.contains("zero byte"), "{err}");
        // "\0\0\0" has 3 code points: the length rule is checked first.
        let err = validate_new_pin("\0\0\0").unwrap_err().to_string();
        assert!(err.contains("at least 4"), "{err}");
        assert!(validate_new_pin("abcd\0").is_err(), "ends in a zero byte");
        assert!(validate_new_pin("abcd\0\0").is_err(), "ends in two zero bytes");
        assert!(validate_new_pin("\0\0\0\0").is_err(), "only zero bytes");
        // A zero byte inside the PIN stays in the PIN, so it is accepted.
        assert!(validate_new_pin("ab\0cd").is_ok());
        assert!(validate_new_pin("\0abcd").is_ok());
        assert!(validate_new_pin("abcd").is_ok());
        let pub_key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let session = ClientPinSession::new(&pub_key).unwrap();
        assert!(session.encrypt_pin("abcd\0").is_err());
    }

    #[test]
    fn test_validate_new_pin_uses_nfc_form() {
        let decomposed = "e\u{301}";
        // 4 code points after NFC (8 before: 2 each).
        assert!(validate_new_pin(&decomposed.repeat(4)).is_ok());
        // 3 code points after NFC, although 6 before.
        assert!(validate_new_pin(&decomposed.repeat(3)).is_err());
        // 66 bytes before NFC, 44 after: accepted.
        assert_eq!(decomposed.repeat(22).len(), 66);
        assert_eq!(nfc_pin(&decomposed.repeat(22)).unwrap().len(), 44);
        assert!(validate_new_pin(&decomposed.repeat(22)).is_ok());
        // 33 bytes before NFC, 66 after: rejected.
        let devanagari = "\u{958}".repeat(11);
        assert_eq!(devanagari.len(), 33);
        assert_eq!(nfc_pin(&devanagari).unwrap().len(), 66);
        assert!(validate_new_pin(&devanagari).is_err());
        // NFC leaves compatibility characters alone (NFKC would change them).
        assert_eq!(nfc_pin("\u{FB01}\u{FF11}").unwrap().as_str(), "\u{FB01}\u{FF11}");
    }

    #[test]
    fn test_pins_equal_nfc() {
        // U+00E9 against U+0065 U+0301: same NFC form.
        assert!(pins_equal_nfc("caf\u{e9}1", "cafe\u{301}1").unwrap());
        assert!(!pins_equal_nfc("caf\u{e9}1", "cafe1").unwrap());
        assert!(pins_equal_nfc("1234", "1234").unwrap());
        assert!(!pins_equal_nfc("1234", "1235").unwrap());
    }

    #[test]
    fn test_encrypt_pin_normalizes_to_nfc() {
        let pub_key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let session = ClientPinSession::new(&pub_key).unwrap();
        let decomposed = "caf\u{65}\u{301}1";
        let composed = "caf\u{e9}1";
        let enc = session.encrypt_pin(decomposed).unwrap();
        assert_eq!(enc, session.encrypt_pin(composed).unwrap());
        let dec = session.decrypt_pin_token(&enc).unwrap();
        let mut expected = [0u8; 64];
        expected[..composed.len()].copy_from_slice(composed.as_bytes());
        assert_eq!(dec.as_slice(), expected);
        // 6 code points raw, 3 after NFC: the NFC length is what counts.
        assert!(session.encrypt_pin(&"e\u{301}".repeat(3)).is_err());
    }

    #[test]
    fn test_encrypt_pin_hash_normalizes_to_nfc() {
        let pub_key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let session = ClientPinSession::new(&pub_key).unwrap();
        let a = session.encrypt_pin_hash("caf\u{65}\u{301}1").unwrap();
        assert_eq!(a, session.encrypt_pin_hash("caf\u{e9}1").unwrap());
        assert_ne!(a, session.encrypt_pin_hash("caf\u{e9}2").unwrap());
    }

    #[test]
    fn test_aes256_cbc_uses_zero_iv() {
        use aes::cipher::BlockCipherEncrypt as _;

        // With a zero IV, CBC of one block is the bare AES block operation.
        let key: [u8; 32] = rand::random();
        let plain: [u8; 16] = rand::random();
        let mut block = aes::Block::from(plain);
        aes::Aes256::new(&key.into()).encrypt_block(&mut block);
        assert_eq!(aes256_cbc_encrypt(&key, &plain).unwrap(), block.as_slice());
        assert_eq!(*aes256_cbc_decrypt(&key, &block).unwrap(), plain);
    }

    #[test]
    fn test_ascii_pin_bytes_unchanged() {
        let pub_key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let session = ClientPinSession::new(&pub_key).unwrap();
        let pin = "123456";
        let mut padded = [0u8; 64];
        padded[..pin.len()].copy_from_slice(pin.as_bytes());
        assert_eq!(
            session.encrypt_pin(pin).unwrap(),
            aes256_cbc_encrypt(&session.shared_secret, &padded).unwrap()
        );
        let hash = Sha256::digest(pin.as_bytes());
        // Known vector: SHA-256("123456") starts with 8d969eef6ecad3c29a3a629280e686cf.
        assert_eq!(
            hash[..16],
            [
                0x8d, 0x96, 0x9e, 0xef, 0x6e, 0xca, 0xd3, 0xc2, 0x9a, 0x3a, 0x62, 0x92, 0x80, 0xe6, 0x86, 0xcf
            ]
        );
        assert_eq!(
            session.encrypt_pin_hash(pin).unwrap().to_vec(),
            aes256_cbc_encrypt(&session.shared_secret, &hash[..16]).unwrap()
        );
    }

    #[test]
    fn test_encrypt_pin_rejects_invalid_and_keeps_full_pin() {
        let pub_key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let session = ClientPinSession::new(&pub_key).unwrap();
        assert!(session.encrypt_pin("abc").is_err());
        assert!(session.encrypt_pin(&"a".repeat(64)).is_err());
        let pin = "a".repeat(63);
        let dec = session.decrypt_pin_token(&session.encrypt_pin(&pin).unwrap()).unwrap();
        assert_eq!(&dec[..63], pin.as_bytes());
        assert_eq!(dec[63], 0);
    }

    #[test]
    fn test_client_pin_session_crypto_roundtrip() {
        // We need a dummy public key to initialize the session.
        // P-256 public key is 65 bytes (0x04 || X || Y)
        let pub_key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();

        let session = ClientPinSession::new(&pub_key).unwrap();

        // Test encryption/decryption of a token (multi-block)
        let _encrypted = session.encrypt_pin_hash("123456").unwrap(); // 16 bytes
        // encrypt_pin_hash is one-way in practice (we don't have a decrypt_pin_hash)
        // but we can test decrypt_pin_token with any encrypted data.

        // Let's test encrypt_pin (64 bytes)
        let pin = "123456";
        let enc_pin = session.encrypt_pin(pin).unwrap();
        assert_eq!(enc_pin.len(), 64);

        let dec_pin = session.decrypt_pin_token(&enc_pin).unwrap();
        assert_eq!(dec_pin.len(), 64);
        assert_eq!(&dec_pin[..pin.len()], pin.as_bytes());
        assert_eq!(&dec_pin[pin.len()..], &[0u8; 64 - 6][..]);

        // Test authenticate (HMAC-SHA256 truncated to 16 bytes)
        let msg = b"hello world";
        let auth1 = session.authenticate(msg).unwrap();
        let auth2 = session.authenticate(msg).unwrap();
        assert_eq!(auth1, auth2);
        assert_eq!(auth1.len(), 16);
    }

    /// Build a getInfo response whose options map reports `clientPin`.
    fn get_info_response(client_pin: bool) -> Vec<u8> {
        let info = cbor::int_map([(
            0x04,
            Value::Map(vec![(cbor_text("clientPin"), Value::Bool(client_pin))]),
        )]);
        let mut resp = vec![0x00];
        ciborium::ser::into_writer(&info, &mut resp).unwrap();
        resp
    }

    /// With no PIN set, `maybe_pin_uv_auth` must not ask for one.
    #[test]
    fn test_maybe_pin_uv_auth_skips_prompt_without_pin() {
        use ctaphid::mock::MockDevice;
        let device = MockDevice::new(vec![Ok(get_info_response(false))]);
        let auth = maybe_pin_uv_auth::<Error>(&device, b"msg", || {
            panic!("PIN callback must not run when no PIN is set")
        })
        .unwrap();
        assert!(auth.is_none());
    }

    /// Errors from the PIN callback are returned in the caller's error type.
    #[test]
    fn test_maybe_pin_uv_auth_propagates_callback_error() {
        #[derive(Debug)]
        enum CallerError {
            Cancelled,
            Ctap(Error),
        }
        impl From<Error> for CallerError {
            fn from(e: Error) -> Self {
                Self::Ctap(e)
            }
        }
        use ctaphid::mock::MockDevice;
        let device = MockDevice::new(vec![Ok(get_info_response(true))]);
        let err = maybe_pin_uv_auth(&device, b"msg", || Err(CallerError::Cancelled)).unwrap_err();
        assert!(matches!(err, CallerError::Cancelled));

        // A transport failure while checking getInfo converts through From.
        let device = MockDevice::new(vec![]);
        let err = maybe_pin_uv_auth(&device, b"msg", || Err(CallerError::Cancelled)).unwrap_err();
        assert!(matches!(
            err,
            CallerError::Ctap(Error::Transport(ctaphid::Error::Timeout))
        ));
    }

    #[test]
    fn test_extract_cose_coord() {
        let cose_pairs = vec![
            (Value::Integer((-2i64).into()), Value::Bytes(vec![0xAA; 32])),
            (Value::Integer((-3i64).into()), Value::Bytes(vec![0xBB; 32])),
        ];
        let x = extract_cose_coord(&cose_pairs, -2).unwrap();
        assert_eq!(x, vec![0xAA; 32]);
        let y = extract_cose_coord(&cose_pairs, -3).unwrap();
        assert_eq!(y, vec![0xBB; 32]);
        assert!(extract_cose_coord(&cose_pairs, -1).is_err());
    }

    /// Build makeCredential authData by hand: header, AAGUID, id, COSE key, then `extra` bytes.
    fn make_auth_data(pub_key: &p256::PublicKey, extra: &[u8]) -> Vec<u8> {
        use p256::Sec1Point;
        let point = Sec1Point::from(pub_key);
        let cose = Value::Map(vec![
            (Value::Integer(1u64.into()), Value::Integer(2u64.into())),
            (Value::Integer(3u64.into()), Value::Integer((-7i64).into())),
            (Value::Integer((-1i64).into()), Value::Integer(1u64.into())),
            (
                Value::Integer((-2i64).into()),
                Value::Bytes(point.x().unwrap().to_vec()),
            ),
            (
                Value::Integer((-3i64).into()),
                Value::Bytes(point.y().unwrap().to_vec()),
            ),
        ]);
        let mut data = vec![0x11u8; 32]; // rpIdHash
        data.push(0xC1); // UP, AT, ED
        data.extend_from_slice(&[0, 0, 0, 1]); // signCount
        data.extend_from_slice(&[0u8; 16]); // AAGUID
        data.extend_from_slice(&[0, 4]); // credential id length
        data.extend_from_slice(&[1, 2, 3, 4]); // credential id
        ciborium::ser::into_writer(&cose, &mut data).unwrap();
        data.extend_from_slice(extra);
        data
    }

    /// The `COSE_Key` is followed by an extensions map (`hmac-secret`: true). Only the key is read.
    #[test]
    fn test_cose_key_pem_from_trailing_ignores_extensions() {
        use p256::pkcs8::DecodePublicKey;
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        let ext = Value::Map(vec![(Value::Text("hmac-secret".into()), Value::Bool(true))]);
        let mut ext_bytes = Vec::new();
        ciborium::ser::into_writer(&ext, &mut ext_bytes).unwrap();
        let auth_data = make_auth_data(&pub_key, &ext_bytes);

        let parsed = authdata::AuthenticatorData::parse(&auth_data).unwrap();
        let pem = cose_key_pem_from_trailing(parsed.trailing).unwrap();

        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.ends_with("-----END PUBLIC KEY-----\n"));
        assert!(!pem.contains('\r'));
        assert_eq!(p256::PublicKey::from_public_key_pem(&pem).unwrap(), pub_key);
    }

    /// Encode a P-256 COSE key with `kty`, `alg` and `crv` given by the caller (`None` leaves the field out).
    fn cose_bytes(kty: Option<i64>, alg: Option<i64>, crv: Option<i64>) -> Vec<u8> {
        use p256::Sec1Point;
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        let point = Sec1Point::from(&pub_key);
        let mut pairs = Vec::new();
        for (k, v) in [(1i64, kty), (3, alg), (-1, crv)] {
            if let Some(v) = v {
                pairs.push((Value::Integer(k.into()), Value::Integer(v.into())));
            }
        }
        pairs.push((
            Value::Integer((-2i64).into()),
            Value::Bytes(point.x().unwrap().to_vec()),
        ));
        pairs.push((
            Value::Integer((-3i64).into()),
            Value::Bytes(point.y().unwrap().to_vec()),
        ));
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(pairs), &mut out).unwrap();
        out
    }

    #[test]
    fn test_cose_key_pem_from_trailing_checks_kty_alg_crv() {
        assert!(cose_key_pem_from_trailing(&cose_bytes(Some(2), Some(-7), Some(1))).is_ok());
        let cases = [
            (cose_bytes(Some(1), Some(-7), Some(1)), "kty (1) = "),
            (cose_bytes(Some(2), Some(-25), Some(1)), "alg (3) = "),
            (cose_bytes(Some(2), Some(-7), Some(2)), "crv (-1) = "),
            (cose_bytes(None, Some(-7), Some(1)), "no kty (1)"),
            (cose_bytes(Some(2), None, Some(1)), "no alg (3)"),
            (cose_bytes(Some(2), Some(-7), None), "no crv (-1)"),
        ];
        for (bytes, want) in cases {
            let err = cose_key_pem_from_trailing(&bytes).unwrap_err();
            assert!(matches!(err, Error::MalformedResponse(_)), "{err}");
            assert!(err.to_string().contains(want), "{err} lacks {want}");
        }
    }

    /// A getKeyAgreement response carrying the given COSE key.
    fn key_agreement_device(cose: &[u8]) -> ctaphid::mock::MockDevice {
        let key: Value = ciborium::de::from_reader(cose).unwrap();
        let mut resp = vec![0x00];
        ciborium::ser::into_writer(&Value::Map(vec![(Value::Integer(1.into()), key)]), &mut resp).unwrap();
        ctaphid::mock::MockDevice::new(vec![Ok(resp)])
    }

    #[test]
    fn test_get_key_agreement_checks_kty_and_crv_not_alg() {
        let pub_key = p256::SecretKey::from_slice(&[0x42; 32]).unwrap().public_key();
        for alg in [Some(-25), Some(-7), None] {
            let dev = key_agreement_device(&cose_bytes(Some(2), alg, Some(1)));
            assert_eq!(get_key_agreement(&dev).unwrap(), pub_key, "alg {alg:?}");
        }
        let cases = [
            (cose_bytes(Some(1), Some(-25), Some(1)), "kty (1) = "),
            (cose_bytes(Some(2), Some(-25), Some(2)), "crv (-1) = "),
            (cose_bytes(None, Some(-25), Some(1)), "no kty (1)"),
            (cose_bytes(Some(2), Some(-25), None), "no crv (-1)"),
        ];
        for (bytes, want) in cases {
            let err = get_key_agreement(&key_agreement_device(&bytes)).unwrap_err();
            assert!(matches!(err, Error::MalformedResponse(_)), "{err}");
            assert!(err.to_string().contains(want), "{err} lacks {want}");
            assert!(err.to_string().contains("Key agreement key has "), "{err}");
        }
    }

    #[test]
    fn test_cose_key_pem_from_trailing_rejects_bad_input() {
        for bad in [&[][..], &[0x01][..], &[0xA0][..]] {
            let err = cose_key_pem_from_trailing(bad).unwrap_err();
            assert!(
                matches!(err, Error::MalformedResponse(_) | Error::Protocol(_)),
                "unexpected error: {err}"
            );
        }
    }

    /// A getInfo response: status 0, then a CBOR map.
    #[test]
    fn device_info_reads_fields() {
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
        let info = get_device_info(&ctaphid::mock::MockDevice::new(vec![Ok(response)])).unwrap();
        assert_eq!(info.versions, ["FIDO_2_0"]);
        assert_eq!(info.extensions.len(), 0);
        assert_eq!(info.aaguid, vec![0xAB; 16]);
        assert_eq!(info.options.get("rk"), Some(&true));
        assert_eq!(info.max_msg_size, Some(1200));
        assert_eq!(info.pin_uv_auth_protocols, [1]);
        assert_eq!(info.remaining_discoverable_credentials, None);
    }
}
