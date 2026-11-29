//! PIN prompts for `set-pin` and `change-pin`.
//!
//! Limit: every PIN read by `rpassword::prompt_password` is put into a `Zeroizing`
//! wrapper, so the final buffer is wiped. But `rpassword` 7.5.5 pushes the typed
//! characters one at a time into a `String`. When that `String` grows, its text can
//! move to a new block, and the old block is freed without being wiped. So the PIN
//! is not guaranteed to be wiped from all memory. The terminal and the kernel also
//! hold the typed PIN, and no program can wipe those.
//!
//! `rpassword` 7.5.5 also puts the UTF-8 bytes of each non-ASCII character in a heap
//! `Vec` (`utf8_buf` in `src/utf8.rs`) that is never wiped.

use crate::error::{Result, SoloError};
use solo_ctap2::cbor::{cbor_bytes, cbor_int, int_map};
use solo_ctaphid::HidDevice;
use zeroize::Zeroizing;

/// Change the existing PIN (prompts for old and new PIN).
///
/// Implements CTAP2 authenticatorClientPIN changePin (spec section 6.5.5.6):
///   1. getKeyAgreement (subcommand 0x02) to get device's public key
///   2. Generate ephemeral P-256 keypair
///   3. ECDH + SHA-256 to derive shared secret
///   4. AES-256-CBC encrypt SHA-256(old_pin)[0..16] → pinHashEnc
///   5. AES-256-CBC encrypt padded new PIN → newPinEnc
///   6. HMAC-SHA-256(shared_secret, newPinEnc || pinHashEnc)[0..16] → pinUvAuthParam
///   7. changePin (subcommand 0x04) with keyAgreement, pinUvAuthParam, newPinEnc, pinHashEnc
///
/// # Errors
/// Returns an error if a PIN prompt cannot be read, if the new PINs do not
/// match, if the new PIN is too short, too long or ends in a zero byte, if key agreement or
/// encryption fails, or if the changePin command is rejected by the device.
pub fn cmd_change_pin(hid: &impl HidDevice) -> Result<()> {
    let old_pin = Zeroizing::new(rpassword::prompt_password("Current PIN: ").map_err(SoloError::IoError)?);
    let new_pin = Zeroizing::new(rpassword::prompt_password("New PIN: ").map_err(SoloError::IoError)?);
    let confirm_pin = Zeroizing::new(rpassword::prompt_password("Confirm new PIN: ").map_err(SoloError::IoError)?);

    if !solo_ctap2::pins_equal_nfc(&new_pin, &confirm_pin)? {
        return Err(SoloError::ProtocolError("PINs do not match".into()));
    }
    solo_ctap2::validate_new_pin(&new_pin)?;

    let dev_pub_key = solo_ctap2::get_key_agreement(hid)?;
    let session = solo_ctap2::ClientPinSession::new(&dev_pub_key)?;

    let pin_hash_enc = session.encrypt_pin_hash(&old_pin)?;
    let new_pin_enc = session.encrypt_pin(&new_pin)?;

    let mut auth_msg = new_pin_enc.clone();
    auth_msg.extend_from_slice(&pin_hash_enc);
    let pin_uv_auth_param = session.authenticate(&auth_msg)?;

    let change_pin_cbor = int_map([
        (0x01, cbor_int(1)),                       // pinUvAuthProtocol = 1
        (0x02, cbor_int(4)),                       // subCommand = changePin (0x04)
        (0x03, session.ephemeral_pub_key),         // keyAgreement
        (0x04, cbor_bytes(pin_uv_auth_param)),     // pinUvAuthParam (16 bytes)
        (0x05, cbor_bytes(new_pin_enc)),           // newPinEnc (64 bytes)
        (0x06, cbor_bytes(pin_hash_enc.to_vec())), // pinHashEnc (16 bytes)
    ]);

    // authenticatorClientPIN (0x06)
    let change_pin_response = solo_ctap2::ctap2_call(hid, 0x06, &change_pin_cbor)?;
    solo_ctap2::check_ctap_status(&change_pin_response, "changePin")?;

    println!("PIN changed successfully.");
    Ok(())
}

/// Set PIN on an unpinned key (prompts for new PIN).
///
/// Implements CTAP2 authenticatorClientPIN setPin (spec section 6.5.5.5):
///   1. getKeyAgreement (subcommand 0x02) to get device's public key
///   2. Generate ephemeral P-256 keypair
///   3. ECDH + SHA-256 to derive shared secret
///   4. AES-256-CBC encrypt padded PIN → newPinEnc
///   5. HMAC-SHA-256(shared_secret, newPinEnc)[0..16] → pinUvAuthParam
///   6. setPin (subcommand 0x03) with keyAgreement, pinUvAuthParam, newPinEnc
///
/// # Errors
/// Returns an error if a PIN prompt cannot be read, if the new PINs do not
/// match, if the PIN is too short, too long or ends in a zero byte, if key
/// agreement or encryption fails, or if the setPin command is rejected by the device.
pub fn cmd_set_pin(hid: &impl HidDevice) -> Result<()> {
    let new_pin = Zeroizing::new(rpassword::prompt_password("New PIN: ").map_err(SoloError::IoError)?);
    let confirm_pin = Zeroizing::new(rpassword::prompt_password("Confirm PIN: ").map_err(SoloError::IoError)?);

    if !solo_ctap2::pins_equal_nfc(&new_pin, &confirm_pin)? {
        return Err(SoloError::ProtocolError("PINs do not match".into()));
    }
    solo_ctap2::validate_new_pin(&new_pin)?;

    let dev_pub_key = solo_ctap2::get_key_agreement(hid)?;
    let session = solo_ctap2::ClientPinSession::new(&dev_pub_key)?;

    let new_pin_enc = session.encrypt_pin(&new_pin)?;
    let pin_uv_auth_param = session.authenticate(&new_pin_enc)?;

    let set_pin_cbor = int_map([
        (0x01, cbor_int(1)),                   // pinUvAuthProtocol = 1
        (0x02, cbor_int(3)),                   // subCommand = setPin
        (0x03, session.ephemeral_pub_key),     // keyAgreement
        (0x04, cbor_bytes(pin_uv_auth_param)), // pinUvAuthParam
        (0x05, cbor_bytes(new_pin_enc)),       // newPinEnc
    ]);

    // authenticatorClientPIN (0x06)
    let set_pin_response = solo_ctap2::ctap2_call(hid, 0x06, &set_pin_cbor)?;
    solo_ctap2::check_ctap_status(&set_pin_response, "setPin")?;

    println!("PIN set successfully.");
    Ok(())
}
