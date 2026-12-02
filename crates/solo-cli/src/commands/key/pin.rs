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

use super::tty::prompt_secret;
use crate::error::{Result, SoloError};
use solo_ctaphid::HidDevice;

/// Change the existing PIN (prompts for old and new PIN).
///
/// The protocol is `ctap2::client_pin::change_pin`.
///
/// # Errors
/// Returns an error if a PIN prompt cannot be read, if the new PINs do not
/// match, if the new PIN is too short, too long or ends in a zero byte, if key agreement or
/// encryption fails, or if the changePin command is rejected by the device.
pub fn cmd_change_pin(hid: &impl HidDevice) -> Result<()> {
    let old_pin = prompt_secret("Current PIN: ")?;
    let new_pin = prompt_secret("New PIN: ")?;
    let confirm_pin = prompt_secret("Confirm new PIN: ")?;

    if !ctap2::pins_equal_nfc(&new_pin, &confirm_pin)? {
        return Err(SoloError::ProtocolError("PINs do not match".into()));
    }
    ctap2::client_pin::change_pin(hid, &old_pin, &new_pin)?;

    outln!("PIN changed successfully.");
    Ok(())
}

/// Set PIN on an unpinned key (prompts for new PIN).
///
/// The protocol is `ctap2::client_pin::set_pin`.
///
/// # Errors
/// Returns an error if a PIN prompt cannot be read, if the new PINs do not
/// match, if the PIN is too short, too long or ends in a zero byte, if key
/// agreement or encryption fails, or if the setPin command is rejected by the device.
pub fn cmd_set_pin(hid: &impl HidDevice) -> Result<()> {
    let new_pin = prompt_secret("New PIN: ")?;
    let confirm_pin = prompt_secret("Confirm PIN: ")?;

    if !ctap2::pins_equal_nfc(&new_pin, &confirm_pin)? {
        return Err(SoloError::ProtocolError("PINs do not match".into()));
    }
    ctap2::client_pin::set_pin(hid, &new_pin)?;

    outln!("PIN set successfully.");
    Ok(())
}
