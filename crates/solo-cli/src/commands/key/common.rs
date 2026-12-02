use crate::error::{Result, SoloError};
use solo_ctaphid::HidDevice;
use zeroize::Zeroizing;

/// Tell whether a key with this USB product name is in the bootloader.
///
/// The bootloader also answers the version query, with its own version, so the
/// product name is the only way to tell. A missing product name counts as a
/// normal key.
#[must_use]
pub fn is_bootloader(product: Option<&str>) -> bool {
    product.is_some_and(|p| p.contains("Bootloader"))
}

/// Add a `--host` hint to a "no credentials" (0x2E) getAssertion error. Other errors pass through.
///
/// The step and the code stay as they were, so `matches!` checks and the exit code do not change.
#[must_use]
pub fn with_host_hint(e: SoloError, host: &str) -> SoloError {
    match e {
        SoloError::AuthenticatorError {
            step,
            code: 0x2E,
            message,
        } => SoloError::AuthenticatorError {
            step,
            code: 0x2E,
            message: format!("{message} for this id and host '{host}'. Was it made with another --host?"),
        },
        other => other,
    }
}

/// Prompt for the device PIN without echoing it, rejecting an empty entry.
///
/// The PIN is wiped when the returned value is dropped, but not from all memory:
/// `rpassword` leaves unwiped copies while it reads the text. See the note at the top
/// of `pin.rs` for the details.
///
/// Add retry logic, PIN caching or a minimum PIN length here. This is the one place to do it.
///
/// # Errors
/// Returns [`SoloError::IoError`] if the PIN prompt fails, or
/// [`SoloError::ProtocolError`] if the entered PIN is empty.
pub fn prompt_pin() -> Result<Zeroizing<String>> {
    let pin = super::tty::prompt_secret("Enter PIN: ")?;
    if pin.is_empty() {
        return Err(SoloError::ProtocolError("PIN is required".into()));
    }
    Ok(pin)
}

/// Prompt for the PIN and acquire a PIN token from the device.
///
/// # Errors
/// Returns an error if [`prompt_pin`] fails, or propagates errors from the
/// getPINToken flow.
pub fn prompt_and_get_pin_token(hid: &impl HidDevice) -> Result<Zeroizing<Vec<u8>>> {
    Ok(solo_ctap2::get_pin_token(hid, &prompt_pin()?)?)
}

/// Print `prompt` and require the user to type exactly "yes" to continue.
///
/// Returns `Ok(true)` if the user typed "yes" (trimmed), `Ok(false)` for any
/// other input, and `Err` only on I/O failure.
///
/// # Errors
/// Returns an error if reading a line from standard input fails.
pub fn confirm(prompt: &str) -> Result<bool> {
    crate::errln!("{prompt}");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).map_err(SoloError::IoError)?;
    Ok(is_confirmed(&input))
}

/// Returns true only if `input`, after trimming whitespace, is exactly "yes".
fn is_confirmed(input: &str) -> bool {
    input.trim() == "yes"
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
    use super::is_confirmed;

    #[test]
    fn test_is_confirmed_accepts_trimmed_yes() {
        for input in ["yes", "yes\n", "yes\r\n", " yes ", "\tyes\n"] {
            assert!(is_confirmed(input), "{input:?} should confirm");
        }
    }

    #[test]
    fn test_is_confirmed_rejects_everything_else() {
        for input in ["Yes", "YES", "y", "no", "n", "", "yess", "yes please"] {
            assert!(!is_confirmed(input), "{input:?} should not confirm");
        }
    }
}
