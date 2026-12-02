//! CTAP2 authenticatorReset (0x07): factory reset the key.
use crate::{Result, check_ctap_status};
use ctaphid::{CTAPHID_CBOR, HidDevice};

/// Send CTAP2 authenticatorReset (0x07) and check the status byte.
///
/// Some keys refuse with 0x30 (not allowed) when the reset comes too late
/// after power-up; a Solo 1 (firmware 4.1.5) has no such limit. When nobody
/// touched the key, a Solo 1 answers 0x3A (action timeout); other keys may
/// answer 0x2F.
///
/// # Errors
/// Returns an error on a transport failure, [`crate::Error::MalformedResponse`] if the response is empty, or
/// [`crate::Error::Authenticator`] if the status byte is non-zero.
pub fn reset(hid: &impl HidDevice) -> Result<()> {
    let response = hid.send_recv(CTAPHID_CBOR, &[0x07u8])?;
    check_ctap_status(&response, "reset")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]
    use super::*;
    use crate::Error;
    use ctaphid::mock::MockDevice;

    /// The request is the bare command byte 0x07 on `CTAPHID_CBOR`.
    #[test]
    fn test_reset_request() {
        let device = MockDevice::new(vec![Ok(vec![0x00])]);
        reset(&device).unwrap();
        assert_eq!(*device.requests.borrow(), [(CTAPHID_CBOR, vec![0x07])]);
    }

    /// A refused reset (status 0x30, not allowed) must be an error.
    #[test]
    fn test_reset_refused() {
        let device = MockDevice::new(vec![Ok(vec![0x30])]);
        let err = reset(&device).unwrap_err();
        assert!(matches!(err, Error::Authenticator { code: 0x30, .. }), "{err}");
        assert!(err.to_string().contains("in reset"), "{err}");
    }

    /// Status 0x00 means the key accepted the reset.
    #[test]
    fn test_reset_ok() {
        let device = MockDevice::new(vec![Ok(vec![0x00])]);
        assert!(reset(&device).is_ok());
    }
}
