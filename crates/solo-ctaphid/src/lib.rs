//! CTAPHID (FIDO CTAP over USB HID) framing and transport.
//!
//! Device-neutral. Vendor commands for specific authenticators are built on
//! top of [`HidDevice`] in their own crates (e.g. `solo1`).
//!
//! With the `test-util` feature, `mock::MockDevice` is available to other
//! crates' tests.
pub mod error;
pub mod frame;
pub mod hid;
pub mod protocol;

/// Trait abstracting the send/receive interface of a CTAP HID device.
///
/// Command functions take `&impl HidDevice` (or `&mut impl HidDevice`)
/// instead of a concrete `&HidTransport`. This lets tests use `MockDevice`
/// without a physical device.
pub trait HidDevice {
    /// Send a command with payload, receive and return the response payload.
    ///
    /// # Errors
    /// Returns an error if the device transaction fails, e.g. an I/O error or a
    /// timeout waiting for the response.
    fn send_recv(&self, cmd: u8, data: &[u8]) -> crate::Result<Vec<u8>>;

    /// Send a command with payload without waiting for a response.
    ///
    /// # Errors
    /// Returns an error if sending the command to the device fails.
    fn send(&self, cmd: u8, data: &[u8]) -> crate::Result<()>;

    /// Wait up to `timeout` for the response to an earlier [`send`](Self::send) of `cmd`.
    ///
    /// # Errors
    /// Returns [`Error::Timeout`] if no response arrives in time, or the transport error
    /// if reading fails or the key answers with a CTAPHID error.
    fn recv_timeout(&self, cmd: u8, timeout: std::time::Duration) -> crate::Result<Vec<u8>>;
}

// CTAPHID protocol constants
pub use protocol::{
    CTAPHID_BROADCAST_CID, CTAPHID_CBOR, CTAPHID_INIT, CTAPHID_MSG, CTAPHID_PING, CTAPHID_VENDOR_FIRST, CTAPHID_WINK,
    FIDO_USAGE, FIDO_USAGE_PAGE, HID_REPORT_SIZE,
};

// Frame types and helpers
pub use frame::{CTAPHID_MAX_PAYLOAD, CtapHidFrame, FramePayload, build_ctaphid_frames, reassemble_frames};

// Device communication
pub use hid::{DeviceFilter, HidDeviceInfo, HidIds, HidTransport, list_devices};

pub use error::{Error, Result};

#[cfg(any(test, feature = "test-util"))]
pub mod mock {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::HidDevice;

    /// A mock HID device for unit testing.
    ///
    /// Responses are queued when the mock is created. `send_recv` returns them
    /// in order. When the queue is empty, `send_recv` returns
    /// `Err(Error::Timeout)`. `send` always succeeds.
    ///
    /// Every `send_recv` and `send` call is recorded in `requests` as the
    /// command byte and the data, in order, so tests can check what was sent.
    pub struct MockDevice {
        pub responses: RefCell<VecDeque<crate::Result<Vec<u8>>>>,
        pub requests: RefCell<Vec<(u8, Vec<u8>)>>,
    }

    impl MockDevice {
        #[must_use]
        pub fn new(responses: Vec<crate::Result<Vec<u8>>>) -> Self {
            Self {
                responses: RefCell::new(responses.into()),
                requests: RefCell::new(Vec::new()),
            }
        }
    }

    impl HidDevice for MockDevice {
        fn recv_timeout(&self, _cmd: u8, _timeout: std::time::Duration) -> crate::Result<Vec<u8>> {
            Err(crate::Error::Timeout)
        }

        fn send_recv(&self, cmd: u8, data: &[u8]) -> crate::Result<Vec<u8>> {
            self.requests.borrow_mut().push((cmd, data.to_vec()));
            self.responses
                .borrow_mut()
                .pop_front()
                .unwrap_or(Err(crate::Error::Timeout))
        }

        fn send(&self, cmd: u8, data: &[u8]) -> crate::Result<()> {
            self.requests.borrow_mut().push((cmd, data.to_vec()));
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn records_every_request_in_order() {
            let dev = MockDevice::new(vec![Ok(vec![0x00])]);
            assert_eq!(dev.send_recv(0x10, &[1, 2]).ok(), Some(vec![0x00]));
            assert!(dev.send(0x11, &[3]).is_ok());
            assert!(dev.send_recv(0x12, &[]).is_err());
            assert_eq!(
                *dev.requests.borrow(),
                [(0x10, vec![1, 2]), (0x11, vec![3]), (0x12, vec![])]
            );
        }
    }
}
