use std::io::Write;

use crate::error::{Result, SoloError};
use solo_ctaphid::HidDevice;
use solo1::protocol::CMD_RNG;

/// Write the hex string from [`cmd_rng_hexbytes`] to `out`, as text or as JSON.
///
/// # Errors
/// Returns an error if serializing or writing the output fails.
pub fn write_rng_hex(hex: String, json: bool, mut out: impl Write) -> Result<()> {
    if json {
        crate::output::write_json(&mut out, &crate::output::RngOutput { bytes: hex })
    } else {
        outln!(out, "{hex}");
        Ok(())
    }
}

/// Get `n` random bytes from the device and return them as a hex string.
///
/// The RNG vendor command is 0x60 on both Solo 1 and Solo 2. Solo 1 honours
/// the requested count; Solo 2 ignores it and always returns 57 bytes, so
/// this keeps asking until it has `n` bytes.
///
/// # Errors
/// Returns an error if `n` exceeds 255, if a device request fails, or if the
/// device returns no data.
pub fn cmd_rng_hexbytes(hid: &impl HidDevice, n: usize) -> Result<String> {
    if n > 255 {
        return Err(SoloError::ProtocolError(format!(
            "Number of bytes must be between 0 and 255, you passed {n}"
        )));
    }
    let mut collected: Vec<u8> = Vec::with_capacity(n);
    while collected.len() < n {
        let remaining = n.saturating_sub(collected.len());
        let request = [u8::try_from(remaining).map_err(|_| SoloError::ProtocolError("Byte count exceeds 255".into()))?];
        let response = hid.send_recv(CMD_RNG, &request)?;
        if response.is_empty() {
            return Err(SoloError::ProtocolError("RNG returned no data".into()));
        }
        let take = response.len().min(remaining);
        let slice = response
            .get(..take)
            .ok_or_else(|| SoloError::ProtocolError("RNG response slice out of range".into()))?;
        collected.extend_from_slice(slice);
    }
    Ok(hex::encode(collected))
}

/// Stream raw random bytes to stdout.
///
/// Runs until the reader of stdout closes the pipe (for example
/// `solo key rng raw | head -c 4096`), then returns `Ok(())`.
///
/// # Errors
/// Returns an error if a device request fails or if writing to or flushing
/// stdout fails for any reason other than a closed pipe.
pub fn cmd_rng_raw(hid: &impl HidDevice) -> Result<()> {
    let stdout = std::io::stdout();
    stream_rng(hid, &mut stdout.lock())
}

/// Copies random bytes from the device to `out` until the pipe closes.
///
/// # Errors
/// Returns an error if a device request fails or if writing to or flushing
/// `out` fails for any reason other than `BrokenPipe`, which ends the loop
/// with `Ok(())`.
fn stream_rng(hid: &impl HidDevice, out: &mut impl Write) -> Result<()> {
    loop {
        let request = [64u8];
        let response = hid.send_recv(CMD_RNG, &request)?;
        match out.write_all(&response).and_then(|()| out.flush()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Feed entropy to /dev/random (Linux only) using RNDADDENTROPY ioctl.
///
/// Uses the RNDADDENTROPY ioctl (0x40085203) to properly inform the kernel
/// of the entropy being added, instead of only writing bytes. The struct
/// sent to the ioctl is: `entropy_count` (i32) | `buf_size` (i32) | `data` (bytes).
/// `entropy_count` is the byte count times 2. This assumes 2 bits of entropy
/// per byte, which is a low estimate.
///
/// # Errors
/// Returns an error if the device request fails, if the entropy byte counts
/// cannot be represented as `i32`, or if opening `/dev/random` or issuing the
/// `RNDADDENTROPY` ioctl fails.
#[cfg(target_os = "linux")]
pub fn cmd_rng_feedkernel(hid: &impl HidDevice) -> Result<()> {
    use std::fs::File;
    use std::os::unix::io::AsRawFd;

    const ENTROPY_INFO: &str = "/proc/sys/kernel/random/entropy_avail";
    const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
    const COUNT: usize = 64;
    const ENTROPY_BITS_PER_BYTE: i32 = 2;

    let before = std::fs::read_to_string(ENTROPY_INFO).unwrap_or_else(|_| "unknown".into());
    outln!("Entropy before: {}", before.trim());

    let count_u8 = u8::try_from(COUNT).map_err(|_| SoloError::ProtocolError("Count exceeds 255".into()))?;
    let request = [count_u8];
    let response = hid.send_recv(CMD_RNG, &request)?;
    let take = response.len().min(COUNT);
    let data = response
        .get(..take)
        .ok_or_else(|| SoloError::ProtocolError("RNG response slice out of range".into()))?;

    // Build rand_pool_info struct: entropy_count (i32), buf_size (i32), buf (bytes)
    let capacity = 8usize
        .checked_add(data.len())
        .ok_or_else(|| SoloError::ProtocolError("Entropy buffer capacity overflow".into()))?;
    let mut buf = Vec::with_capacity(capacity);
    let buf_size: i32 =
        i32::try_from(data.len()).map_err(|_| SoloError::ProtocolError("Entropy buffer size overflow".into()))?;
    let entropy_count: i32 = buf_size
        .checked_mul(ENTROPY_BITS_PER_BYTE)
        .ok_or_else(|| SoloError::ProtocolError("Entropy count overflow".into()))?;
    buf.extend_from_slice(&entropy_count.to_ne_bytes());
    buf.extend_from_slice(&buf_size.to_ne_bytes());
    buf.extend_from_slice(data);

    let dev_random = File::options().write(true).open("/dev/random")?;
    let ret = unsafe { libc::ioctl(dev_random.as_raw_fd(), RNDADDENTROPY, buf.as_ptr()) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let after = std::fs::read_to_string(ENTROPY_INFO).unwrap_or_else(|_| "unknown".into());
    outln!("Entropy after:  {}", after.trim());
    Ok(())
}

/// Feed entropy to the kernel RNG (Linux only).
///
/// # Errors
/// Always returns an error: feeding kernel entropy is unsupported on non-Linux
/// platforms.
#[cfg(not(target_os = "linux"))]
pub const fn cmd_rng_feedkernel(_hid: &impl HidDevice) -> Result<()> {
    Err(SoloError::UnsupportedPlatform)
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
    use crate::error::SoloError;
    use solo_ctaphid::mock::MockDevice;

    struct FailWriter(std::io::ErrorKind);
    impl Write for FailWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(self.0))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Accepts every write but fails on flush, like a line-buffered stdout.
    struct FlushFailWriter;
    impl Write for FlushFailWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    /// A `BrokenPipe` that only shows up in flush also ends the stream quietly.
    #[test]
    fn test_stream_rng_broken_pipe_on_flush_is_ok() {
        let device = MockDevice::new(vec![Ok(vec![1, 2, 3])]);
        stream_rng(&device, &mut FlushFailWriter).unwrap();
    }

    /// A closed stdout pipe ends the stream quietly.
    #[test]
    fn test_stream_rng_broken_pipe_is_ok() {
        let device = MockDevice::new(vec![Ok(vec![1, 2, 3])]);
        let mut out = FailWriter(std::io::ErrorKind::BrokenPipe);
        stream_rng(&device, &mut out).unwrap();
    }

    /// Any other write error is still returned.
    #[test]
    fn test_stream_rng_other_io_error_is_err() {
        let device = MockDevice::new(vec![Ok(vec![1, 2, 3])]);
        let mut out = FailWriter(std::io::ErrorKind::PermissionDenied);
        assert!(stream_rng(&device, &mut out).is_err());
    }

    // ── write_rng_hex ────────────────────────────────────────────────────────

    #[test]
    fn test_write_rng_hex_text_and_json() {
        let mut out = Vec::new();
        write_rng_hex("0a1b".into(), false, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "0a1b\n");

        let mut out = Vec::new();
        write_rng_hex("0a1b".into(), true, &mut out).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v, serde_json::json!({ "bytes": "0a1b" }));
        assert_eq!(out.last(), Some(&b'\n'));
    }

    // ── cmd_rng_hexbytes ─────────────────────────────────────────────────────

    /// Device returns N bytes; the result must be a lowercase hex string of length 2*N.
    #[test]
    fn test_cmd_rng_hexbytes_valid_response() {
        let rng_bytes = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let device = MockDevice::new(vec![Ok(rng_bytes)]);
        let hex = cmd_rng_hexbytes(&device, 4).unwrap();
        assert_eq!(hex, "deadbeef");
        assert_eq!(hex.len(), 8); // 4 bytes × 2 hex chars each
    }

    /// Device returns more bytes than requested: only the first n are hex-encoded.
    #[test]
    fn test_cmd_rng_hexbytes_truncates_to_n() {
        // Device returns 8 bytes, but we only asked for 4
        let rng_bytes = vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let device = MockDevice::new(vec![Ok(rng_bytes)]);
        let hex = cmd_rng_hexbytes(&device, 4).unwrap();
        assert_eq!(hex, "01020304");
    }

    /// count=0 edge case: device returns empty bytes, result is an empty hex string.
    #[test]
    fn test_cmd_rng_hexbytes_count_zero() {
        // When n=0, the device is called with request=[0x00]; it returns empty bytes.
        let device = MockDevice::new(vec![Ok(vec![])]);
        let hex = cmd_rng_hexbytes(&device, 0).unwrap();
        assert_eq!(hex, "");
    }

    /// n=255 is the largest accepted count: validation passes and the device is queried.
    #[test]
    fn test_cmd_rng_hexbytes_boundary_255_accepted() {
        let rng_bytes = vec![0x42u8; 255];
        let device = MockDevice::new(vec![Ok(rng_bytes)]);
        let hex = cmd_rng_hexbytes(&device, 255).unwrap();
        assert_eq!(hex.len(), 510); // 255 bytes × 2 hex chars each
    }

    /// A device that returns fewer bytes than asked (Solo 2 always returns 57)
    /// is queried again until `n` bytes are collected.
    #[test]
    fn test_cmd_rng_hexbytes_collects_across_responses() {
        let device = MockDevice::new(vec![Ok(vec![0x01, 0x02, 0x03]), Ok(vec![0x04, 0x05, 0x06])]);
        let hex = cmd_rng_hexbytes(&device, 5).unwrap();
        assert_eq!(hex, "0102030405");
    }

    /// An empty response for a non-zero request is an error, not a hang.
    #[test]
    fn test_cmd_rng_hexbytes_empty_response_errors() {
        let device = MockDevice::new(vec![Ok(vec![])]);
        let err = cmd_rng_hexbytes(&device, 4).unwrap_err();
        assert!(matches!(err, SoloError::ProtocolError(_)));
    }

    /// n > 255 must be rejected before any device communication.
    #[test]
    fn test_cmd_rng_hexbytes_n_too_large() {
        // Queue is empty — if the device were called, we'd get Timeout.
        // The validation must fire before any send_recv is attempted.
        let device = MockDevice::new(vec![]);
        let err = cmd_rng_hexbytes(&device, 256).unwrap_err();
        assert!(matches!(err, SoloError::ProtocolError(_)));
        let msg = err.to_string();
        assert!(msg.contains("256"), "error should mention the bad value: {msg}");
    }

    /// Device timeout propagates as `SoloError::Timeout`.
    #[test]
    fn test_cmd_rng_hexbytes_timeout() {
        let device = MockDevice::new(vec![]);
        let err = cmd_rng_hexbytes(&device, 8).unwrap_err();
        assert!(matches!(err, SoloError::Timeout));
    }

    /// Hex output uses lowercase letters.
    #[test]
    fn test_cmd_rng_hexbytes_hex_is_lowercase() {
        let rng_bytes = vec![0xAB, 0xCD, 0xEF];
        let device = MockDevice::new(vec![Ok(rng_bytes)]);
        let hex = cmd_rng_hexbytes(&device, 3).unwrap();
        assert_eq!(hex, "abcdef");
        assert!(hex.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }
}
