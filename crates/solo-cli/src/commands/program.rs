//! `program` subcommand: bootloader, DFU.
use std::path::Path;
use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};
use sha2::{Digest, Sha256};

use crate::commands::restart::wait_for_normal_key;
use crate::error::{Result, SoloError};
use solo_ctaphid::HidDevice;
use solo1::bootloader;
use solo1::dfu::DfuDevice;
use solo1::firmware::{self, FirmwareJson, FirmwareVersion, check_application_range, check_flash_range};

/// Write `firmware` to the device starting at `base_addr` with a progress bar,
/// then send `CMD_DONE` with `signature` so the bootloader verifies and reboots.
///
/// The device must already be in bootloader mode. `finalize_msg` is printed
/// between the write loop and `CMD_DONE` (callers use different wording).
///
/// # Errors
/// Returns an error if the progress-bar template is invalid, or if any
/// bootloader write or the final `CMD_DONE` command fails.
pub fn write_firmware(
    hid: &impl HidDevice,
    base_addr: u32,
    firmware: &[u8],
    signature: &[u8],
    finalize_msg: &str,
) -> Result<()> {
    let pb = ProgressBar::new(0);
    let style = ProgressStyle::default_bar()
        .template("[{elapsed_precise}] {bar:40.cyan/blue} {bytes}/{total_bytes} {msg}")
        .map_err(|e| SoloError::ProtocolError(format!("progress template: {e}")))?
        .progress_chars("##-");
    pb.set_style(style);

    bootloader::write_firmware_chunks(hid, base_addr, firmware, |done, total| {
        pb.set_length(u64::try_from(total).unwrap_or(u64::MAX));
        pb.set_position(u64::try_from(done).unwrap_or(u64::MAX));
    })?;
    pb.finish_with_message("written");

    crate::errln!("{finalize_msg}");
    bootloader::finish_firmware(hid, signature)?;
    Ok(())
}

/// Read the bootloader version, report it, check that the firmware lies in the
/// area that bootloader accepts for writes, and pick the matching signature.
///
/// The check cannot be bypassed: the key refuses data outside the area or writes
/// it to another address, and an image that starts inside the area and runs past
/// its end is refused only after the first write has erased the application.
/// Call this before the first write.
///
/// # Errors
/// Returns an error if the firmware lies outside the write area of the
/// bootloader, or if signature selection fails (a malformed version
/// constraint, or a signature that is not valid websafe base64).
pub fn select_signature(hid: &impl HidDevice, fw: &FirmwareJson, flash_start: u32, len: usize) -> Result<Vec<u8>> {
    let version = firmware::read_bootloader_version(hid);
    if let Some(v) = &version {
        crate::errln!("Bootloader version: {v}");
    } else {
        crate::errln!("Could not read bootloader version; using default signature.");
    }
    check_application_range([(flash_start, len)], version.as_ref())?;
    Ok(fw.signature_for_bootloader(version.as_ref())?)
}

/// Program via the Solo bootloader (firmware.json format).
/// The device must already be in bootloader mode when this is called.
///
/// After the write, the key restarts. This waits until it answers as a normal key again,
/// for at most `timeout`, and prints its firmware version. `serial` selects the key to wait for.
/// The caller passes the serial of `hid` when `--serial` is absent
/// (see `serial_for_reopen`), so a second key plugged in during the wait cannot make it ambiguous.
///
/// # Errors
/// Returns an error if the firmware JSON cannot be loaded or parsed, if
/// selecting the signature fails, if writing the firmware fails, or if the key
/// does not answer as a normal key again within `timeout` after the write.
pub fn cmd_program_bootloader(
    hid: impl HidDevice,
    firmware_json: &Path,
    serial: Option<&str>,
    timeout: Duration,
) -> Result<()> {
    program_bootloader_then(hid, firmware_json, || wait_for_normal_key(serial, timeout))
}

/// Write the firmware, close the device, then run `wait` and print the version it returns.
/// `wait` is not run if the write fails.
fn program_bootloader_then(
    hid: impl HidDevice,
    firmware_json: &Path,
    wait: impl FnOnce() -> Result<FirmwareVersion>,
) -> Result<()> {
    log::debug!("Loading firmware JSON: {}", firmware_json.display());
    let fw = FirmwareJson::from_file(firmware_json)?;
    let (flash_start, firmware_bytes) = fw.firmware_binary()?;

    outln!("Firmware size: {} bytes", firmware_bytes.len());
    outln!("Flash start:   0x{flash_start:08X}");
    log::debug!("Firmware SHA256: {}", hex::encode(Sha256::digest(&firmware_bytes)));

    // Read the bootloader version before writing. The version decides which
    // signature to use and which addresses the key accepts. The BootVersion command also clears the bootloader's
    // internal has_erased flag, so sending it after writes start would erase
    // the application again. The Python tool uses the same order.
    let signature = select_signature(&hid, &fw, flash_start, firmware_bytes.len())?;
    log::debug!("Signature ({} bytes): {}", signature.len(), hex::encode(&signature));

    write_firmware(&hid, flash_start, &firmware_bytes, &signature, "Finalizing firmware...")?;

    // CMD_DONE only means the bootloader accepted the image. The key still has to restart.
    // An open handle to the old device is of no use and may get in the way of the next open.
    drop(hid);
    crate::errln!("Waiting for the key to restart...");
    let version = wait()?;
    outln!("The key restarted with firmware {version}.");
    outln!("Done.");
    Ok(())
}

/// The error for a failed readback after `program dfu`. It says what state the
/// key is in and what to do, because the flash was already erased and written.
fn readback_error(e: solo1::Error) -> SoloError {
    let reason = match e {
        solo1::Error::Device(m) => m,
        other => other.to_string(),
    };
    SoloError::FirmwareError(format!(
        "{reason}\nThe flash was erased and written, but the readback did not confirm the firmware. \
         The key is still in ST DFU mode. Run `solo program dfu` again, and do not run \
         `solo program aux leave-dfu` until it passes."
    ))
}

/// Program via ST DFU (firmware.hex format).
///
/// `serial` is the USB serial of the ST DFU device.
///
/// # Errors
/// Returns an error if the HEX file cannot be parsed, if no single DFU device
/// can be chosen or opened, if DFU programming fails, or if the flash read back differs from the firmware.
pub fn cmd_program_dfu(firmware_hex: &Path, serial: Option<&str>, bypass_strict_flash_checks: bool) -> Result<()> {
    use solo1::firmware::parse_hex_file;

    crate::errln!("Parsing firmware HEX file: {}", firmware_hex.display());
    let (base_addr, firmware_bytes) = parse_hex_file(firmware_hex)?;
    check_flash_range([(base_addr, firmware_bytes.len())], bypass_strict_flash_checks)?;
    outln!(
        "Base address: 0x{:08X}, size: {} bytes",
        base_addr,
        firmware_bytes.len()
    );

    crate::errln!("Opening ST DFU device (VID=0x0483, PID=0xDF11)...");
    let dfu = DfuDevice::open(serial)?;
    crate::errln!("Opened ST DFU device, serial: {}", dfu.serial_label());

    crate::errln!("Programming {} bytes via DFU...", firmware_bytes.len());
    let pb = ProgressBar::new(0);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("[{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} chunks")
            .map_err(|e| SoloError::FirmwareError(format!("Progress bar style error: {e}")))?
            .progress_chars("##-"),
    );
    dfu.program(base_addr, &firmware_bytes, |done, total| {
        pb.set_length(u64::try_from(total).unwrap_or(u64::MAX));
        pb.set_position(u64::try_from(done).unwrap_or(u64::MAX));
    })?;
    pb.finish_with_message("Done");

    crate::errln!("Verifying: reading the flash back...");
    dfu.verify(base_addr, &firmware_bytes).map_err(readback_error)?;
    outln!("Firmware readback verified.");
    outln!("DFU programming complete.");
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use solo_ctaphid::mock::MockDevice;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A mock that records when it is dropped.
    struct DropFlag {
        inner: MockDevice,
        dropped: Rc<Cell<bool>>,
    }

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.dropped.set(true);
        }
    }

    impl HidDevice for DropFlag {
        fn recv_timeout(&self, _cmd: u8, _timeout: std::time::Duration) -> solo_ctaphid::Result<Vec<u8>> {
            Err(solo_ctaphid::Error::Timeout)
        }

        fn send_recv(&self, cmd: u8, data: &[u8]) -> solo_ctaphid::Result<Vec<u8>> {
            self.inner.send_recv(cmd, data)
        }
        fn send(&self, cmd: u8, data: &[u8]) -> solo_ctaphid::Result<()> {
            self.inner.send(cmd, data)
        }
    }

    /// Firmware file with 10 bytes: one write chunk.
    fn firmware_file(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let json = solo1::firmware::create_firmware_json(&[0xAB; 10], &[0x01; 64]);
        let path = dir.path().join("fw.json");
        std::fs::write(&path, serde_json::to_string(&json).unwrap()).unwrap();
        path
    }

    /// Replies for: bootloader version, one write, done. The first byte is the status.
    fn good_replies() -> Vec<solo_ctaphid::Result<Vec<u8>>> {
        vec![Ok(vec![0, 3, 0, 0]), Ok(vec![0]), Ok(vec![0])]
    }

    fn device(replies: Vec<solo_ctaphid::Result<Vec<u8>>>) -> (DropFlag, Rc<Cell<bool>>) {
        let dropped = Rc::new(Cell::new(false));
        let dev = DropFlag {
            inner: MockDevice::new(replies),
            dropped: Rc::clone(&dropped),
        };
        (dev, dropped)
    }

    #[test]
    fn waits_after_write_with_device_closed() {
        let dir = tempfile::tempdir().unwrap();
        let (dev, dropped) = device(good_replies());
        let mut waited = false;
        program_bootloader_then(dev, &firmware_file(&dir), || {
            waited = true;
            assert!(dropped.get(), "the device must be closed before the wait");
            Ok(FirmwareVersion::new(4, 1, 5))
        })
        .unwrap();
        assert!(waited);
    }

    #[test]
    fn wait_error_is_returned() {
        let dir = tempfile::tempdir().unwrap();
        let (dev, _) = device(good_replies());
        let r = program_bootloader_then(dev, &firmware_file(&dir), || {
            Err(SoloError::FirmwareError("did not restart".into()))
        });
        assert!(r.unwrap_err().to_string().contains("did not restart"));
    }

    #[test]
    fn no_wait_when_write_fails() {
        let dir = tempfile::tempdir().unwrap();
        // The write is answered with a bootloader error status.
        let (dev, _) = device(vec![Ok(vec![0, 3, 0, 0]), Ok(vec![1])]);
        let r = program_bootloader_then(dev, &firmware_file(&dir), || {
            panic!("must not wait after a failed write")
        });
        assert!(r.is_err());
    }

    /// A firmware file with one HEX byte at `0x0804_0000`, just past the flash.
    fn past_flash_file(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let hex = b":020000040804EE\n:0100000001FE\n:00000001FF\n";
        let json = solo1::firmware::create_firmware_json(hex, &[0x01; 64]);
        let path = dir.path().join("past.json");
        std::fs::write(&path, serde_json::to_string(&json).unwrap()).unwrap();
        path
    }

    #[test]
    fn data_outside_the_write_area_is_refused_after_the_version_and_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        // Only the version reply: a write would fail with another error.
        let (dev, _) = device(vec![Ok(vec![0, 3, 0, 0])]);
        let r = program_bootloader_then(dev, &past_flash_file(&dir), || {
            panic!("must not wait after a refused firmware")
        });
        let text = r.unwrap_err().to_string();
        assert!(
            text.contains("0x08005000..0x08035FF8") && text.contains("Nothing was written"),
            "{text}"
        );
    }

    #[test]
    fn write_area_follows_the_bootloader_version() {
        let dir = tempfile::tempdir().unwrap();
        // A raw image from the start of the area that ends 8 bytes past the end for new bootloaders.
        let len = usize::try_from(firmware::application_end_addr(None) - firmware::APPLICATION_START_ADDR).unwrap() + 8;
        let json = solo1::firmware::create_firmware_json(&vec![0xAB; len], &[0x01; 64]);
        let path = dir.path().join("edge.json");
        std::fs::write(&path, serde_json::to_string(&json).unwrap()).unwrap();
        let (new, _) = device(vec![Ok(vec![0, 3, 0, 0])]);
        program_bootloader_then(new, &path, || panic!("refused")).unwrap_err();
        // The version, one reply for each write chunk, and done.
        let mut replies = vec![Ok(vec![0, 2, 5, 3])];
        replies.extend((0..=len.div_ceil(solo1::bootloader::CHUNK_SIZE)).map(|_| Ok(vec![0])));
        let (old, _) = device(replies);
        program_bootloader_then(old, &path, || Ok(FirmwareVersion::new(2, 5, 3))).unwrap();
    }

    #[test]
    fn dfu_refuses_data_past_the_flash_before_opening_a_device() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("past.hex");
        std::fs::write(&path, ":020000040804EE\n:0100000001FE\n:00000001FF\n").unwrap();
        let text = cmd_program_dfu(&path, Some("no-such-serial"), false)
            .unwrap_err()
            .to_string();
        assert!(text.contains("outside the flash"), "{text}");
    }

    #[test]
    fn test_readback_error_message_reads_well() {
        let e = readback_error(solo1::Error::Device(
            "Flash readback differs from the firmware at address 0x08000803: wrote 0x01, read 0x00".into(),
        ));
        let shown = format!("Error: {e}");
        assert_eq!(shown.matches("error").count(), 1, "{shown}");
        assert!(shown.contains("0x08000803"), "{shown}");
        assert!(shown.contains("Run `solo program dfu` again"), "{shown}");
        assert!(shown.contains("do not run `solo program aux leave-dfu`"), "{shown}");
    }
}
