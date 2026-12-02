use std::path::Path;
use std::time::Duration;

use crate::commands::restart::{RECONNECT_INTERVAL, retry_open, wait_for_normal_key};
use crate::error::{Result, SoloError};
use solo_ctaphid::HidDevice;
use solo1::firmware::{FirmwareJson, FirmwareVersion, LAST_BOOTLOADER_WITH_19_PAGES, check_application_range};

/// Wait after entering the bootloader, so the old firmware is gone before the first open.
const RECONNECT_SETTLE: Duration = Duration::from_millis(1500);

/// Compare the version the key reports after the restart with the release tag that was written.
///
/// The tag has the same form as the version (`4.1.5`, a leading `v` is allowed). A firmware file
/// from the user has no version, so `tag` is `None` and nothing is checked. A tag that is not a
/// version is logged and skipped.
///
/// # Errors
/// Returns an error that names both versions if they differ.
fn check_restart_version(tag: Option<&str>, reported: &FirmwareVersion) -> Result<()> {
    let Some(tag) = tag else { return Ok(()) };
    let expected = match FirmwareVersion::parse(tag) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("Could not compare the firmware version: release tag {tag:?} is not a version ({e}).");
            return Ok(());
        }
    };
    if expected == *reported {
        return Ok(());
    }
    Err(SoloError::FirmwareError(format!(
        "The firmware was written and the key restarted, but it reports version {reported}, not {expected} \
         (release {tag}). Run `solo key version` and check the key."
    )))
}

/// Update the device firmware.
///
/// After the key enters the bootloader, this reconnects to the same serial
/// number and keeps trying for up to `timeout`. The caller passes the serial of `hid` when
/// `--serial` is absent (see `serial_for_reopen`), so a second key plugged in during the update
/// cannot make the reopens ambiguous.
///
/// # Errors
/// Returns an error if the firmware cannot be loaded from the given file or
/// downloaded from GitHub, if the release contains no firmware asset, if the
/// firmware JSON is malformed, if reconnecting in bootloader mode fails, if
/// selecting the signature fails, if writing the firmware fails, if the key
/// does not answer as a normal key again within `timeout` after the write, or
/// if the key restarts with another version than the downloaded release.
pub fn cmd_update(
    hid: &impl HidDevice,
    firmware_file: Option<&Path>,
    serial: Option<&str>,
    timeout: Duration,
) -> Result<()> {
    use crate::github::GITHUB_API;
    use solo1::firmware::FIRMWARE_RELEASES_REPO;

    let mut release_tag = None;
    let fw_json = if let Some(path) = firmware_file {
        crate::errln!("Loading firmware from {}", path.display());
        FirmwareJson::from_file(path)?
    } else {
        let (fw_json, tag) = download_latest(GITHUB_API, FIRMWARE_RELEASES_REPO)?;
        release_tag = Some(tag);
        fw_json
    };

    // Check before the key enters the bootloader, against the widest area any bootloader accepts.
    // `run_update` checks again with the version the key reports. It decodes the firmware again.
    let (flash_start, firmware_bytes) = fw_json.firmware_binary()?;
    check_application_range(
        [(flash_start, firmware_bytes.len())],
        Some(&LAST_BOOTLOADER_WITH_19_PAGES),
    )?;

    run_update(
        hid,
        &fw_json,
        release_tag.as_deref(),
        RECONNECT_SETTLE,
        timeout,
        || solo1::open(serial, timeout),
        || wait_for_normal_key(serial, timeout),
    )
}

/// Download the firmware JSON of the latest release of `repo` from the API at `base_url`.
/// Returns it with the release tag.
///
/// # Errors
/// The download errors of [`cmd_update`].
fn download_latest(base_url: &str, repo: &str) -> Result<(FirmwareJson, String)> {
    use crate::github::{download_url, fetch_latest_release};
    use solo1::firmware::is_firmware_asset;

    crate::errln!("Fetching latest firmware from GitHub...");
    let release = fetch_latest_release(base_url, repo)?;
    outln!("Latest release: {}", release.tag_name);
    let asset = release
        .find_asset(is_firmware_asset)
        .ok_or_else(|| SoloError::FirmwareError("No firmware JSON in release".into()))?;
    asset.check_size()?;
    crate::errln!("Downloading: {}", asset.name);
    let bytes = download_url(&asset.browser_download_url)?;
    let json_str =
        String::from_utf8(bytes).map_err(|e| SoloError::FirmwareError(format!("Firmware JSON UTF-8 error: {e}")))?;
    Ok((serde_json::from_str(&json_str)?, release.tag_name))
}

/// The steps of the update after the firmware is loaded.
///
/// `open` opens the key in bootloader mode and `wait` waits for the restart. They are
/// arguments so that a test can pass fake devices. `settle` is the pause before the first `open`.
///
/// # Errors
/// The errors of [`cmd_update`] from the bootloader step on.
fn run_update<B: HidDevice, E: std::fmt::Display + Into<SoloError>>(
    hid: &impl HidDevice,
    fw_json: &FirmwareJson,
    release_tag: Option<&str>,
    settle: Duration,
    timeout: Duration,
    open: impl FnMut() -> std::result::Result<B, E>,
    wait: impl FnOnce() -> Result<FirmwareVersion>,
) -> Result<()> {
    use crate::commands::program::{select_signature, write_firmware};
    use solo1::crypto::sha256_hex;
    use solo1::protocol::CMD_ENTER_BOOT;

    let (flash_start, firmware_bytes) = fw_json.firmware_binary()?;
    outln!("Firmware size: {} bytes", firmware_bytes.len());
    outln!("Flash start:   0x{flash_start:08X}");
    outln!("Firmware SHA-256: {}", sha256_hex(&firmware_bytes));

    // Enter bootloader mode. CMD_ENTER_BOOT (0x51) is a direct firmware vendor command —
    // not wrapped in CMD_BOOT. Device reboots immediately so no response is expected.
    crate::errln!("Entering bootloader mode...");
    let _ = hid.send(CMD_ENTER_BOOT, &[]);

    // Reconnect in bootloader mode. The device needs time to re-enumerate; the old firmware
    // has the same VID/PID, so wait before the first open.
    crate::errln!("Reconnecting...");
    std::thread::sleep(settle);
    let bl_hid = retry_open(RECONNECT_INTERVAL, timeout, open, |msg, level| {
        log::log!(level, "Could not reconnect yet: {msg}. Trying again...");
    })
    .map_err(Into::into)?;

    // Query bootloader version to select the correct signature.
    // The key is in bootloader mode but nothing is written yet, so the application is intact.
    let signature = select_signature(&bl_hid, fw_json, flash_start, firmware_bytes.len()).map_err(|e| match e {
        SoloError::FirmwareError(m) => SoloError::FirmwareError(format!(
            "{m}\nThe key is still in bootloader mode. Unplug it and plug it in again."
        )),
        other => other,
    })?;
    log::debug!(
        "Using signature ({} bytes): {}",
        signature.len(),
        hex::encode(&signature)
    );

    // Write firmware in 256-byte chunks, then verify via CMD_DONE
    write_firmware(
        &bl_hid,
        flash_start,
        &firmware_bytes,
        &signature,
        "Verifying and finalizing...",
    )?;

    // CMD_DONE only means the bootloader accepted the image. The key still has to restart.
    // The key is about to restart. An open handle to the old device is of no use and may
    // get in the way of the next open on some systems.
    drop(bl_hid);
    crate::errln!("Waiting for the key to restart...");
    let version = wait()?;
    check_restart_version(release_tag, &version)?;
    outln!("The key restarted with firmware {version}.");
    outln!("Firmware update complete!");
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use solo_ctaphid::mock::MockDevice;
    use std::cell::RefCell;
    use std::rc::Rc;

    const V415: FirmwareVersion = FirmwareVersion::new(4, 1, 5);

    #[test]
    fn matching_tag_passes() {
        check_restart_version(Some("4.1.5"), &V415).unwrap();
        check_restart_version(Some("v4.1.5"), &V415).unwrap();
    }

    #[test]
    fn different_version_is_an_error_naming_both() {
        let text = check_restart_version(Some("4.1.5"), &FirmwareVersion::new(4, 1, 4))
            .unwrap_err()
            .to_string();
        assert!(text.contains("4.1.4") && text.contains("4.1.5"), "{text}");
        assert!(text.contains("was written"), "{text}");
    }

    #[test]
    fn unparseable_tag_is_skipped() {
        check_restart_version(Some("nightly"), &V415).unwrap();
    }

    #[test]
    fn user_file_is_not_checked() {
        check_restart_version(None, &V415).unwrap();
    }

    type Log = Rc<RefCell<Vec<&'static str>>>;

    /// A mock that writes the step of every call, and of its drop, into a shared log.
    struct Recorder {
        inner: MockDevice,
        log: Log,
        log_drop: bool,
    }

    impl Drop for Recorder {
        fn drop(&mut self) {
            if self.log_drop {
                self.log.borrow_mut().push("close");
            }
        }
    }

    impl HidDevice for Recorder {
        fn recv_timeout(&self, _cmd: u8, _timeout: std::time::Duration) -> solo_ctaphid::Result<Vec<u8>> {
            Err(solo_ctaphid::Error::Timeout)
        }

        fn send_recv(&self, cmd: u8, data: &[u8]) -> solo_ctaphid::Result<Vec<u8>> {
            // The first byte of a bootloader packet is the bootloader command.
            let step = match (cmd, data.first()) {
                (solo1::protocol::CMD_BOOT, Some(&solo1::protocol::CMD_VERSION)) => "version",
                (solo1::protocol::CMD_BOOT, Some(&solo1::protocol::CMD_WRITE)) => "write",
                (solo1::protocol::CMD_BOOT, Some(&solo1::protocol::CMD_DONE)) => "done",
                _ => "other",
            };
            self.log.borrow_mut().push(step);
            self.inner.send_recv(cmd, data)
        }
        fn send(&self, cmd: u8, data: &[u8]) -> solo_ctaphid::Result<()> {
            if cmd == solo1::protocol::CMD_ENTER_BOOT {
                self.log.borrow_mut().push("enter_boot");
            }
            self.inner.send(cmd, data)
        }
    }

    fn recorder(log: &Log, replies: Vec<solo_ctaphid::Result<Vec<u8>>>, log_drop: bool) -> Recorder {
        Recorder {
            inner: MockDevice::new(replies),
            log: Rc::clone(log),
            log_drop,
        }
    }

    /// Replies for: bootloader version, one write, done. The first byte is the status.
    fn good_replies() -> Vec<solo_ctaphid::Result<Vec<u8>>> {
        vec![Ok(vec![0, 3, 0, 0]), Ok(vec![0]), Ok(vec![0])]
    }

    /// Run the flow with a 10 byte firmware (one write chunk) and no pause.
    fn run(
        log: &Log,
        tag: Option<&str>,
        open_ok: bool,
        replies: Vec<solo_ctaphid::Result<Vec<u8>>>,
        restarted: FirmwareVersion,
    ) -> Result<()> {
        let fw = solo1::firmware::create_firmware_json(&[0xAB; 10], &[0x01; 64]);
        let old_key = recorder(log, vec![], false);
        let mut bl = open_ok.then(|| recorder(log, replies, true));
        let open_log = Rc::clone(log);
        let wait_log = Rc::clone(log);
        run_update(
            &old_key,
            &fw,
            tag,
            Duration::ZERO,
            Duration::ZERO,
            move || {
                open_log.borrow_mut().push("open");
                bl.take().ok_or_else(|| SoloError::DeviceError("no key".into()))
            },
            move || {
                wait_log.borrow_mut().push("wait");
                Ok(restarted)
            },
        )
    }

    #[test]
    fn steps_run_in_order_and_the_key_is_closed_before_the_wait() {
        let log = Log::default();
        run(&log, Some("4.1.5"), true, good_replies(), V415).unwrap();
        assert_eq!(
            *log.borrow(),
            ["enter_boot", "open", "version", "write", "done", "close", "wait"]
        );
    }

    #[test]
    fn restart_version_is_checked_after_the_wait() {
        let log = Log::default();
        let text = run(&log, Some("4.1.5"), true, good_replies(), FirmwareVersion::new(4, 1, 4))
            .unwrap_err()
            .to_string();
        assert!(text.contains("4.1.4") && text.contains("4.1.5"), "{text}");
        assert_eq!(log.borrow().last(), Some(&"wait"));
    }

    #[test]
    fn no_write_and_no_wait_when_the_key_does_not_open() {
        let log = Log::default();
        let err = run(&log, None, false, good_replies(), V415).unwrap_err();
        assert!(err.to_string().contains("no key"), "{err}");
        assert_eq!(*log.borrow(), ["enter_boot", "open"]);
    }

    #[test]
    fn data_past_the_flash_is_refused_before_the_key_enters_the_bootloader() {
        let dir = tempfile::tempdir().unwrap();
        let hex = b":020000040804EE\n:0100000001FE\n:00000001FF\n";
        let json = solo1::firmware::create_firmware_json(hex, &[0x01; 64]);
        let path = dir.path().join("past.json");
        std::fs::write(&path, serde_json::to_string(&json).unwrap()).unwrap();
        let log = Log::default();
        let key = recorder(&log, vec![], false);

        let err = cmd_update(&key, Some(&path), Some("no-such-serial"), Duration::ZERO).unwrap_err();

        assert!(err.to_string().contains("Nothing was written"), "{err}");
        assert!(log.borrow().is_empty(), "{:?}", log.borrow());
    }

    /// A raw image from the start of the write area up to `end`.
    fn image_ending_at(dir: &tempfile::TempDir, end: u32) -> std::path::PathBuf {
        let len = usize::try_from(end.saturating_sub(solo1::firmware::APPLICATION_START_ADDR)).unwrap();
        let json = solo1::firmware::create_firmware_json(&vec![0xAB; len], &[0x01; 64]);
        let path = dir.path().join("edge.json");
        std::fs::write(&path, serde_json::to_string(&json).unwrap()).unwrap();
        path
    }

    #[test]
    fn data_that_only_an_old_bootloader_accepts_passes_the_early_check() {
        let dir = tempfile::tempdir().unwrap();
        // Ends at 0x0803_6000: past the end for new bootloaders (0x0803_5FF8), inside for 2.5.3.
        let path = image_ending_at(&dir, 0x0803_6000);
        let log = Log::default();
        let key = recorder(&log, vec![], false);

        // The key is told to enter the bootloader, then the reopen fails.
        cmd_update(&key, Some(&path), Some("no-such-serial"), Duration::ZERO).unwrap_err();

        assert_eq!(*log.borrow(), ["enter_boot"]);
    }

    #[test]
    fn data_outside_the_area_of_every_bootloader_is_refused_before_the_bootloader() {
        let dir = tempfile::tempdir().unwrap();
        let path = image_ending_at(&dir, 0x0803_6801);
        let log = Log::default();
        let key = recorder(&log, vec![], false);

        let err = cmd_update(&key, Some(&path), Some("no-such-serial"), Duration::ZERO)
            .unwrap_err()
            .to_string();

        // The key was not told to enter the bootloader, so there is no hint about it.
        assert!(!err.contains("Unplug"), "{err}");
        assert!(log.borrow().is_empty(), "{:?}", log.borrow());
    }

    #[test]
    fn refusal_after_the_version_read_says_the_key_is_still_in_bootloader_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = image_ending_at(&dir, 0x0803_6000);
        let fw = FirmwareJson::from_file(&path).unwrap();
        let log = Log::default();
        let old_key = recorder(&log, vec![], false);
        // Only the version reply (4.1.5): a write would fail with another error.
        let mut bl = Some(recorder(&log, vec![Ok(vec![0, 4, 1, 5])], true));
        let err = run_update(
            &old_key,
            &fw,
            None,
            Duration::ZERO,
            Duration::ZERO,
            move || bl.take().ok_or_else(|| SoloError::DeviceError("no key".into())),
            || panic!("must not wait after a refused firmware"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("Nothing was written"), "{err}");
        assert!(err.contains("Unplug it and plug it in again"), "{err}");
        assert!(!log.borrow().contains(&"write"), "{:?}", log.borrow());
    }

    #[test]
    fn no_wait_when_the_write_fails() {
        let log = Log::default();
        // The write is answered with a bootloader error status.
        let replies = vec![Ok(vec![0, 3, 0, 0]), Ok(vec![1])];
        let err = run(&log, None, true, replies, V415).unwrap_err().to_string();
        // After a write the application may be erased, so replugging would not help.
        assert!(!err.contains("Unplug"), "{err}");
        assert!(!log.borrow().contains(&"wait"), "{:?}", log.borrow());
    }

    /// Serve a release with one asset `name` (declared `size`, content `file`) on 127.0.0.1.
    /// Returns the API base URL. The server answers every request until the test ends.
    fn release_server(name: &str, size: u64, file: Vec<u8>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let release = format!(
            r#"{{"tag_name":"4.1.5","assets":[{{"name":"{name}","browser_download_url":"{base}/files/fw.bin","size":{size}}}]}}"#
        );
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                    head.extend_from_slice(&byte);
                }
                let (status, body) = if head.starts_with(b"GET /repos/o/r/releases/latest ") {
                    ("200 OK", release.as_bytes())
                } else if head.starts_with(b"GET /files/fw.bin ") {
                    ("200 OK", file.as_slice())
                } else {
                    ("404 Not Found", &[][..])
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(body);
            }
        });
        base
    }

    #[test]
    fn download_latest_returns_the_json_and_the_tag() {
        let json = r#"{"firmware":"AAAA","signature":"BBBB"}"#;
        let base = release_server("firmware-4.1.5.json", 0, json.into());
        let (fw, tag) = download_latest(&base, "o/r").unwrap();
        assert_eq!(tag, "4.1.5");
        assert_eq!((fw.firmware.as_str(), fw.signature.as_str()), ("AAAA", "BBBB"));
    }

    #[test]
    fn download_latest_without_a_firmware_asset() {
        let base = release_server("firmware.hex", 0, vec![]);
        let err = download_latest(&base, "o/r").unwrap_err();
        assert!(err.to_string().contains("No firmware JSON in release"), "{err}");
    }

    #[test]
    fn download_latest_rejects_an_asset_that_is_too_large() {
        let base = release_server("fw.json", u64::MAX, vec![]);
        let err = download_latest(&base, "o/r").unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[test]
    fn download_latest_rejects_a_body_that_is_not_utf8() {
        let base = release_server("fw.json", 0, vec![0xFF, 0xFE]);
        let err = download_latest(&base, "o/r").unwrap_err();
        assert!(err.to_string().contains("Firmware JSON UTF-8 error"), "{err}");
    }

    #[test]
    fn download_latest_rejects_a_body_that_is_not_json() {
        let base = release_server("fw.json", 0, b"not json".to_vec());
        let err = download_latest(&base, "o/r").unwrap_err();
        assert!(matches!(err, SoloError::JsonError(_)), "{err}");
    }
}
