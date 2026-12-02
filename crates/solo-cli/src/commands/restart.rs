//! Wait for the key to restart after a firmware write.

use std::time::{Duration, Instant};

use super::key::common::is_bootloader;
use super::key::get_device_version;
use crate::error::{Result, SoloError};
use solo_ctaphid::HidDeviceInfo;
use solo1::firmware::FirmwareVersion;

/// Pause between attempts to reconnect to the key.
pub const RECONNECT_INTERVAL: Duration = Duration::from_millis(500);

/// I/O timeout for the version query in each attempt after a firmware write.
/// The init handshake in `open` has its own fixed 5 second limit.
const RESTART_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

/// Call `open` until it succeeds or `total` has passed.
///
/// Sleeps `interval` after each failed attempt. Tries at least once. One
/// attempt can run past `total` by however long that attempt takes.
///
/// Each failed attempt that will be tried again is logged at debug level only, as
/// `{what}: {error}`, because a key that is slow to come back is normal. The error from
/// the last attempt is not logged. It is returned, so the caller shows it once.
///
/// # Errors
/// Returns the error of the last attempt when the time is up.
pub fn retry_open<T, E: std::fmt::Display>(
    interval: Duration,
    total: Duration,
    open: impl FnMut() -> std::result::Result<T, E>,
    what: &str,
) -> std::result::Result<T, E> {
    let start = Instant::now();
    retry_with_clock(|| start.elapsed(), std::thread::sleep, interval, total, open, what)
}

/// `retry_open` with the clock and the sleep passed in, so tests need no real time.
fn retry_with_clock<T, E: std::fmt::Display>(
    elapsed: impl Fn() -> Duration,
    mut sleep: impl FnMut(Duration),
    interval: Duration,
    total: Duration,
    mut open: impl FnMut() -> std::result::Result<T, E>,
    what: &str,
) -> std::result::Result<T, E> {
    loop {
        match open() {
            Ok(v) => return Ok(v),
            Err(e) => {
                let now = elapsed();
                if now >= total {
                    return Err(e);
                }
                log::debug!("{what}: {e}");
                sleep(interval);
            }
        }
    }
}

/// Check that the key is a normal key and return the firmware version it reports.
///
/// A key whose USB product name contains `Bootloader` is still in the bootloader.
/// The bootloader also answers the version query, with its own version, so the
/// product name is the only way to tell, and `query` is not run then.
/// A missing product name counts as a normal key, so a good update never looks failed.
fn normal_key_version(
    product: Option<&str>,
    query: impl FnOnce() -> Result<FirmwareVersion>,
) -> Result<FirmwareVersion> {
    if is_bootloader(product) {
        return Err(SoloError::DeviceError("The key is still in the bootloader".into()));
    }
    query()
}

/// Wait until `try_once` shows a normal key again, for at most `total`.
///
/// A failed attempt is expected while the key restarts, so it is only logged at debug level.
///
/// # Errors
/// Returns an error that tells the user to unplug the key and plug it in again, if no
/// attempt succeeded in time.
fn wait_for_restart(
    interval: Duration,
    total: Duration,
    try_once: impl FnMut() -> Result<FirmwareVersion>,
) -> Result<FirmwareVersion> {
    retry_open(interval, total, try_once, "The key has not restarted yet").map_err(|e| {
        SoloError::FirmwareError(format!(
            "The firmware was written and the bootloader accepted it, but the key did not answer \
             as a normal key within {} seconds. Unplug the key, plug it in again, and run \
             `solo key version`. (Last error: {e})",
            total.as_secs()
        ))
    })
}

/// The serial to use for every open after the first one in a command.
///
/// With `--serial`, that is `requested`. Without it, it is the USB serial of `first`, the key
/// opened at the start, so a second key plugged in during the restart wait cannot make the
/// open ambiguous. A key without a serial, or with an empty one, gives `None`, which is the
/// old behaviour: any single key matches.
#[must_use]
pub fn serial_for_reopen<'a>(requested: Option<&'a str>, first: &'a HidDeviceInfo) -> Option<&'a str> {
    requested.or_else(|| first.serial.as_deref().filter(|s| !s.is_empty()))
}

/// Wait until the key at `serial` answers as a normal key again, and return its firmware version.
///
/// Opens the key again on every attempt. Use this after a firmware write.
///
/// # Errors
/// Returns an error that tells the user to unplug the key and plug it in again, if no
/// attempt succeeded within `timeout`.
pub fn wait_for_normal_key(serial: Option<&str>, timeout: Duration) -> Result<FirmwareVersion> {
    wait_for_restart(RECONNECT_INTERVAL, timeout, || {
        let key = solo1::open(serial, RESTART_ATTEMPT_TIMEOUT)?;
        normal_key_version(key.info().product.as_deref(), || get_device_version(&key))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    const TICK: Duration = Duration::from_millis(1);

    fn info(serial: Option<&str>) -> HidDeviceInfo {
        HidDeviceInfo {
            path: String::new(),
            vendor_id: 0,
            product_id: 0,
            serial: serial.map(Into::into),
            product: None,
            manufacturer: None,
        }
    }

    #[test]
    fn reopen_uses_the_serial_of_the_first_key() {
        assert_eq!(serial_for_reopen(None, &info(Some("ABC"))), Some("ABC"));
    }

    #[test]
    fn reopen_keeps_an_explicit_serial() {
        assert_eq!(serial_for_reopen(Some("XYZ"), &info(Some("ABC"))), Some("XYZ"));
        assert_eq!(serial_for_reopen(Some("XYZ"), &info(None)), Some("XYZ"));
    }

    #[test]
    fn reopen_without_a_usable_serial_is_none() {
        assert_eq!(serial_for_reopen(None, &info(None)), None);
        assert_eq!(serial_for_reopen(None, &info(Some(""))), None);
    }

    fn v415() -> FirmwareVersion {
        FirmwareVersion::new(4, 1, 5)
    }

    #[test]
    fn wait_for_restart_succeeds_after_failures() {
        let mut calls = 0;
        let r = wait_for_restart(TICK, Duration::from_secs(5), || {
            calls += 1;
            if calls < 3 { Err(SoloError::Timeout) } else { Ok(v415()) }
        });
        assert_eq!(r.unwrap(), v415());
        assert_eq!(calls, 3);
    }

    #[test]
    fn wait_for_restart_gives_advice_when_key_never_returns() {
        let r = wait_for_restart(TICK, Duration::from_millis(20), || Err(SoloError::Timeout));
        let text = r.unwrap_err().to_string();
        assert!(text.contains("the bootloader accepted it"), "{text}");
        assert!(
            text.contains(&format!("(Last error: {})", SoloError::Timeout)),
            "{text}"
        );
        assert!(
            text.contains("did not answer as a normal key within 0 seconds"),
            "{text}"
        );
        assert!(
            text.contains("Unplug the key, plug it in again, and run `solo key version`"),
            "{text}"
        );
    }

    #[test]
    fn bootloader_is_not_a_normal_key() {
        let r = normal_key_version(Some("Solo Bootloader 3.0.0"), || {
            panic!("must not query the bootloader")
        });
        assert!(r.is_err());
    }

    #[test]
    fn normal_key_reports_version() {
        assert_eq!(normal_key_version(Some("Solo 4.1.5"), || Ok(v415())).unwrap(), v415());
        assert_eq!(normal_key_version(None, || Ok(v415())).unwrap(), v415());
        assert!(normal_key_version(Some("Solo 4.1.5"), || Err(SoloError::Timeout)).is_err());
    }

    #[test]
    fn wait_for_restart_keeps_waiting_while_bootloader() {
        let mut calls = 0;
        let r = wait_for_restart(TICK, Duration::from_secs(5), || {
            calls += 1;
            let product = if calls < 3 {
                "Solo Bootloader 3.0.0"
            } else {
                "Solo 4.1.5"
            };
            normal_key_version(Some(product), || Ok(v415()))
        });
        assert_eq!(r.unwrap(), v415());
        assert_eq!(calls, 3);
    }

    use std::cell::Cell;

    /// Run `retry_with_clock` on a fake clock. Each sleep is one second.
    /// `errors` is the error of each try; the run ends when they are used up.
    fn run(total_secs: u64, errors: &[&'static str]) -> (i32, std::result::Result<(), &'static str>) {
        let now = Cell::new(Duration::ZERO);
        let mut errors = errors.iter();
        let mut calls = 0;
        let result = retry_with_clock(
            || now.get(),
            |d| now.set(now.get().saturating_add(d)),
            Duration::from_secs(1),
            Duration::from_secs(total_secs),
            || {
                calls = i32::saturating_add(calls, 1);
                errors.next().map_or(Ok(()), |e| Err(*e))
            },
            "test",
        );
        (calls, result)
    }

    #[test]
    fn the_last_error_is_returned() {
        // Tries run at 0 s, 1 s, 2 s and 3 s. The try at 3 s is the last.
        let (calls, result) = run(3, &["a", "b", "c", "d", "e"]);
        assert_eq!(calls, 4);
        assert_eq!(result, Err("d"));
    }

    #[test]
    fn success_after_failures_returns_ok() {
        let (calls, result) = run(100, &["a", "b"]);
        assert_eq!(calls, 3);
        assert_eq!(result, Ok(()));
    }
}
