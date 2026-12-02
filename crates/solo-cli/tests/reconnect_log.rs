#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Failed reconnect tries are logged at debug level only, never as warnings.
//!
//! `log::set_logger` can be called once per process, so this file has its own
//! logger and one test.

use std::sync::Mutex;
use std::time::Duration;

use log::{Level, Log, Metadata, Record};
use solo_cli::commands::restart::retry_open;

struct Recorder;

static RECORDS: Mutex<Vec<(Level, String)>> = Mutex::new(Vec::new());

impl Log for Recorder {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &Record<'_>) {
        RECORDS
            .lock()
            .unwrap()
            .push((record.level(), record.args().to_string()));
    }
    fn flush(&self) {}
}

/// Run `f` and return the records it logged.
fn records_from(f: impl FnOnce()) -> Vec<(Level, String)> {
    RECORDS.lock().unwrap().clear();
    f();
    RECORDS.lock().unwrap().clone()
}

#[test]
fn failed_tries_are_logged_at_debug_level_only() {
    static RECORDER: Recorder = Recorder;
    log::set_logger(&RECORDER).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    let tick = Duration::from_millis(1);

    // Three tries fail, then one works.
    let mut left = 3;
    let records = records_from(|| {
        let r: Result<&str, String> = retry_open(
            tick,
            Duration::from_secs(60),
            || {
                if left == 0 {
                    return Ok("up");
                }
                left -= 1;
                Err(format!("down {left}"))
            },
            "Not back yet",
        );
        assert_eq!(r, Ok("up"));
    });
    assert_eq!(records.len(), 3, "{records:?}");
    assert!(records.iter().all(|r| r.0 == Level::Debug), "{records:?}");

    // Time runs out. The last error is returned and is not logged.
    let mut n = 0;
    let mut result = Ok(());
    let records = records_from(|| {
        result = retry_open(
            tick,
            Duration::from_millis(30),
            || {
                n += 1;
                Err(format!("fail {n}"))
            },
            "Not back yet",
        );
    });
    assert_eq!(result, Err(format!("fail {n}")));
    assert!(records.iter().all(|r| r.0 == Level::Debug), "{records:?}");
    assert!(
        !records.iter().any(|r| r.1.ends_with(&format!("fail {n}"))),
        "{records:?}"
    );
}
