#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A command that prints to stderr does not panic when the reader of stderr is gone.

use std::process::{Command, Stdio};

#[test]
fn error_message_does_not_panic_on_closed_stderr() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    // `--serial` names a key that is not there, so the command fails and
    // prints "Error: ..." to stderr.
    let out = Command::new(env!("CARGO_BIN_EXE_solo"))
        .args(["key", "--serial", "no-such-key", "wink"])
        .stderr(Stdio::from(writer))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "a panic would exit with 101");
}
