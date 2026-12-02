use clap::Parser;
use solo_cli::cli::{AuxCommands, Cli, Commands, CredentialCommands, KeyCommands, ProgramCommands, RngCommands};
use solo_cli::commands::restart::serial_for_reopen;
use solo_cli::commands::{key, program, program_aux, top};
use solo_cli::device::{Key, Model};
use solo_cli::errln;
use solo_cli::error;
use solo_cli::outln;

fn main() {
    let cli = Cli::parse();

    solo_cli::logger::init(cli.verbose);

    // After the logger is set up, so that this warning is not dropped.
    if let Err(e) = ctrlc::set_handler(|| {
        key::tty::restore_tty();
        errln!("\nInterrupted.");
        std::process::exit(130);
    }) {
        log::warn!("failed to set Ctrl-C handler: {e}");
    }

    let code = finish(run(cli));
    if code != 0 {
        std::process::exit(code);
    }
}

/// Exit code of a command that stopped because stdout was closed: 128 plus
/// SIGPIPE (13), which is what a shell shows for a process killed by SIGPIPE.
/// It is not 0, because the command may have stopped before it finished its work.
const EXIT_STDOUT_CLOSED: i32 = 141;

/// Prints the error, if any, and returns the exit code.
///
/// A broken pipe on stdout ends quietly. A `BrokenPipe` from any other I/O is an
/// ordinary error.
fn finish(result: error::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(error::SoloError::Stdout(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => EXIT_STDOUT_CLOSED,
        Err(e) => {
            errln!("Error: {e}");
            1
        }
    }
}

fn run(cli: Cli) -> error::Result<()> {
    let timeout = std::time::Duration::from_secs(cli.timeout);

    match cli.command {
        Commands::Version { json } => {
            top::cmd_version(json)?;
        }

        Commands::Genkey { output, json } => {
            top::cmd_genkey(output.as_deref(), json)?;
        }

        Commands::VerifyFile {
            public_key,
            signature,
            authdata,
            file,
            host,
            counter_above,
            json,
        } => {
            top::cmd_verify_file(
                &public_key,
                signature.as_deref(),
                authdata.as_deref(),
                &file,
                json,
                &top::FileChecks {
                    host: &host,
                    counter_above,
                },
                &mut std::io::stdout().lock(),
            )?;
        }

        Commands::Sign { key, firmware_hex } => {
            top::cmd_sign(&key, &firmware_hex)?;
        }

        Commands::Mergehex {
            inputs,
            output,
            attestation_key,
            attestation_cert,
            checks,
        } => {
            top::cmd_mergehex(
                &inputs,
                &output,
                attestation_key.as_deref(),
                attestation_cert.as_deref(),
                checks.bypass,
            )?;
        }

        Commands::Ls { json } => {
            top::cmd_ls(json, std::io::stdout())?;
        }

        Commands::Key(key_args) => {
            run_key_command(key_args.serial.as_deref(), key_args.command, key_args.json, timeout)?;
        }

        Commands::Program(prog_args) => {
            run_program_command(prog_args.serial.as_deref(), prog_args.command, timeout)?;
        }

        Commands::Monitor { port } => {
            run_monitor(&port)?;
        }
    }
    Ok(())
}

/// The name of a `key` subcommand that has no JSON output, or `None` if `--json` works with it.
const fn json_unsupported(cmd: &KeyCommands) -> Option<&'static str> {
    match cmd {
        KeyCommands::Rng {
            command: RngCommands::Raw,
        } => Some("rng raw"),
        KeyCommands::Rng {
            command: RngCommands::Feedkernel,
        } => Some("rng feedkernel"),
        KeyCommands::Wink => Some("wink"),
        KeyCommands::Keyboard { .. } => Some("keyboard"),
        KeyCommands::Reset => Some("reset"),
        KeyCommands::ChangePin => Some("change-pin"),
        KeyCommands::SetPin => Some("set-pin"),
        KeyCommands::DisableUpdates => Some("disable-updates"),
        KeyCommands::Update { .. } => Some("update"),
        KeyCommands::Credential {
            command: CredentialCommands::Rm { .. },
        } => Some("credential rm"),
        KeyCommands::Rng {
            command: RngCommands::Hexbytes { .. },
        }
        | KeyCommands::Credential {
            command: CredentialCommands::Info | CredentialCommands::Ls | CredentialCommands::Create { .. },
        }
        | KeyCommands::ChallengeResponse { .. }
        | KeyCommands::Verify
        | KeyCommands::Version
        | KeyCommands::Ping { .. }
        | KeyCommands::Probe { .. }
        | KeyCommands::SignFile { .. } => None,
    }
}

fn refuse_json(cmd: &KeyCommands, json: bool) -> error::Result<()> {
    if json && let Some(name) = json_unsupported(cmd) {
        return Err(error::SoloError::Usage(format!(
            "`key {name}` has no JSON output, so `--json` is not accepted with it"
        )));
    }
    Ok(())
}

/// Run `key probe`. The input is checked and read once, before a device is opened:
/// a bad hash type or file is a usage error, and a pipe or `/dev/stdin` is not read twice.
fn run_probe(
    serial: Option<&str>,
    hash_type: &str,
    filename: &std::path::Path,
    json: bool,
    timeout: std::time::Duration,
) -> error::Result<()> {
    let (hash_type, data) = key::read_probe_input(hash_type, filename)?;
    let key = Key::open(serial, timeout)?;
    key.require(Model::Solo1, "key probe")?;
    key::cmd_probe(&key.hid, hash_type, &data, json, &mut std::io::stdout().lock())
}

/// Stderr is not locked here: the lock would be held for the whole touch wait, and the
/// Ctrl-C handler writes to stderr before it exits, so it would block until the touch.
fn sign_file_to_stdio(
    hid: &impl solo_ctaphid::HidDevice,
    credential_id: &[u8],
    host: &str,
    filename: &std::path::Path,
    json: bool,
) -> error::Result<()> {
    key::cmd_sign_file(
        hid,
        credential_id,
        host,
        filename,
        json,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr(),
    )
}

/// `key update`. A function of its own because `run_key_command` is at the line limit.
fn run_key_update(
    key: &Key,
    serial: Option<&str>,
    firmware: Option<&std::path::Path>,
    timeout: std::time::Duration,
    bypass_strict_flash_checks: bool,
) -> error::Result<()> {
    key.require(Model::Solo1, "key update")?;
    let reopen = serial_for_reopen(serial, key.hid.info());
    key::cmd_update(&key.hid, firmware, reopen, timeout, bypass_strict_flash_checks)?;
    Ok(())
}

fn run_key_command(
    serial: Option<&str>,
    cmd: KeyCommands,
    json: bool,
    timeout: std::time::Duration,
) -> error::Result<()> {
    // Refuse `--json` first: no device is opened and nothing is sent to a key.
    refuse_json(&cmd, json)?;
    if let KeyCommands::Probe { hash_type, filename } = &cmd {
        return run_probe(serial, hash_type, filename, json, timeout);
    }

    // Every key subcommand talks to a device, so open it once here.
    // Vendor commands depend on the model (Solo 1 and Solo 2 reuse codes), so
    // those arms check the model first. CTAPHID and CTAP2 commands work on any model.
    let key = Key::open(serial, timeout)?;
    let hid = &key.hid;
    let out = std::io::stdout();
    match cmd {
        KeyCommands::Rng { command } => match command {
            RngCommands::Hexbytes { num } => {
                let hex = key::cmd_rng_hexbytes(hid, num)?;
                key::write_rng_hex(hex, json, out)?;
            }
            RngCommands::Raw => {
                key::cmd_rng_raw(hid)?;
            }
            RngCommands::Feedkernel => {
                key::cmd_rng_feedkernel(hid)?;
            }
        },

        KeyCommands::ChallengeResponse {
            credential_id,
            challenge,
            host,
        } => {
            key::cmd_challenge_response(hid, &credential_id, &challenge, &host, json, out)?;
        }

        KeyCommands::Verify => {
            // Only Solo 1 attestation fingerprints are known.
            key.require(Model::Solo1, "key verify")?;
            key::cmd_verify(hid, json, out)?;
        }

        KeyCommands::Version => match key.model {
            Model::Solo1 => key::cmd_key_version(hid, hid.info().product.as_deref(), json, out)?,
            Model::Solo2 => key::cmd_key_version_solo2(hid, json, out)?,
        },

        KeyCommands::Wink => {
            key::cmd_wink(hid)?;
        }

        KeyCommands::Ping { count, data, hex } => {
            let ping_data = key::ping_payload(data.as_deref(), hex.as_deref());
            key::cmd_ping(hid, count, &ping_data, json, out)?;
        }

        KeyCommands::Keyboard { data } => {
            key.require(Model::Solo1, "key keyboard")?;
            key::cmd_keyboard(hid, data.as_bytes())?;
        }

        KeyCommands::Reset => {
            key::cmd_reset(hid)?;
        }

        KeyCommands::ChangePin => {
            key::cmd_change_pin(hid)?;
        }

        KeyCommands::SetPin => {
            key::cmd_set_pin(hid)?;
        }

        KeyCommands::DisableUpdates => {
            key.require(Model::Solo1, "key disable-updates")?;
            key::cmd_disable_updates(hid)?;
        }

        // Handled above, before the device is opened.
        KeyCommands::Probe { .. } => {}

        KeyCommands::SignFile {
            credential_id,
            filename,
            host,
        } => {
            sign_file_to_stdio(hid, &credential_id, &host, &filename, json)?;
        }

        KeyCommands::Update { firmware, checks } => {
            run_key_update(&key, serial, firmware.as_deref(), timeout, checks.bypass)?;
        }

        KeyCommands::Credential { command } => match command {
            CredentialCommands::Info => {
                key::credential::cmd_credential_info(hid, json, out)?;
            }
            CredentialCommands::Ls => {
                key::credential::cmd_credential_ls(hid, json, out)?;
            }
            CredentialCommands::Rm {
                credential_id,
                host,
                user,
            } => {
                key::credential::cmd_credential_rm(hid, credential_id.as_deref(), host.as_deref(), user.as_deref())?;
            }
            CredentialCommands::Create {
                host,
                user,
                prompt,
                public_key_out,
            } => {
                key::cmd_make_credential(hid, &host, &user, &prompt, json, public_key_out.as_deref(), out)?;
            }
        },
    }
    Ok(())
}

fn run_program_command(serial: Option<&str>, cmd: ProgramCommands, timeout: std::time::Duration) -> error::Result<()> {
    match cmd {
        ProgramCommands::Bootloader { firmware, checks } => {
            let hid = solo1::open(serial, timeout)?;
            let reopen = serial_for_reopen(serial, hid.info()).map(str::to_owned);
            program::cmd_program_bootloader(hid, &firmware, reopen.as_deref(), timeout, checks.bypass)?;
        }

        ProgramCommands::Dfu { firmware, checks } => {
            // DFU uses libusb directly, not HID. `--serial` is the USB serial of the ST DFU device.
            program::cmd_program_dfu(&firmware, serial, checks.bypass)?;
        }

        // A device in ST DFU mode is not a HID device, so do not open one.
        ProgramCommands::Aux {
            command: AuxCommands::LeaveDfu,
        } => program_aux::cmd_leave_dfu(serial)?,

        ProgramCommands::Aux { command } => {
            let hid = solo1::open(serial, timeout)?;
            match command {
                AuxCommands::EnterBootloader => program_aux::cmd_enter_bootloader(&hid)?,
                AuxCommands::LeaveBootloader => program_aux::cmd_leave_bootloader(&hid)?,
                AuxCommands::EnterDfu => program_aux::cmd_enter_dfu(&hid)?,
                // Handled above, without a HID device.
                AuxCommands::LeaveDfu => {}
                AuxCommands::Reboot => program_aux::cmd_reboot(&hid)?,
                AuxCommands::BootloaderVersion => program_aux::cmd_bootloader_version(&hid)?,
            }
        }
    }
    Ok(())
}

fn run_monitor(port: &str) -> error::Result<()> {
    outln!("Monitoring serial port {port} at 115200 baud...");
    outln!("Press Ctrl+C to stop.");

    let port = serialport::new(port, 115_200)
        .timeout(std::time::Duration::from_millis(100))
        .open()
        .map_err(|e| error::SoloError::DeviceError(format!("Serial port error: {e}")))?;

    copy_until_eof(port, std::io::stdout().lock())?;
    Ok(())
}

/// Copies bytes from `reader` to `writer` until the reader reports end of file.
///
/// Raw bytes are copied, so a read timeout in the middle of a line loses
/// nothing, and bytes that are not UTF-8 pass through unchanged. A timeout or
/// an interrupted read means "no data yet" and the loop goes on.
///
/// # Errors
///
/// Returns any read or write error other than a timeout or an interruption.
/// If the writer's pipe is closed (`BrokenPipe`), the copy stops with `Ok(())`.
fn copy_until_eof(mut reader: impl std::io::Read, mut writer: impl std::io::Write) -> std::io::Result<()> {
    use std::io::ErrorKind;

    let mut buf = [0_u8; 256];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => match writer
                .write_all(buf.get(..n).unwrap_or_default())
                .and_then(|()| writer.flush())
            {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::BrokenPipe => return Ok(()),
                Err(e) => return Err(e),
            },
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
            Err(e) => return Err(e),
        }
    }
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

    #[test]
    fn sign_file_does_not_hold_the_stderr_lock_while_waiting_for_a_touch() {
        use std::sync::Mutex;
        use std::sync::mpsc::{Receiver, Sender, channel};
        use std::time::Duration;

        /// A device that blocks in `send_recv`, like a key waiting for a touch.
        struct WaitingDevice {
            waiting: Sender<()>,
            release: Mutex<Receiver<()>>,
        }
        impl solo_ctaphid::HidDevice for WaitingDevice {
            fn recv_timeout(&self, _cmd: u8, _timeout: std::time::Duration) -> solo_ctaphid::Result<Vec<u8>> {
                Err(solo_ctaphid::Error::Timeout)
            }

            fn send_recv(&self, _cmd: u8, _data: &[u8]) -> solo_ctaphid::Result<Vec<u8>> {
                self.waiting.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
                Err(solo_ctaphid::Error::Timeout)
            }
            fn send(&self, _cmd: u8, _data: &[u8]) -> solo_ctaphid::Result<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data");
        std::fs::write(&file, b"x").unwrap();
        let (waiting_tx, waiting_rx) = channel();
        let (release_tx, release_rx) = channel();
        let dev = WaitingDevice {
            waiting: waiting_tx,
            release: Mutex::new(release_rx),
        };

        let got_lock = std::thread::scope(|s| {
            let signer = s.spawn(|| sign_file_to_stdio(&dev, b"id", "example.com", &file, true));
            waiting_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            // What the Ctrl-C handler does: take the stderr lock on another thread.
            let (done_tx, done_rx) = channel();
            s.spawn(move || {
                drop(std::io::stderr().lock());
                let _ = done_tx.send(());
            });
            let got = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
            release_tx.send(()).unwrap();
            assert!(signer.join().unwrap().is_err());
            got
        });
        assert!(got_lock, "stderr stayed locked while waiting for the touch");
    }

    #[test]
    fn closed_stdout_ends_quietly_with_141() {
        let e = error::SoloError::Stdout(std::io::ErrorKind::BrokenPipe.into());
        assert_eq!(finish(Err(e)), 141);
    }

    #[test]
    fn broken_pipe_from_other_io_is_an_error() {
        let e = error::SoloError::IoError(std::io::ErrorKind::BrokenPipe.into());
        assert_eq!(finish(Err(e)), 1);
    }

    #[test]
    fn other_stdout_error_is_an_error() {
        let e = error::SoloError::Stdout(std::io::ErrorKind::StorageFull.into());
        assert_eq!(finish(Err(e)), 1);
        assert_eq!(finish(Ok(())), 0);
    }

    #[test]
    fn sign_file_host_is_parsed_and_defaults_to_the_sign_file_rp_id() {
        use clap::Parser;
        let host = |extra: &[&str]| {
            let mut args = vec!["solo", "key", "sign-file", "abcd", "f"];
            args.extend_from_slice(extra);
            let Commands::Key(k) = Cli::try_parse_from(args).unwrap().command else {
                panic!("not a key command");
            };
            let KeyCommands::SignFile { host, .. } = k.command else {
                panic!("not sign-file");
            };
            host
        };
        assert_eq!(host(&["--host", "example.com"]), "example.com");
        assert_eq!(host(&[]), key::SIGN_FILE_RP_ID);
    }

    #[test]
    fn verify_file_host_reaches_the_check() {
        use clap::Parser;
        use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
        use p256::pkcs8::{EncodePublicKey, LineEnding};
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let k = SigningKey::from_slice(&[0x42; 32]).unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"hello\n").unwrap();
        let mut auth = Sha256::digest(b"example.com").to_vec();
        auth.push(0x01);
        auth.extend_from_slice(&1_u32.to_be_bytes());
        let sig: DerSignature = k.sign(&[auth.as_slice(), Sha256::digest(b"hello\n").as_slice()].concat());
        std::fs::write(dir.path().join("f.authdata"), &auth).unwrap();
        std::fs::write(dir.path().join("f.sig"), sig.as_bytes()).unwrap();
        let pem = dir.path().join("pub.pem");
        std::fs::write(&pem, k.verifying_key().to_public_key_pem(LineEnding::LF).unwrap()).unwrap();
        let (pem, file) = (pem.to_str().unwrap(), file.to_str().unwrap());
        let run_with = |extra: &[&str]| {
            let mut args = vec!["solo", "verify-file", "--public-key", pem, file];
            args.extend_from_slice(extra);
            run(Cli::try_parse_from(args).unwrap())
        };
        run_with(&["--host", "example.com"]).unwrap();
        let err = run_with(&[]).unwrap_err().to_string();
        assert!(err.contains("not for the rpId solokeys.dev"), "{err}");
    }

    #[test]
    fn udp_flag_is_rejected() {
        use clap::Parser;
        assert!(Cli::try_parse_from(["solo", "key", "--udp", "wink"]).is_err());
        assert!(Cli::try_parse_from(["solo", "program", "--udp", "aux", "reboot"]).is_err());
    }

    #[test]
    fn genkey_entropy_option_is_rejected() {
        use clap::Parser;
        assert!(Cli::try_parse_from(["solo", "genkey", "--entropy", "x"]).is_err());
    }

    #[test]
    fn ping_data_and_hex_conflict() {
        use clap::Parser;
        assert!(Cli::try_parse_from(["solo", "key", "ping", "--data", "a", "--hex", "aa"]).is_err());
        assert!(Cli::try_parse_from(["solo", "key", "ping", "--data", "a"]).is_ok());
        assert!(Cli::try_parse_from(["solo", "key", "ping", "--hex", "aa"]).is_ok());
    }

    #[test]
    fn ping_invalid_hex_is_rejected_by_clap() {
        use clap::Parser;
        for bad in ["abc", "zz"] {
            let e = Cli::try_parse_from(["solo", "key", "ping", "--hex", bad]).unwrap_err();
            assert_eq!(e.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(e.to_string().contains("--hex"), "{e}");
        }
        assert!(Cli::try_parse_from(["solo", "key", "ping", "--hex", "AbCd"]).is_ok());
        assert!(Cli::try_parse_from(["solo", "key", "ping", "--hex", "0xab"]).is_err());
        assert!(Cli::try_parse_from(["solo", "key", "ping", "--hex", "ab cd"]).is_err());
    }

    #[test]
    fn json_is_refused_for_key_commands_without_json_output() {
        use clap::Parser;
        let name = |args: &[&str]| {
            let Commands::Key(k) = Cli::try_parse_from(args).unwrap().command else {
                panic!("not a key command");
            };
            json_unsupported(&k.command)
        };
        assert_eq!(name(&["solo", "key", "--json", "wink"]), Some("wink"));
        assert_eq!(name(&["solo", "key", "reset", "--json"]), Some("reset"));
        assert_eq!(name(&["solo", "key", "set-pin"]), Some("set-pin"));
        assert_eq!(name(&["solo", "key", "change-pin"]), Some("change-pin"));
        assert_eq!(name(&["solo", "key", "keyboard", "x"]), Some("keyboard"));
        assert_eq!(name(&["solo", "key", "update"]), Some("update"));
        assert_eq!(name(&["solo", "key", "disable-updates"]), Some("disable-updates"));
        assert_eq!(name(&["solo", "key", "rng", "raw"]), Some("rng raw"));
        assert_eq!(name(&["solo", "key", "rng", "feedkernel"]), Some("rng feedkernel"));
        assert_eq!(
            name(&["solo", "key", "credential", "rm", "--host", "h", "--user", "u"]),
            Some("credential rm")
        );
        assert_eq!(name(&["solo", "key", "version"]), None);
        assert!(refuse_json(&KeyCommands::Wink, false).is_ok());
        assert_eq!(name(&["solo", "key", "rng", "hexbytes", "4"]), None);
        assert_eq!(name(&["solo", "key", "credential", "ls"]), None);
    }

    /// The check runs before `Key::open`. The serial matches no key, so if the check
    /// broke, the test would fail with "No device with serial" and touch no real key.
    #[test]
    fn run_key_command_refuses_json_before_opening_a_device() {
        let err = run_key_command(
            Some("no-such-serial"),
            KeyCommands::Wink,
            true,
            std::time::Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(err, error::SoloError::Usage(_)), "{err}");
        assert!(err.to_string().contains("`key wink` has no JSON output"), "{err}");
    }

    /// Same as above for `probe`: bad input fails before `Key::open`.
    #[test]
    fn run_key_command_refuses_bad_probe_input_before_opening_a_device() {
        let err = run_key_command(
            Some("no-such-serial"),
            KeyCommands::Probe {
                hash_type: "md5".into(),
                filename: "/nonexistent".into(),
            },
            false,
            std::time::Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(err, error::SoloError::Usage(_)), "{err}");
    }

    #[test]
    fn cli_timeout_default_is_30() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["solo", "ls"]).unwrap();
        assert_eq!(cli.timeout, 30);
    }

    #[test]
    fn copy_until_eof_keeps_all_bytes_across_timeouts() {
        use std::io::{Error, ErrorKind, Read};

        struct Fake(std::collections::VecDeque<std::io::Result<Vec<u8>>>);
        impl Read for Fake {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.pop_front() {
                    None => Ok(0),
                    Some(Err(e)) => Err(e),
                    Some(Ok(v)) => {
                        buf[..v.len()].copy_from_slice(&v);
                        Ok(v.len())
                    }
                }
            }
        }

        let reader = Fake(
            vec![
                Ok(b"hel".to_vec()),
                Err(Error::from(ErrorKind::TimedOut)),
                Ok(vec![b'l', b'o', 0xff, 0xfe, b'\n']),
                Err(Error::from(ErrorKind::Interrupted)),
                Ok(b"end".to_vec()),
            ]
            .into(),
        );
        let mut out = Vec::new();
        copy_until_eof(reader, &mut out).unwrap();
        assert_eq!(out, b"hello\xff\xfe\nend");
    }

    #[test]
    fn copy_until_eof_stops_quietly_on_broken_pipe_but_reports_other_errors() {
        use std::io::{Error, ErrorKind, Write};

        struct Fail(ErrorKind);
        impl Write for Fail {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(Error::from(self.0))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct FlushFail;
        impl Write for FlushFail {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(Error::from(ErrorKind::BrokenPipe))
            }
        }

        copy_until_eof(&b"data"[..], FlushFail).unwrap();
        copy_until_eof(&b"data"[..], Fail(ErrorKind::BrokenPipe)).unwrap();
        let err = copy_until_eof(&b"data"[..], Fail(ErrorKind::PermissionDenied)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }
}
