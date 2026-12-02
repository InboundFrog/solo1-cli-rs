# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `solo mergehex` and `solo program dfu` now refuse firmware data outside the flash, `0x08000000..0x08040000`. The
  error names the first and the last address outside it. Nothing is written. The new option
  `--bypass-strict-flash-checks` turns the error into a warning and the command goes on. `solo program bootloader`
  and `solo key update` have no such option. They check the write area of the bootloader instead, which is smaller.
  (#285, #329)
- Initial Solo 2 support (not yet tested on hardware). `solo ls` lists Solo 1 and Solo 2 keys with a model column, and
  `solo key` opens either. CTAPHID and CTAP2 commands work on both, as do `version` and `rng`; Solo 1-only commands
  refuse to run on a Solo 2 instead of sending a vendor command code that means something else there.
- `crates/solo2`: Solo 2 USB IDs and admin-app vendor commands (version, uuid, locked, rng), with sources noted in the
  code.
- `DeviceFilter` gains `Fido` (FIDO usage page), `AllOf` and `AnyOf`; `HidDeviceInfo` and `HidTransport` report the
  device's USB IDs.
- `solo key sign-file` now also writes the authenticator data that the key signed to `<FILE>.authdata`, next to
  `<FILE>.sig`. It replaces `<FILE>.authdata` if it exists, and prints one more line,
  `Saving authenticator data to <FILE>.authdata`, before the signature hex. `solo key credential create` has a new
  option `--public-key-out <FILE>` that writes the public key of the new credential as PEM text, and with `--json` its
  output has a new field `public_key_pem`. With the signed file, its `.sig` and `.authdata` files and the public key,
  you can now check a `sign-file` signature. Before, this was not possible. Save the public key when you create the
  credential, because `solo` cannot show the public key of a credential that already exists. (#141)
- New command `solo verify-file --public-key <PEM> [--signature <FILE>] [--authdata <FILE>] <FILE>`. It works without a
  device. It needs the file, its `.sig` and `.authdata` files, and the public key from
  `solo key credential create --public-key-out`. It checks the signature, that the authenticator data is for the rpId
  that `sign-file` uses, and that the user-present flag is set. If a check fails, it says which one and exits with an
  error. (#142)

### Changed

- The platform key agreement key in `solo key set-pin`, `change-pin`, the commands that ask for the PIN and
  `challenge-response` now has `alg` -25, the value CTAP 2.1 gives for it (6.5.6 getPublicKey), instead of -7. Solo 1
  firmware 4.1.5 ignores this field. (#214)
- `solo key set-pin`, `change-pin`, the commands that ask for the PIN (`credential create`, `credential ls`,
  `credential rm`, `verify`) and `challenge-response` now refuse a device key agreement key that is not EC2 (kty 2) on
  P-256 (crv 1). Its `alg` is not checked. (#214)
- `key rng hexbytes N` keeps reading until it has N bytes (Solo 2 returns a fixed 57 per request) and errors on an empty
  response.
- Split the device-neutral CTAPHID transport from Solo 1 vendor commands: the `HidDevice` trait no longer has
  `send_bootloader_cmd` (now `solo1::bootloader::bootloader_cmd`), Solo 1 USB IDs and vendor command codes moved to
  `solo1::protocol`, and device lookup takes a `DeviceFilter`.
- Library modules no longer do terminal I/O: the PIN prompt moved from `ctap2` to the CLI (`maybe_pin_uv_auth` takes a
  PIN callback), firmware and DFU writes report progress through callbacks, `select_signature` is split into
  `read_bootloader_version` and `FirmwareJson::signature_for_bootloader`, and the GitHub release client moved to
  `github.rs`.
- Verbose output goes through the `log` facade instead of a global flag and the `vlog!` macro. `--verbose` shows debug
  records from this project's crates; other crates only show warnings and errors.
- The repository is now a Cargo workspace. Dependency versions and the clippy lint set are shared through
  `[workspace.dependencies]` and `[workspace.lints]`.
- The CTAPHID transport is its own crate, `crates/ctaphid` (#346), with its own error type. `MockDevice` is available to
  other crates' tests through its `test-util` feature.
- CBOR helpers and the CTAP2 protocol code (status codes, clientPIN, key agreement, request builders) are their own
  crate, `crates/ctap2`, with its own error type. `maybe_pin_uv_auth` is generic over the PIN callback's error
  type. The CTAP2 commands (setPin, changePin, credential management, makeCredential, the hmac-secret
  challenge-response, reset, the getAssertion of `key sign-file` and the attestation request of `key verify`) live
  there too: they return data and print nothing, and the CLI keeps the prompts and the output (#189, #350).
- Solo 1 support (vendor commands, bootloader, ST DFU, firmware files, attestation fingerprints) is its own crate,
  `crates/solo1`, with its own error type. The root package is renamed `solo-cli` (library `solo_cli`) to free the
  `solo1` name; the binary is still `solo1`.
- **Breaking:** the binary is renamed from `solo1` to `solo`, ahead of support for other SoloKeys devices. The CLI crate
  moved to `crates/solo-cli` and the root `Cargo.toml` is now a workspace-only manifest.
- **Breaking:** `solo key verify` now exits with a non-zero code when the attestation signature is invalid or the
  certificate fingerprint is unknown. The report is still printed first. (#107)
- `HidTransport` fields are now private; use the new `info()` accessor to read device info. (#109)
- HEX merging stores the flash image in sorted fixed-size pages instead of a hash map, with no change to the output.
  (#110, #127)
- Known attestation fingerprints now live in one table that `check_attestation_fingerprint` uses. (#108)
- Authenticator data from makeCredential and getAssertion is now parsed by one typed parser. (#116)
- Added a typed text getter for CBOR maps and used it when parsing credential management responses. (#114)
- Simplified firmware version parsing and named the Solo 1 application start address. (#113)
- Updated Rust dependencies and stopped Dependabot from ignoring `rand` updates. (#115)
- Rewrote comments, `--help` text and the README in plain English, and corrected comments and README details that did
  not match the code. (#118, #119, #120, #121, #122)
- `solo key update` now waits until the key has restarted as a normal key and prints the firmware version it reports.
  If the key does not restart as a normal key within `--timeout` seconds, the command fails, even though the firmware is
  already written, and tells the user to unplug the key, plug it in again and run `solo key version`. (#137)
- `solo key ping --json` now prints one compact JSON object per line (JSON Lines), one line for each ping, in place of
  pretty-printed objects that span several lines. (#139)
- The README and `solo key sign-file --help` now say that `sign-file` is not the `sign-file` of the Python tool. The
  Python tool uses the vendor command `0x50`, which no released Solo 1 firmware has, so it fails on a released firmware
  (read in the source, not tried on a key). This tool does not support `0x50`, and its signatures are over the
  authenticator data and the SHA-256 hash of the file, so a `.sig` file from one tool cannot be checked as if it came
  from the other. (#190)

### Removed

- **Breaking:** the `--udp` flags of `key` and `program` and the `--entropy` option of `genkey`. They were accepted but
  ignored. (#106)
- **Breaking:** `solo key verify` no longer prints the SPKI fingerprint, and its JSON output no longer has
  `spki_fingerprint`. The SPKI value cannot tell Solo models apart, and the full-DER fingerprint already identifies
  every known certificate. (#172)

### Fixed

- `solo key sign-file` no longer stops when writing to stderr fails (for example a closed pipe). Before, it could exit
  before it wrote the `.sig` and `.authdata` files, and the signature from the key was lost. (#316)
- `key credential create` and `key challenge-response` now check that the authData from the key is for the host that
  was sent (its rpIdHash is the SHA-256 of the host), as `sign-file` and `verify-file` already did. With `credential
  create`, the error names the credential id, because the credential is already on the key. (#320)
- `solo program bootloader` and `solo key update` now check, after they read the bootloader version and before the
  first write, that all firmware data lies in the area the bootloader accepts for writes: `0x08005000` up to
  `0x08035FF8` (`0x080367F8` for bootloaders up to 2.5.3). Before, an image that started inside the area and ran past
  its end was refused by the key part way through, after the first write had erased the application, and the key
  stayed in bootloader mode with no application. The error names the first and the last address outside the area and
  says that nothing was written. Addresses whose top byte is not `0x08` are always refused, because the bootloader
  reads only 3 address bytes and would write that data to another place in the flash.
  There is no option to skip this check. (#327)
- CTAP2 status messages were shifted by one code (for example, a wrong PIN was reported as "PIN blocked"). (#96)
- `solo sign` now signs a single SHA-256 digest and writes a raw 64-byte signature, as the Solo 1 bootloader expects.
  Sign again any firmware file that an earlier version of this tool signed. (#98)
- `solo sign` now writes firmware JSON version entries in a stable sorted order, and overlapping version constraints
  pick the same signature every time. (#97)
- `solo mergehex` now writes correct Intel HEX when an image crosses a 64 KiB boundary. (#100)
- `solo mergehex` now rejects attestation key files that are not 32 raw bytes or 64 hex digits, instead of writing a
  wrong key. (#99)
- CTAPHID receive now checks the INIT nonce, accepts only the expected channel, validates continuation sequence numbers,
  and rejects short messages and oversized frame data. (#111)
- `key reset` now reports an error when the key refuses the reset instead of claiming the credentials are gone. (#94)
- `solo monitor` no longer drops data when a read times out in the middle of a line, and no longer stops on bytes that
  are not valid UTF-8. A real read error now ends the command with a non-zero exit code. (#95)
- `program dfu` now erases flash, writes to the firmware's own addresses and no longer detaches at the end, and
  `program aux leave-dfu` works over ST DFU, following the reference tool. It now writes the option bytes (sets nBOOT0
  and clears nSWBOOT0) and no longer sends a bootloader reboot. Not yet tested on hardware. (#117)
- `set-pin` and `change-pin` now reject new PINs shorter than 4 characters or longer than 63 bytes, instead of cutting
  off PINs longer than 64 bytes, and no longer send an unused version query. (#104)
- PINs with non-ASCII characters are now put into Unicode NFC form before use, as CTAP 2.1 requires. The tool warns
  when this changes what was typed, because tools that do not normalize will then see a different PIN. (#131)
- `key update` now reconnects to the selected serial after entering the bootloader, honours `--timeout`, and retries
  until the device returns. Failed tries are logged at debug level (see `--verbose`); if the time runs out, the last
  failure is shown once. (#103, #130, #191)
- The `sign-file` help text now says that the credential id is hex. (#106)
- `key rng feedkernel` now prints the kernel entropy count as a decimal number, without a misleading `0x` prefix. (#102)
- Firmware writes to the Solo 1 bootloader now fail on a flash address overflow instead of repeatedly writing to the
  last address. (#112)
- `solo key rng raw` and `solo monitor` now end quietly with exit code 0 when the program reading their output closes
  the pipe, instead of printing a "Broken pipe" error and exiting with code 1. (#125)
- The error text for CTAP2 status 0x3A (action timeout), which a Solo 1 sends after a missed button press, now says that
  nobody touched the key in time and tells the user to run the command again and touch the key. The text for 0x2F (user
  action timeout) now also tells the user to run the command again. (#136)

### Security

- `solo genkey` on Unix now writes the private key to a new file that only the owner can read (mode 0600).
  The key is written to a temporary file and renamed into place, so an old key file is never written into (a program
  that opened it earlier cannot read the new key) and is kept if the new key cannot be written. A symbolic link or other
  non-regular path is refused. (#101, #128, #129, #133)
- Firmware downloads now have timeouts, fail on an HTTP error status, and are limited to 8 MiB. (#105)
- PIN strings, the padded PIN block, the PIN hash and the ECDH shared secret are wiped from memory after use. (#104)
- `solo mergehex` on Unix, with `--attestation-key`, now writes the output to a new file that only the owner can read
  (mode 0600), and refuses a symbolic link or other non-regular path at the output path, in the same way as
  `solo genkey`. Without `--attestation-key` the output is written as before. (#138)

## [0.2.1] - 2026-04-14

### Added

- Feature to allow deleting credentials by `--host` and `--user` in addition to base64-encoded ID.
- Unit tests for credential removal CBOR encoding.

### Fixed

- Corrected CBOR encoding for credential removal.
- Improved confirmation prompt display for credential removal.

### Changed

- Refactored various code snippets identified by code inspections (removal of unused dependencies, unused path prefixes,
  etc.).
- Upgraded `rcgen` to 0.14.

## [0.2.0] - 2026-04-14

### Added

- Configurable `--timeout` flag for device I/O operations.
- Global Ctrl-C handler for graceful interruption.
- `--json` flag for structured output in key commands.
- Extraction and display of SPKI fingerprints in attestation verification.
- Certificate validity checking during attestation verification.
- Unit tests for ECDH key agreement and HMAC-secret input preparation.

### Changed

- Refactored `make-credential` as `key credential create`.
- Updated README to reflect current CLI state and SPKI fingerprint documentation.
- Improved error types and user-facing error messages across several commands.

### Fixed

- Corrected touch prompt ordering in `make-credential`.
- Made `--host` and `--user` required for `make-credential`.
- Added missing PIN token support in `make-credential`.

## [0.1.0] - 2026-04-13

### Added

- Initial Rust implementation of `solo1-cli`, providing a command-line interface for Solo 1 hardware security keys.
- Comprehensive CTAP2 protocol support:
    - `make-credential` (FIDO2) with `hmac-secret` support.
    - `get-assertion` for file signing and challenge-response.
    - `clientPIN` management (Set PIN, Change PIN).
    - `credentialManagement` support for listing and deleting credentials.
- Device maintenance commands:
    - `update` for firmware upgrades.
    - `reset` for destructive device reset (with confirmation prompt).
    - `wink`, `ping`, `verify`, and `version` for device identification and state check.
- Utility features:
    - `rng` commands for hex, raw bytes, and kernel entropy feeding.
    - `probe` command for low-level device testing.
    - `mergehex` for firmware preparation matching Python reference.
- CLI enhancements:
    - `--verbose` global option for detailed logging.
    - Versioned signatures matching Python reference implementation.
- Extensive unit tests for core functionality and regression prevention.

### Changed

- Refactored command structure into modular directories under `src/commands/key/` for better maintainability.
- Standardized CLI API for better compatibility with Python reference (e.g., `make-credential` options,
  `challenge-response` arguments).
- Improved Linux RNG entropy feeding using `RNDADDENTROPY` ioctl.

### Fixed

- Multiple bootloader protocol bugs identified via firmware source review.
- CTAPHID command matching logic (correctly handling high bit).
- Firmware writing logic to correctly parse Intel HEX from JSON.
- Attestation fingerprints and crypto implementation to match Python reference values.
- `cmd_verify` to include PIN authentication when a PIN is set on the device.

[0.2.1]: https://github.com/InboundFrog/solo1-cli-rs/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/InboundFrog/solo1-cli-rs/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/InboundFrog/solo1-cli-rs/releases/tag/v0.1.0
