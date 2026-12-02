# solo1-cli-rs

**Warning:** Not everything is fully tested with a Solo 1 key yet. Use this tool at your own
risk.

## Note

This is a port of the official [solokeys/solo1-cli](https://github.com/solokeys/solo1-cli) Python tool to Rust.

[Claude](https://claude.com/product/claude-code) did all the hard work. It ported
the protocol code, worked out the bootloader protocol details, and fixed
firmware update bugs.

## Overview

A Rust command-line tool for [SoloKeys Solo 1](https://solokeys.com/) hardware security keys.
It can update firmware, run FIDO2 operations, manage credentials, and flash firmware
through the bootloader or ST DFU at a low level.

---

## Building

```sh
cargo build --release
```

The binary is `target/release/solo`. Its old name was `solo1`.

### Workspace layout

| Crate          | Path                  | What it holds                                                                                      |
|----------------|-----------------------|----------------------------------------------------------------------------------------------------|
| `solo-ctaphid` | `crates/solo-ctaphid` | CTAPHID framing and the USB HID transport. Device-neutral.                                         |
| `solo-ctap2`   | `crates/solo-ctap2`   | CBOR helpers and CTAP2 protocol code (clientPIN, key agreement, request builders). Device-neutral. |
| `solo1`        | `crates/solo1`        | Solo 1 vendor commands, bootloader, ST DFU, firmware files and attestation fingerprints.           |
| `solo2`        | `crates/solo2`        | Solo 2 USB IDs and admin-app vendor commands (version, uuid, locked, rng).                         |
| `solo-cli`     | `crates/solo-cli`     | The `solo` binary: argument parsing, prompts, output, and firmware downloads.                      |

The device crates build on `solo-ctaphid`. They also use `solo-ctap2` where they need CTAP2.
Only `solo-cli` uses the terminal or the network.

### Supported systems

Linux and macOS are supported. CI builds and tests the code on both. Windows and other systems
are not supported: CI builds the code on Windows to find build errors, but runs nothing there. On
Windows, a file with a private key is written with a plain write, without the protections in
"Files with a private key" below.

### Supported devices

`solo ls` and every `solo key` command find both Solo 1 and Solo 2 keys.

These commands work on Solo 2 because they use only CTAPHID or CTAP2: `ping`, `wink`,
`reset`, `set-pin`, `change-pin`, `credential …`, `challenge-response` and `sign-file`.
`version` and `rng` also work. They use Solo 2 admin-app commands.

For now, these commands work on Solo 1 only: `verify`, `keyboard`, `probe`, `update` and
`disable-updates`. On a Solo 2 they stop with "not supported on Solo 2 yet" and send
nothing to the key.

`solo program` finds Solo 1 keys only. Solo 2 firmware updates are not implemented.
No Solo 2 support is tested on hardware yet.

---

## Usage

```sh
solo [OPTIONS] <COMMAND>
```

Global options:

| Flag               | Description                                                  |
|--------------------|--------------------------------------------------------------|
| `-v`, `--verbose`  | Enable verbose output (HID frames, bootloader packets, etc.) |
| `--timeout <SECS>` | Timeout in seconds for device responses (default: 30)        |

The `--json` flag works on commands that print structured output: `version`, `genkey`,
`ls`, `verify-file` and these `key` subcommands: `rng hexbytes`, `challenge-response`, `verify`,
`version`, `ping`, `probe`, `sign-file`, `credential info`, `credential ls` and `credential create`.
`sign` always prints JSON. `mergehex`, `monitor` and `program` print no structured output.
`sign`, `mergehex`, `monitor` and `program` have no `--json` flag.
The other `key` subcommands accept `--json` only to refuse it: they stop with an error before
they open a device. These are `rng raw`, `rng feedkernel`, `wink`, `keyboard`, `reset`,
`change-pin`, `set-pin`, `disable-updates`, `update` and `credential rm`.
`key sign-file` prints the button prompt and the "Saving" lines to stderr. Its stdout holds the
hash line and the signature, or with `--json` only the JSON object (the hash line then goes to
stderr).
`key ping` prints one JSON object per line (one line for each ping).

---

## Commands

### Version

```sh
solo version [--json]                   # Print library version
```

### Device discovery

```sh
solo ls [--json]                        # List connected Solo devices
```

### Key commands (`solo key [--serial <SN>]`)

```sh
solo key version                           # Firmware version and locked flag (bootloader version in bootloader mode)
solo key wink                              # Blink LED
solo key ping [--count N] [--data TEXT | --hex HEX]  # Ping and measure RTT (TEXT is sent as text, HEX as bytes; default: hex deadbeef; N default 1)
solo key rng hexbytes <N>                  # Print N random bytes as hex
solo key rng raw                           # Stream raw entropy to stdout
solo key rng feedkernel                    # Feed entropy to /dev/random (Linux)
solo key verify                            # Verify key authenticity via attestation
solo key reset                             # Factory reset (destructive)
solo key set-pin                           # Set PIN on unpinned key
solo key change-pin                        # Change existing PIN
solo key disable-updates                   # Permanently disable firmware updates
solo key keyboard <DATA>                   # Program keyboard sequence (max 64 bytes)
solo key probe <HASH_TYPE> <FILE>          # Calculate hash on device (sha256|sha512|rsa2048|ed25519, file <=6144 bytes)
solo key sign-file <CREDENTIAL_ID> <FILE> [--host <HOST>]
                                           # Sign file with resident credential (ID is hex or base64); writes FILE.sig and FILE.authdata
solo key update [--firmware FILE.json]
                                           # Update firmware (downloads latest if omitted)
```

#### PIN and Unicode form (NFC)

Unicode can write some characters in more than one way. For example, "é" can be one
character or an "e" followed by a combining accent. NFC is the form that uses the one-character
version where there is one.

The tool puts every PIN into NFC before it uses it, as CTAP 2.1 (section 6.5.1) requires. This
happens in `set-pin`, `change-pin` (old and new PIN), `credential ls`, `credential rm`,
`credential create` and `verify`. If this changes what you typed, the tool prints a
warning to stderr (`[warning] ...`), also without `--verbose`. For a new PIN (`set-pin`, `change-pin`):

> The new PIN was converted to Unicode NFC form. Tools that do not do this may reject it when it is typed the same way, and the key counts each failed attempt.

For an existing PIN (all of the commands above that ask for one):

> The PIN was converted to Unicode NFC form before use. If it was set in another form (for example by another tool or an older version of this one), the key will reject it and count a failed attempt.

A PIN with ASCII characters only is never changed.

If you use the same key with other tools, use an ASCII PIN. Other tools may send the
PIN exactly as typed, without NFC. (Chromium, libfido2 and python-fido2 did this when
their source was read for #131; this was not checked again.) Then a non-ASCII PIN that
is not in NFC is sent as different bytes by this tool and by those tools, so the key
rejects it in one of them and counts a failed attempt.

#### Credential management

```sh
solo key credential info                # Get credential slot info
solo key credential ls                  # List resident credentials
solo key credential rm <ID>             # Remove credential by ID (hex or base64)
solo key credential rm --host <HOST> --user <USER>
                                         # Remove credential by relying party and username
solo key credential create --host <HOST> --user <USER> [--prompt <TEXT>] [--public-key-out <FILE>]
                                         # Create FIDO2 credential with hmac-secret
```

Credential IDs: `credential create` prints the credential ID as hex. `credential ls` prints it as base64. Every
command that takes a credential ID (`challenge-response`, `sign-file`, `credential rm`) accepts both
forms. A text of only hex digits (0-9, a-f, A-F) with an even length is read as hex. Anything else
is read as base64, in the standard or the URL-safe alphabet, with or without `=` padding. A
base64 ID that is made only of hex digits and has an even length would be read as hex. The ID that
`credential ls` prints ends in `==`, so it is never read as hex.

`credential create` prints the credential ID. With `--public-key-out <FILE>`, it also writes the
public key of the new credential to FILE as PEM text. With `--json`, the JSON object has the extra
field `public_key_pem`. You need the key to check the signatures of `sign-file`. If the key
cannot be read, the error text holds the credential ID. If the file cannot be written, the error
text holds the PEM text.

`credential ls` does not print public keys in text mode. With `--json`, each entry has the field
`public_key_pem` (PEM text) when the security key sends the public key of the credential. If it sends
none, or sends one that cannot be read, the field is left out. A key that cannot be read also gives
a warning on stderr. To save the key of an existing credential, run `credential ls` with `--json` and
write the field to a file.

#### Sign a file and check the signature

`sign-file` needs a credential that was made for the same host. The default host is `solokeys.dev`.
Use `--host <HOST>` for a credential that was made with another host. The signature has the form of
a WebAuthn assertion for that host, so use a credential that you make only for file signing.

```sh
solo key credential create --host solokeys.dev --user me --public-key-out pub.pem
solo key sign-file <CREDENTIAL_ID> FILE
solo key sign-file <CREDENTIAL_ID> FILE --host example.com   # for a credential made with --host example.com
```

`sign-file` sends the SHA-256 hash of the file to the key. The key does not sign this hash alone. It
signs the authenticator data followed by the hash (ES256, as in the CTAP2 specification).
`sign-file` writes two files next to the input file, and overwrites them if they exist:

- `FILE.sig`: the signature.
- `FILE.authdata`: the authenticator data that was signed.

To check the signature, you need the file, `FILE.sig`, `FILE.authdata` and the public key of the
credential. Get the public key with `credential create --public-key-out pub.pem`, or from
`credential ls --json`.

The simple way is `solo verify-file`. It needs no device:

```sh
solo verify-file --public-key pub.pem FILE
solo verify-file --public-key pub.pem FILE --host example.com   # if you signed with --host example.com
```

It reads `FILE.sig` and `FILE.authdata` by default. Use `--signature` and `--authdata` for other
names. The check passes only if all of these are true:

- The public key file is a P-256 public key in PEM text.
- The authenticator data has at least 37 bytes.
- The authenticator data is for the rpId given with `--host` (default `solokeys.dev`). Use the same
  host as with `sign-file`. The error names the host that was expected.
- The user-present flag is set.
- The signature is a valid DER ECDSA signature by that public key over the authenticator data
  followed by the SHA-256 hash of the file.
- Only with `--counter-above N`: the signature counter is greater than `N`. Use it to check that a
  new signature is newer than the last one you saw. A counter of 0 never passes, because 0 is not
  greater than any `N`. Some authenticators always send 0, as WebAuthn allows for a key without a
  counter. In the Solo 1 firmware source (4.1.5) the counter is one counter for all credentials. It
  is not 0, and it goes up by a random step of 1 to 16 with each signature. Not checked on a device.
  The tool keeps no state: your script must save the last counter. A gap between two counters is
  normal, so the check shows only that a signature is newer than `N`.

If a check fails, the command says which one and exits with a non-zero code. If all pass, it prints
that the signature is good, the rpId (the `--host` value), whether the user-verified flag is set,
and the signature counter. With `--json` it prints one JSON object with `rp_id`, `user_verified` and
`sign_count`. The exit code is the result, so there is no `valid` field. If a check fails, stdout is
empty and the error goes to stderr. This differs from `key verify --json`, which prints a report
with `signature_valid: false` and then fails. `verify-file` stops at the first failed check and has
no facts to report.

As a second way, you can run this OpenSSL command in bash or zsh. It checks only the signature, not
the rpId or the flags:

```bash
openssl dgst -sha256 -verify pub.pem -signature FILE.sig <(cat FILE.authdata; openssl dgst -sha256 -binary FILE)
```

A good result from `verify-file` shows that the holder of the private key of the credential signed
the hash of this file, and that the user-present flag is set in the signed data. It does not show
that the private key is in a Solo key, which device holds it, or when the file was signed.

`sign-file` uses the CTAP2 getAssertion command. It puts the SHA-256 hash of the file in the place
of the `clientDataHash`. A WebAuthn login for the same rpId has the same form: the key signs the
authenticator data followed by the hash of the client data JSON. Nothing in the signed bytes says
"file signature". So `verify-file` cannot tell a file signature from a WebAuthn login of the same
credential. For this reason:

- Make a credential only for file signing, as in the example above. Do not use it to log in to a
  web site.
- Do not sign a file from an untrusted source with a credential that is also used for logins. A file
  that holds a client data JSON text gets a signature that a web site for that rpId could take as a
  login.

This is not the `sign-file` of the Python tool (solo1-cli). The Python tool sends the hash with the
vendor command `0x50`. No released Solo 1 firmware has this command. It is only in open pull
requests that were never merged ([solokeys/solo1#397](https://github.com/solokeys/solo1/pull/397),
and #583, which builds on it). So the Python `sign-file` fails on a released firmware. This was read
in the source and not tried on a key. This tool does not support `0x50`. It uses getAssertion, which
every Solo 1 firmware has. Its signature is over the authenticator data followed by the SHA-256 hash
of the file. With firmware from #397 the key signs the hash alone, so the signed bytes differ, and a
`.sig` file from one tool cannot be checked as if it came from the other. The two tools also differ
in the credential ID (hex or base64 here, base64 there) and in the files they write (`.sig` and
`.authdata` here, only `.sig` there).

#### Challenge-response

```sh
solo key challenge-response <CREDENTIAL_ID> <CHALLENGE> [--host <HOST>]
# HMAC-secret challenge-response using an existing credential
# CREDENTIAL_ID: hex (as printed by credential create) or base64 (as printed by credential ls)
# CHALLENGE: string to hash
# --host defaults to "solokeys.dev"
```

### Programming commands (`solo program [--serial <SN>]`)

```sh
# Flash firmware via Solo bootloader (device must be in bootloader mode).
# Then waits up to --timeout seconds for the key to restart and prints its firmware version.
solo program bootloader <firmware.json>

# Flash firmware via ST DFU
solo program dfu <firmware.hex> [--bypass-strict-flash-checks]

# Auxiliary bootloader commands
solo program aux enter-bootloader
solo program aux leave-bootloader
solo program aux enter-dfu
solo program aux leave-dfu
solo program aux reboot
solo program aux bootloader-version
```

For `dfu` and `aux leave-dfu`, `--serial` is the USB serial number of the ST DFU
device (ids 0483:df11). With more than one such device connected, these two
commands stop with an error unless you give `--serial`. The error message lists the
serials of the ST DFU devices found. The serial of the ST bootloader may differ from the
serial that `solo ls` shows (not checked).

### Firmware utilities

```sh
# Generate ECDSA P-256 keypair (PEM)
# With --json and -o, the private key goes to the file only. The JSON has
# public_key and private_key_path. With --json and no -o, the JSON has private_key too.
solo genkey [-o OUTPUT] [--json]

# Sign firmware HEX file, output JSON {firmware, signature, versions}
solo sign <KEY.pem> <firmware.hex>

# Merge Intel HEX files
solo mergehex -o OUTPUT [--attestation-key FILE] [--attestation-cert FILE] [--bypass-strict-flash-checks] INPUT...

# Monitor serial output
solo monitor <PORT>
```

#### Files with a private key

`solo genkey -o OUTPUT` and `solo mergehex -o OUTPUT --attestation-key FILE`
write a file that holds a private key. On Linux and macOS these files are written like this:

- The file is always a new file. It is readable and writable only by you (mode 0600, or less if
  your umask removes more). An existing file at the path is replaced.
- The new file does not keep the owner, the group, the mode or the access control lists (ACLs) of
  the old file. It belongs to the user who runs the command.
- If the path exists and is not a regular file (a directory, for example), the command stops with
  an error. A symbolic link at the path is not followed: the command stops with an error and the
  link is left as it was.
- `solo` does not set or remove ACLs. ACLs that the directory passes on to new files can still
  give other users access. Not checked: how each system treats them. Look at the new file with
  `ls -l` (and `ls -le` on macOS or `getfacl` on Linux).
- On Windows (and any other system that is not Unix), none of this is done: the file is written
  with a plain write. It follows a symbolic link and writes into an existing file. `solo` sets no
  access rights, so the file gets the rights that the directory gives to new files (not checked
  on Windows). See "Supported systems".

On Linux and macOS, `genkey -o` and `mergehex --attestation-key` first write the key to a
hidden file `.solo-<pid>.tmp` in the output directory and then rename it. If the command is
killed, or the machine stops, before the rename, that file stays. It holds the private key
or part of it (mode 0600). List it with `ls -a <output directory>` and remove it when no
other `solo` command is running. Until you remove it, a later run that gets the same
process id fails with an error that names the file ("temporary file ... already exists;
remove it if no other solo command is running").

Without `--attestation-key` (and `--attestation-cert`), `mergehex` puts the default Solo Hacker
attestation key in the output. That key is public, so the output is written as a plain file: a
symbolic link is followed and an existing file keeps its mode.

With `--json` and no `-o`, `genkey` writes no file: the private key is in the JSON on standard
output.

---

## Firmware update notes

- Get firmware JSON files from the [solo1 releases page](https://github.com/solokeys/solo1/releases).
- The bootloader enforces **anti-rollback protection**. You cannot install a firmware version
  older than the one on the key.
- If you run `key update` without `--firmware`, it downloads the latest release.
- `mergehex` and `program dfu` refuse firmware data outside the flash, `0x08000000..0x08040000`. The
  error names the first and last address outside it. Nothing is written.
  `--bypass-strict-flash-checks` turns the error into a warning and the command goes on.
  `program bootloader` and `key update` check the area below instead and have no such option.
- `program bootloader` and `key update` also check, before the first write, that all data lies in the area the
  bootloader accepts for writes: `0x08005000` up to `0x08035FF8` (`0x080367F8` for bootloaders up to 2.5.3). The key
  refuses other data or writes it to another address. An image that starts inside the area and runs past its end
  is refused only after the first write has erased the application, which leaves the key in bootloader mode with
  no application. This check also refuses every address whose top byte is not `0x08`. No option skips it.

---

## Prompts and progress lines

These lines go to stderr, not to stdout:

- The `Type 'yes' to confirm` question of `key reset`, `key disable-updates` and
  `key credential rm`, and the button prompt of `key reset`.
- The progress lines of `key update` and the `program` commands (for example
  `Entering bootloader mode...`) and the progress bar.
- The request to powercycle the key after `program aux leave-dfu`.
- The warning of `key update` and `program bootloader` that the bootloader version could not be
  read.

Stdout holds the rest. For `key update`: the release tag (when it downloads), the firmware size,
flash start and SHA-256, the bootloader version, the version the key restarted with, and
`Firmware update complete!`. For `program bootloader`: the firmware size, flash start, bootloader
version, the version the key restarted with and `Done.`. For `program dfu`: the base address, size,
`Firmware readback verified.` and `DFU programming complete.`.
Of the `program aux` commands, only `bootloader-version` prints to stdout.

---

## Key verification and SPKI fingerprints

`solo key verify` checks the key by making a FIDO2 credential. It then compares the
attestation certificate with known fingerprints. It computes two kinds of fingerprint:

- **Full-DER fingerprint** — SHA-256 of the complete certificate DER bytes. It changes
  when the certificate is reissued.
- **SPKI fingerprint** — SHA-256 of the `SubjectPublicKeyInfo` structure only. It stays
  the same when the certificate is renewed, if the key is the same. It is meant for
  certificate pinning in the future.

### Known SPKI fingerprints

| Device type          | SPKI fingerprint (SHA-256)                                                      |
|----------------------|---------------------------------------------------------------------------------|
| Solo Tap             | `6b50560fef4c768b6e9a7a7749415a7c01d39842be3e4f7b8e859ba2a4be7049`              |
| Solo 1               | not yet collected                                                               |
| Solo Mu              | not yet collected                                                               |
| Solo ≤v3.0.0         | not yet collected                                                               |
| Solo Hacker          | `ac2fb933d680b1f427be5f197856c0ef827b8987d3b5d9546d8030ad8b8e8ac5`              |
| Emulation/simulation | not yet collected                                                               |

The Solo Hacker value is for the default certificate in the source. A hacker build
with its own `--attestation-cert` has a different value.

To get a missing value, run `solo key verify --json` with a real key. Read the
`spki_fingerprint` field in the output. If you have one of these devices, please send
us the value by opening an issue at
<https://github.com/InboundFrog/solo1-cli-rs/issues>.

Verification works without the SPKI fingerprints. Today the tool identifies devices by
the full-DER fingerprints. The SPKI values are kept for a future pinning mode. That mode
will accept a renewed certificate without a tool update.
