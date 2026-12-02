pub mod common;
pub mod credential;
mod fido2;
mod ops;
mod pin;
mod probe;
mod rng;
pub mod tty;
mod update;
mod verify;

pub use fido2::{cmd_challenge_response, cmd_make_credential};
pub use ops::{
    cmd_disable_updates, cmd_key_version, cmd_key_version_solo2, cmd_keyboard, cmd_ping, cmd_reset, cmd_wink,
    get_device_version, ping_payload,
};
pub use pin::{cmd_change_pin, cmd_set_pin};
pub use probe::{SIGN_FILE_RP_ID, cmd_probe, cmd_sign_file, read_probe_input, sha256_file, with_suffix};
pub use rng::{cmd_rng_feedkernel, cmd_rng_hexbytes, cmd_rng_raw, write_rng_hex};
pub use update::cmd_update;
pub use verify::cmd_verify;
