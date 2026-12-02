use thiserror::Error;

/// Errors from Solo 1 vendor commands, firmware handling, DFU and attestation.
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Transport(#[from] solo_ctaphid::Error),

    #[error("Device error: {0}")]
    Device(String),

    /// No (matching) device is plugged in. Unlike `Device`, trying again
    /// can help, for example while a key restarts into another mode.
    #[error("Device error: {0}")]
    DeviceNotFound(String),

    #[error("Invalid hex string: {0}")]
    InvalidHex(#[from] hex::FromHexError),

    #[error("Firmware error: {0}")]
    Firmware(String),

    #[error("USB error: {0}")]
    Usb(#[from] rusb::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Crypto error: {0}")]
    Crypto(String),

    #[error("Protocol error: {0}")]
    Protocol(String),
}

/// Make a file error name its path: `<path>: <error>`, with the same
/// `ErrorKind`. Use as `.map_err(io_with_path(path))`.
pub fn io_with_path(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> std::io::Error + '_ {
    move |e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

pub type Result<T> = std::result::Result<T, Error>;
