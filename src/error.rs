use core::fmt::{self, Display, Formatter};

#[repr(u8)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Decryption = 1,
    Encoding = 2,
    InvalidKey = 3,
    LimitExceeded = 4,
    Misuse = 5,
    Verification = 6,
    Unknown = 255,
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Decryption => "decryption failed",
            Self::Encoding => "invalid encoding",
            Self::InvalidKey => "invalid key",
            Self::LimitExceeded => "limit exceeded",
            Self::Misuse => "misuse",
            Self::Verification => "verification failed",
            Self::Unknown => "unknown error",
        })
    }
}

impl core::error::Error for Error {}
