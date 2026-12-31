use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrcfError {
    InvalidKey(String),
    InvalidParameter(String),
    AuthenticationFailed(String),
}

impl fmt::Display for QrcfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QrcfError::InvalidKey(msg) => write!(f, "invalid key: {msg}"),
            QrcfError::InvalidParameter(msg) => write!(f, "invalid parameter: {msg}"),
            QrcfError::AuthenticationFailed(msg) => write!(f, "authentication failed: {msg}"),
        }
    }
}

impl std::error::Error for QrcfError {}

pub type Result<T> = std::result::Result<T, QrcfError>;
