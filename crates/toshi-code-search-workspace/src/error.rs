use std::fmt;

/// Failures reported by a workspace host or while validating a search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsErrorKind {
    NotFound,
    PolicyDenied,
    NotGranted,
    Cancelled,
    InvalidArgument,
    Unreachable,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsError {
    pub kind: FsErrorKind,
    pub message: String,
    pub field: Option<String>,
}

impl FsError {
    pub fn new(kind: FsErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            field: None,
        }
    }

    pub fn invalid_argument(field: &str, message: impl Into<String>) -> Self {
        Self {
            field: Some(field.into()),
            ..Self::new(FsErrorKind::InvalidArgument, message)
        }
    }

    pub fn cancelled() -> Self {
        Self::new(FsErrorKind::Cancelled, "the caller cancelled the call")
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(FsErrorKind::Internal, message)
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FsError {}
