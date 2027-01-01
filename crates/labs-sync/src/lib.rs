pub mod adhoc;
pub mod git;
pub mod github;
pub mod json;
pub mod manifest;
pub mod sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    Runtime,
    Policy,
    RateLimit,
}

impl ExitKind {
    pub fn code(self) -> i32 {
        match self {
            Self::Runtime => 1,
            Self::Policy => 2,
            Self::RateLimit => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppError {
    pub kind: ExitKind,
    pub message: String,
}

impl AppError {
    pub fn runtime(msg: impl Into<String>) -> Self {
        Self {
            kind: ExitKind::Runtime,
            message: msg.into(),
        }
    }

    pub fn policy(msg: impl Into<String>) -> Self {
        Self {
            kind: ExitKind::Policy,
            message: msg.into(),
        }
    }

    pub fn rate_limit(msg: impl Into<String>) -> Self {
        Self {
            kind: ExitKind::RateLimit,
            message: msg.into(),
        }
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}
