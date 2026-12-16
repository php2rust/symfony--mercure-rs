//! The Mercure protocol version a hub speaks.
//!
//! Upstream: symfony/mercure src/ProtocolVersion.php

/// `ProtocolVersion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolVersion {
    /// `Legacy` (`'0.x'`).
    Legacy,
    /// `V1` (`'1.0'`).
    V1,
}

impl ProtocolVersion {
    /// The enum's backing value.
    pub const fn value(self) -> &'static str {
        match self {
            Self::Legacy => "0.x",
            Self::V1 => "1.0",
        }
    }

    /// `ProtocolVersion::tryFrom($value)`.
    pub fn try_from_value(value: &str) -> Option<Self> {
        match value {
            "0.x" => Some(Self::Legacy),
            "1.0" => Some(Self::V1),
            _ => None,
        }
    }

    /// `getDefaultCookieName()`.
    pub const fn default_cookie_name(self) -> &'static str {
        match self {
            Self::Legacy => "mercureAuthorization",
            Self::V1 => "__Secure-mercure_access_token",
        }
    }
}
