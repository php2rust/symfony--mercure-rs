//! A fixed JWT.
//!
//! Upstream: symfony/mercure src/Jwt/StaticTokenProvider.php

use crate::exception::Result;
use crate::jwt::token_provider_interface::TokenProviderInterface;

/// `StaticTokenProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticTokenProvider {
    token: String,
}

impl StaticTokenProvider {
    /// `new StaticTokenProvider($token)`.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

impl TokenProviderInterface for StaticTokenProvider {
    fn get_jwt(&self) -> Result<String> {
        Ok(self.token.clone())
    }
}
