//! A JWT from a callable.
//!
//! Upstream: symfony/mercure src/Jwt/CallableTokenProvider.php

use std::fmt;

use crate::exception::Result;
use crate::jwt::token_provider_interface::TokenProviderInterface;

/// The callable.
pub type Provider = Box<dyn Fn() -> Result<String> + Send + Sync>;

/// `CallableTokenProvider`.
pub struct CallableTokenProvider {
    provider: Provider,
}

impl fmt::Debug for CallableTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallableTokenProvider")
            .finish_non_exhaustive()
    }
}

impl CallableTokenProvider {
    /// `new CallableTokenProvider($provider)`.
    pub fn new(provider: impl Fn() -> Result<String> + Send + Sync + 'static) -> Self {
        Self {
            provider: Box::new(provider),
        }
    }
}

impl TokenProviderInterface for CallableTokenProvider {
    fn get_jwt(&self) -> Result<String> {
        (self.provider)()
    }
}
