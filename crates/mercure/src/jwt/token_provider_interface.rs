//! Provides the JWT a publisher sends.
//!
//! Upstream: symfony/mercure src/Jwt/TokenProviderInterface.php

#![expect(
    clippy::disallowed_types,
    reason = "a token provider is a shared service, as in PHP"
)]

use std::fmt::Debug;
use std::sync::Arc;

use crate::exception::Result;

/// `TokenProviderInterface`.
pub trait TokenProviderInterface: Debug + Send + Sync {
    /// `getJwt()`.
    fn get_jwt(&self) -> Result<String>;
}

/// A shared token provider.
pub type SharedTokenProvider = Arc<dyn TokenProviderInterface>;
