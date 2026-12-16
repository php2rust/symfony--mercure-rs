//! Provides the JWT a publisher sends.
//!
//! Upstream: symfony/mercure src/Jwt/TokenProviderInterface.php

use std::fmt::Debug;

use crate::exception::Result;

/// `TokenProviderInterface`.
pub trait TokenProviderInterface: Debug + Send + Sync {
    /// `getJwt()`.
    fn get_jwt(&self) -> Result<String>;
}
