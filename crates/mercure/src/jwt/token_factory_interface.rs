//! Creates JWTs.
//!
//! Upstream: symfony/mercure src/Jwt/TokenFactoryInterface.php

use std::fmt::Debug;

use php_value::PhpArray;

use crate::exception::Result;
use crate::jwt::grant::Grant;

/// `TokenFactoryInterface`.
pub trait TokenFactoryInterface: Debug + Send + Sync {
    /// `create($grants, $additionalClaims)`.
    fn create(&self, grants: &[Grant], additional_claims: &PhpArray) -> Result<String>;
}
