//! Creates JWTs.
//!
//! Upstream: symfony/mercure src/Jwt/TokenFactoryInterface.php

#![expect(
    clippy::disallowed_types,
    reason = "a token factory is a shared service, as in PHP"
)]

use std::fmt::Debug;
use std::sync::Arc;

use php2rs_compatibility_tools::value::PhpArray;

use crate::exception::Result;
use crate::jwt::grant::Grant;
use crate::matcher_input::grant_of;

/// `TokenFactoryInterface`.
pub trait TokenFactoryInterface: Debug + Send + Sync {
    /// `create($grants, $additionalClaims)`.
    fn create(&self, grants: &[Grant], additional_claims: &PhpArray) -> Result<String>;

    /// `create($grants, $additionalClaims)` called with a PHP array of
    /// grants, as a caller without types does: an item that is not a
    /// `Grant` fails as `JwtClaims::assertCreateArguments()` makes it.
    fn create_from_array(&self, grants: &PhpArray, additional_claims: &PhpArray) -> Result<String> {
        let grants = grants
            .iter()
            .map(|(_, grant)| grant_of(grant))
            .collect::<Result<Vec<_>>>()?;
        self.create(&grants, additional_claims)
    }
}

/// A shared token factory.
pub type SharedTokenFactory = Arc<dyn TokenFactoryInterface>;
