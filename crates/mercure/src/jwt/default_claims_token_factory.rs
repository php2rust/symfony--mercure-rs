//! Adds default claims to the tokens of another factory.
//!
//! Upstream: symfony/mercure src/Jwt/DefaultClaimsTokenFactory.php

#![expect(
    clippy::disallowed_types,
    reason = "the decorated factory is a shared service, as in PHP"
)]

use std::sync::Arc;

use php2rs_compatibility_tools::value::PhpArray;

use crate::exception::Result;
use crate::jwt::grant::Grant;
use crate::jwt::token_factory_interface::TokenFactoryInterface;

/// `DefaultClaimsTokenFactory`.
#[derive(Debug, Clone)]
pub struct DefaultClaimsTokenFactory {
    decorated: Arc<dyn TokenFactoryInterface>,
    default_claims: PhpArray,
}

impl DefaultClaimsTokenFactory {
    /// `new DefaultClaimsTokenFactory($decorated, $defaultClaims)`.
    pub const fn new(decorated: Arc<dyn TokenFactoryInterface>, default_claims: PhpArray) -> Self {
        Self {
            decorated,
            default_claims,
        }
    }
}

impl TokenFactoryInterface for DefaultClaimsTokenFactory {
    fn create(&self, grants: &[Grant], additional_claims: &PhpArray) -> Result<String> {
        // $additionalClaims + $this->defaultClaims
        let mut claims = additional_claims.clone();
        for (name, value) in self.default_claims.iter() {
            if !claims.contains_key(name) {
                claims.insert(name.clone(), value.clone());
            }
        }
        self.decorated.create(grants, &claims)
    }
}
