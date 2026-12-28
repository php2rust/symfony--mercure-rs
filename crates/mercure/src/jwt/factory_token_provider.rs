//! A JWT from a token factory.
//!
//! Upstream: symfony/mercure src/Jwt/FactoryTokenProvider.php

#![expect(
    clippy::disallowed_types,
    reason = "the token factory is a shared service, as in PHP"
)]

use std::sync::Arc;

use php2rs_compatibility_tools::value::PhpArray;

use crate::exception::Result;
use crate::jwt::grant::Grant;
use crate::jwt::token_factory_interface::TokenFactoryInterface;
use crate::jwt::token_provider_interface::TokenProviderInterface;

/// `FactoryTokenProvider`.
#[derive(Debug, Clone)]
pub struct FactoryTokenProvider {
    factory: Arc<dyn TokenFactoryInterface>,
    grants: Vec<Grant>,
    additional_claims: PhpArray,
}

impl FactoryTokenProvider {
    /// `new FactoryTokenProvider($factory, $grants, $additionalClaims)`.
    pub const fn new(
        factory: Arc<dyn TokenFactoryInterface>,
        grants: Vec<Grant>,
        additional_claims: PhpArray,
    ) -> Self {
        Self {
            factory,
            grants,
            additional_claims,
        }
    }
}

impl TokenProviderInterface for FactoryTokenProvider {
    fn get_jwt(&self) -> Result<String> {
        self.factory.create(&self.grants, &self.additional_claims)
    }
}
