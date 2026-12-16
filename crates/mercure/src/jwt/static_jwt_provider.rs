//! A fixed JWT, as a callable (deprecated since 0.5).
//!
//! Upstream: symfony/mercure src/Jwt/StaticJwtProvider.php

/// `StaticJwtProvider` (deprecated: use
/// [`StaticTokenProvider`](crate::jwt::static_token_provider::StaticTokenProvider)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticJwtProvider {
    jwt: String,
}

impl StaticJwtProvider {
    /// `new StaticJwtProvider($jwt)`; triggers the class's deprecation.
    pub fn new(jwt: impl Into<String>) -> Self {
        crate::deprecated_class(
            "Symfony\\Component\\Mercure\\Jwt\\StaticJwtProvider",
            "Symfony\\Component\\Mercure\\Jwt\\StaticTokenProvider",
        );
        Self { jwt: jwt.into() }
    }

    /// `__invoke()`.
    pub fn call(&self) -> String {
        self.jwt.clone()
    }
}
