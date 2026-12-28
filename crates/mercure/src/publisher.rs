//! Publishes updates to a hub over HTTP (deprecated since 0.5: use
//! [`Hub`](crate::hub::Hub)).
//!
//! Upstream: symfony/mercure src/Publisher.php

use std::fmt;

use php2rs_compatibility_tools::value::PhpArray;

use crate::exception::Result;
use crate::http::{self, SharedHttpClient};
use crate::hub::{post_data, validate_jwt};
use crate::jwt::token_provider_interface::SharedTokenProvider;
use crate::publisher_interface::{PublisherInterface, trigger_interface_deprecation};
use crate::update::Update;

/// A callable JWT provider, called with the update.
pub type JwtCallable = Box<dyn Fn(&Update) -> Result<String> + Send + Sync>;

/// `TokenProviderInterface|callable $jwtProvider`.
pub enum JwtProvider {
    /// A token provider.
    Provider(SharedTokenProvider),
    /// A callable, called with the update.
    Callable(JwtCallable),
}

impl fmt::Debug for JwtProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(provider) => f.debug_tuple("Provider").field(provider).finish(),
            Self::Callable(_) => f.write_str("Callable"),
        }
    }
}

/// `Publisher` (deprecated).
pub struct Publisher {
    hub_url: String,
    jwt_provider: JwtProvider,
    http_client: SharedHttpClient,
}

impl fmt::Debug for Publisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Publisher")
            .field("hub_url", &self.hub_url)
            .field("jwt_provider", &self.jwt_provider)
            .finish_non_exhaustive()
    }
}

impl Publisher {
    /// `Publisher::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Publisher";

    /// `new Publisher($hubUrl, $jwtProvider, $httpClient)`; triggers the
    /// class's deprecation.
    pub fn new(
        hub_url: impl Into<String>,
        jwt_provider: JwtProvider,
        http_client: Option<SharedHttpClient>,
    ) -> Result<Self> {
        crate::deprecated_class(Self::CLASS, "Symfony\\Component\\Mercure\\Hub");
        trigger_interface_deprecation();
        let http_client = match http_client {
            Some(client) => client,
            None => http::default_client()?,
        };
        Ok(Self {
            hub_url: hub_url.into(),
            jwt_provider,
            http_client,
        })
    }
}

impl PublisherInterface for Publisher {
    fn call(&self, update: &Update) -> Result<String> {
        let body = post_data(update);
        let jwt = match &self.jwt_provider {
            JwtProvider::Provider(provider) => provider.get_jwt()?,
            JwtProvider::Callable(callable) => callable(update)?,
        };
        validate_jwt(&jwt)?;
        let mut options = PhpArray::new();
        options.insert("auth_bearer", jwt.into());
        options.insert("body", body.into());
        self.http_client
            .request("POST", self.hub_url.as_bytes(), options)
            .and_then(|response| response.get_content(true))
            .map(|content| String::from_utf8_lossy(content.as_bytes()).into_owned())
            .map_err(http::rethrow)
    }
}
