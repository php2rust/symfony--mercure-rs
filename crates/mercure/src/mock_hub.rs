//! A hub that calls a function instead of publishing, for tests.
//!
//! Upstream: symfony/mercure src/MockHub.php

use std::fmt;

use crate::exception::Result;
use crate::hub_interface::{HubInterface, cookie_name_or_default};
use crate::jwt::token_factory_interface::SharedTokenFactory;
use crate::jwt::token_provider_interface::SharedTokenProvider;
use crate::protocol_version::ProtocolVersion;
use crate::update::Update;

/// The publisher callable.
pub type PublisherFn = Box<dyn Fn(&Update) -> Result<String> + Send + Sync>;

/// `MockHub`.
pub struct MockHub {
    url: String,
    jwt_provider: SharedTokenProvider,
    publisher: PublisherFn,
    jwt_factory: Option<SharedTokenFactory>,
    public_url: Option<String>,
    cookie_name: String,
    protocol_version: ProtocolVersion,
}

impl fmt::Debug for MockHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockHub")
            .field("url", &self.url)
            .field("public_url", &self.public_url)
            .field("cookie_name", &self.cookie_name)
            .field("protocol_version", &self.protocol_version)
            .finish_non_exhaustive()
    }
}

/// `new MockHub()`'s optional arguments, by name; the default is PHP's.
#[derive(Debug, Default)]
pub struct MockHubOptions {
    /// `$jwtFactory`.
    pub jwt_factory: Option<SharedTokenFactory>,
    /// `$publicUrl`.
    pub public_url: Option<String>,
    /// `$cookieName`: the protocol's default when `None`.
    pub cookie_name: Option<String>,
    /// `$protocolVersion`: [`ProtocolVersion::V1`] when `None`.
    pub protocol_version: Option<ProtocolVersion>,
}

impl MockHub {
    /// `MockHub::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\MockHub";

    /// `new MockHub($url, $jwtProvider, $publisher, ...)`.
    pub fn new(
        url: impl Into<String>,
        jwt_provider: SharedTokenProvider,
        publisher: impl Fn(&Update) -> Result<String> + Send + Sync + 'static,
        options: MockHubOptions,
    ) -> Self {
        let protocol_version = options.protocol_version.unwrap_or(ProtocolVersion::V1);
        Self {
            url: url.into(),
            jwt_provider,
            publisher: Box::new(publisher),
            jwt_factory: options.jwt_factory,
            public_url: options.public_url,
            cookie_name: cookie_name_or_default(options.cookie_name, protocol_version),
            protocol_version,
        }
    }

    /// `getUrl()`.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// `getProvider()`.
    pub fn provider(&self) -> SharedTokenProvider {
        SharedTokenProvider::clone(&self.jwt_provider)
    }
}

impl HubInterface for MockHub {
    fn public_url(&self) -> String {
        self.public_url.clone().unwrap_or_else(|| self.url.clone())
    }

    fn factory(&self) -> Option<SharedTokenFactory> {
        self.jwt_factory.clone()
    }

    fn publish(&self, update: &Update) -> Result<String> {
        (self.publisher)(update)
    }

    fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }

    fn cookie_name(&self) -> String {
        self.cookie_name.clone()
    }

    fn url_method(&self) -> Option<Result<String>> {
        Some(Ok(self.url()))
    }

    fn provider_method(&self) -> Option<Result<SharedTokenProvider>> {
        Some(Ok(self.provider()))
    }
}
