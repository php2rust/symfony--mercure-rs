//! The hub reached over HTTP.
//!
//! Upstream: symfony/mercure src/Hub.php

use std::fmt;

use php2rs_compatibility_tools::value::PhpArray;

use crate::exception::{Error, Result};
use crate::http::{self, SharedHttpClient};
use crate::hub_interface::{HubInterface, RemoteHubInterface, cookie_name_or_default};
use crate::internal::query_builder;
use crate::jwt::token_factory_interface::SharedTokenFactory;
use crate::jwt::token_provider_interface::SharedTokenProvider;
use crate::protocol_version::ProtocolVersion;
use crate::update::Update;

/// `Hub`.
pub struct Hub {
    url: String,
    jwt_provider: SharedTokenProvider,
    jwt_factory: Option<SharedTokenFactory>,
    public_url: Option<String>,
    http_client: SharedHttpClient,
    cookie_name: String,
    protocol_version: ProtocolVersion,
}

impl fmt::Debug for Hub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hub")
            .field("url", &self.url)
            .field("jwt_provider", &self.jwt_provider)
            .field("jwt_factory", &self.jwt_factory)
            .field("public_url", &self.public_url)
            .field("cookie_name", &self.cookie_name)
            .field("protocol_version", &self.protocol_version)
            .finish_non_exhaustive()
    }
}

/// `new Hub()`'s optional arguments, by name; the default is PHP's.
#[derive(Default)]
pub struct HubOptions {
    /// `$jwtFactory`.
    pub jwt_factory: Option<SharedTokenFactory>,
    /// `$publicUrl`.
    pub public_url: Option<String>,
    /// `$httpClient`: `HttpClient::create()` when `None`.
    pub http_client: Option<SharedHttpClient>,
    /// `$cookieName`: the protocol's default when `None`.
    pub cookie_name: Option<String>,
    /// `$protocolVersion`: [`ProtocolVersion::V1`] when `None`.
    pub protocol_version: Option<ProtocolVersion>,
}

impl fmt::Debug for HubOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubOptions")
            .field("jwt_factory", &self.jwt_factory)
            .field("public_url", &self.public_url)
            .field("http_client", &self.http_client.is_some())
            .field("cookie_name", &self.cookie_name)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

impl Hub {
    /// `Hub::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Hub";

    /// `new Hub($url, $jwtProvider, ...)`.
    pub fn new(
        url: impl Into<String>,
        jwt_provider: SharedTokenProvider,
        options: HubOptions,
    ) -> Result<Self> {
        let http_client = match options.http_client {
            Some(client) => client,
            None => http::default_client()?,
        };
        let protocol_version = options.protocol_version.unwrap_or(ProtocolVersion::V1);
        Ok(Self {
            url: url.into(),
            jwt_provider,
            jwt_factory: options.jwt_factory,
            public_url: options.public_url,
            http_client,
            cookie_name: cookie_name_or_default(options.cookie_name, protocol_version),
            protocol_version,
        })
    }

    /// `getProvider()`.
    pub fn provider(&self) -> SharedTokenProvider {
        SharedTokenProvider::clone(&self.jwt_provider)
    }
}

impl HubInterface for Hub {
    fn public_url(&self) -> String {
        self.public_url.clone().unwrap_or_else(|| self.url.clone())
    }

    fn factory(&self) -> Option<SharedTokenFactory> {
        self.jwt_factory.clone()
    }

    fn publish(&self, update: &Update) -> Result<String> {
        let body = post_data(update);
        let jwt = self.jwt_provider.get_jwt()?;
        validate_jwt(&jwt)?;
        let mut headers = PhpArray::new();
        headers.insert("Content-Type", "application/x-www-form-urlencoded".into());
        let mut options = PhpArray::new();
        options.insert("auth_bearer", jwt.into());
        options.insert("headers", headers.into());
        options.insert("body", body.into());
        self.http_client
            .request("POST", self.url.as_bytes(), options)
            .and_then(|response| response.get_content(true))
            .map(|content| String::from_utf8_lossy(content.as_bytes()).into_owned())
            .map_err(|error| http::wrap(error, "Failed to send an update."))
    }

    fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }

    fn cookie_name(&self) -> String {
        self.cookie_name.clone()
    }

    fn as_remote(&self) -> Option<&dyn RemoteHubInterface> {
        Some(self)
    }

    fn provider_method(&self) -> Option<Result<SharedTokenProvider>> {
        Some(Ok(self.provider()))
    }
}

impl RemoteHubInterface for Hub {
    fn url(&self) -> Result<String> {
        Ok(self.url.clone())
    }
}

/// The form body of an update.
pub(crate) fn post_data(update: &Update) -> String {
    use query_builder::Field;
    query_builder::build(&[
        ("topic", Some(Field::Many(update.topics().to_vec()))),
        ("data", Some(Field::One(update.data().to_owned()))),
        (
            "private",
            update.is_private().then(|| Field::One("on".to_owned())),
        ),
        ("id", update.id().map(|id| Field::One(id.to_owned()))),
        (
            "type",
            update.r#type().map(|r#type| Field::One(r#type.to_owned())),
        ),
        (
            "retry",
            update.retry().map(|retry| Field::One(retry.to_string())),
        ),
    ])
}

/// `validateJwt()`: `/^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]*$/`
/// (`$` also matches before a final newline).
pub(crate) fn validate_jwt(jwt: &str) -> Result<()> {
    let jwt = jwt.strip_suffix('\n').unwrap_or(jwt);
    let part = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    let parts: Vec<&str> = jwt.split('.').collect();
    let valid = parts.len() == 3
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts.iter().all(|piece| part(piece));
    if valid {
        Ok(())
    } else {
        Err(Error::invalid_argument("The provided JWT is not valid."))
    }
}
