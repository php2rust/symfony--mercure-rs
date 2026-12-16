//! A hub: where updates are published, and what subscribers connect to.
//!
//! Upstream: symfony/mercure src/HubInterface.php src/RemoteHubInterface.php

#![expect(
    clippy::disallowed_types,
    reason = "a hub is a shared service, as in PHP: the registry, the authorization helper and the Twig extension hold the same instance"
)]

use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;

use crate::exception::Result;
use crate::jwt::token_factory_interface::SharedTokenFactory;
use crate::jwt::token_provider_interface::SharedTokenProvider;
use crate::protocol_version::ProtocolVersion;
use crate::update::Update;

/// `HubInterface`.
pub trait HubInterface: Debug + Send + Sync + Any {
    /// `getPublicUrl()`.
    fn public_url(&self) -> String;

    /// `getFactory()`.
    fn factory(&self) -> Option<SharedTokenFactory>;

    /// `publish($update)`: the update's ID the hub returns.
    fn publish(&self, update: &Update) -> Result<String>;

    /// `getProtocolVersion()`.
    fn protocol_version(&self) -> ProtocolVersion;

    /// `getCookieName()`.
    fn cookie_name(&self) -> String;

    /// `$hub instanceof RemoteHubInterface`.
    fn as_remote(&self) -> Option<&dyn RemoteHubInterface> {
        None
    }

    /// `getUrl()` when the class has the method (`method_exists()`), as
    /// [`crate::mock_hub::MockHub`] has without being a remote hub.
    fn url_method(&self) -> Option<Result<String>> {
        self.as_remote().map(RemoteHubInterface::url)
    }

    /// `getProvider()` when the class has the method (`method_exists()`).
    fn provider_method(&self) -> Option<Result<SharedTokenProvider>> {
        None
    }
}

/// `RemoteHubInterface`: a hub reached at a URL.
pub trait RemoteHubInterface: HubInterface {
    /// `getUrl()`.
    fn url(&self) -> Result<String>;
}

/// A shared hub.
pub type SharedHub = Arc<dyn HubInterface>;

/// `getProtocolVersion()`'s default cookie name, or the given one.
pub(crate) fn cookie_name_or_default(
    cookie_name: Option<String>,
    protocol_version: ProtocolVersion,
) -> String {
    cookie_name.unwrap_or_else(|| protocol_version.default_cookie_name().to_owned())
}
