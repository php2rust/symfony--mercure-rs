//! Adds the Link header that advertises the Mercure hub to clients.
//!
//! Upstream: symfony/mercure src/Discovery.php

#![expect(
    clippy::disallowed_types,
    reason = "web-link's providers share their links"
)]

use std::sync::Arc;

use php2rs_compatibility_tools::value::Value;
use symfony_http_foundation::request::Request;
use symfony_web_link::generic_link_provider::GenericLinkProvider;
use symfony_web_link::link::Link;

use crate::exception::{Error, Result};
use crate::hub_registry::HubRegistry;

/// `Discovery`.
#[derive(Debug, Clone)]
pub struct Discovery {
    registry: HubRegistry,
}

impl Discovery {
    /// `Discovery::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Discovery";

    /// `new Discovery($registry)`.
    pub const fn new(registry: HubRegistry) -> Self {
        Self { registry }
    }

    /// `addLink($request, $hub)`: adds the mercure link to the request's
    /// `_links`.
    pub fn add_link(&self, request: &mut Request, hub: Option<&str>) -> Result<()> {
        // Prevent issues with NelmioCorsBundle
        if is_preflight_request(request)? {
            return Ok(());
        }

        let hub_instance = self.registry.hub(hub)?;
        let link = Arc::new(Link::new(Some("mercure"), &hub_instance.public_url()));

        let links = request.attributes().get("_links", Value::Null);
        if links.is_null() {
            request
                .attributes_mut()
                .set("_links", GenericLinkProvider::new([link]).value());
            return Ok(());
        }
        let Some(provider) = GenericLinkProvider::of(&links) else {
            return Err(Error::with_class(
                "Error",
                Vec::new(),
                format!(
                    "Call to undefined method {}::withLink()",
                    links.debug_type()
                ),
                None,
            ));
        };
        request
            .attributes_mut()
            .set("_links", provider.with_link(link).value());
        Ok(())
    }
}

/// `isPreflightRequest()`.
fn is_preflight_request(request: &mut Request) -> Result<bool> {
    let options = request.is_method("OPTIONS").map_err(|error| {
        let message = String::from_utf8_lossy(error.message().as_bytes()).into_owned();
        Error::with_class(
            error.class().name(),
            Vec::new(),
            message,
            Some(Box::new(error)),
        )
    })?;
    Ok(options && request.headers().has("Access-Control-Request-Method"))
}
