//! The hubs, by name, with a default one.
//!
//! Upstream: symfony/mercure src/HubRegistry.php

use crate::exception::{Error, Result};
use crate::hub_interface::SharedHub;

/// `HubRegistry`.
#[derive(Debug, Clone)]
pub struct HubRegistry {
    default_hub: SharedHub,
    hubs: Vec<(String, SharedHub)>,
}

impl HubRegistry {
    /// `HubRegistry::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\HubRegistry";

    /// `new HubRegistry($defaultHub, $hubs)`.
    pub const fn new(default_hub: SharedHub, hubs: Vec<(String, SharedHub)>) -> Self {
        Self { default_hub, hubs }
    }

    /// `getHub($name)`: the default hub for `None`.
    pub fn hub(&self, name: Option<&str>) -> Result<SharedHub> {
        let Some(name) = name else {
            return Ok(SharedHub::clone(&self.default_hub));
        };
        self.hubs
            .iter()
            .find(|(hub_name, _)| hub_name == name)
            .map(|(_, hub)| SharedHub::clone(hub))
            .ok_or_else(|| Error::invalid_argument("Invalid hub name provided."))
    }

    /// `all()`.
    pub fn all(&self) -> &[(String, SharedHub)] {
        &self.hubs
    }
}
