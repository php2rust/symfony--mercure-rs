//! Publishes updates (deprecated since 0.5: use a hub).
//!
//! Upstream: symfony/mercure src/PublisherInterface.php

use std::fmt::Debug;

use crate::exception::Result;
use crate::update::Update;

/// `PublisherInterface` (deprecated: use
/// [`HubInterface`](crate::hub_interface::HubInterface)).
pub trait PublisherInterface: Debug + Send + Sync {
    /// `__invoke($update)`.
    fn call(&self, update: &Update) -> Result<String>;
}

/// The interface's deprecation, which PHP triggers when the interface
/// loads: once.
pub(crate) fn trigger_interface_deprecation() {
    crate::deprecated_once(
        "Symfony\\Component\\Mercure\\PublisherInterface",
        "Interface \"Symfony\\Component\\Mercure\\PublisherInterface\" is deprecated, use \"Symfony\\Component\\Mercure\\HubInterface\" instead.",
    );
}
