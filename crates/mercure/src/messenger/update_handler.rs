//! Publishes the updates dispatched on a message bus.
//!
//! Upstream: symfony/mercure src/Messenger/UpdateHandler.php

#![expect(
    clippy::disallowed_types,
    reason = "the handler holds the shared hub or publisher service"
)]

use std::sync::Arc;

use crate::exception::Result;
use crate::hub_interface::SharedHub;
use crate::publisher_interface::PublisherInterface;
use crate::update::Update;

/// `HubInterface|PublisherInterface $hub`.
#[derive(Debug, Clone)]
pub enum Target {
    /// A hub.
    Hub(SharedHub),
    /// A publisher (deprecated).
    Publisher(Arc<dyn PublisherInterface>),
}

/// `UpdateHandler`.
#[derive(Debug, Clone)]
pub struct UpdateHandler {
    hub: Target,
}

impl UpdateHandler {
    /// `UpdateHandler::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Messenger\\UpdateHandler";

    /// `new UpdateHandler($hub)`.
    pub const fn new(hub: Target) -> Self {
        Self { hub }
    }

    /// `__invoke($update)`.
    pub fn call(&self, update: &Update) -> Result<String> {
        match &self.hub {
            Target::Hub(hub) => hub.publish(update),
            Target::Publisher(publisher) => publisher.call(update),
        }
    }
}
