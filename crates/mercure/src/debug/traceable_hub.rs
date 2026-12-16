//! A hub that records what it publishes, for the profiler.
//!
//! Upstream: symfony/mercure src/Debug/TraceableHub.php

#![expect(
    clippy::disallowed_types,
    reason = "the stopwatch is the shared profiler service"
)]

use std::sync::Arc;

use symfony_stopwatch::Stopwatch;

use crate::debug::{Message, Messages};
use crate::exception::{Error, Kind, Result};
use crate::hub_interface::{HubInterface, RemoteHubInterface, SharedHub};
use crate::jwt::token_factory_interface::SharedTokenFactory;
use crate::jwt::token_provider_interface::SharedTokenProvider;
use crate::protocol_version::ProtocolVersion;
use crate::update::Update;

/// `TraceableHub`.
#[derive(Debug)]
pub struct TraceableHub {
    hub: SharedHub,
    stopwatch: Arc<Stopwatch>,
    messages: Messages,
}

impl TraceableHub {
    /// `TraceableHub::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Debug\\TraceableHub";

    /// `new TraceableHub($hub, $stopwatch)`.
    pub fn new(hub: SharedHub, stopwatch: Arc<Stopwatch>) -> Self {
        Self {
            hub,
            stopwatch,
            messages: Messages::default(),
        }
    }

    /// `getProvider()`.
    pub fn provider(&self) -> Result<SharedTokenProvider> {
        self.hub.provider_method().unwrap_or_else(|| {
            Err(Error::new(
                Kind::PhpRuntime,
                "The getProvider() method is not implemented by the decorated hub.",
            ))
        })
    }

    /// `reset()`.
    pub fn reset(&self) {
        self.messages.reset();
    }

    /// `count()`.
    pub fn count(&self) -> usize {
        self.messages.count()
    }

    /// `getMessages()`.
    pub fn messages(&self) -> Vec<Message> {
        self.messages.all()
    }

    /// `getDuration()`.
    pub fn duration(&self) -> f64 {
        self.messages.duration()
    }

    /// `getMemory()`.
    pub fn memory(&self) -> i64 {
        self.messages.memory()
    }
}

impl HubInterface for TraceableHub {
    fn public_url(&self) -> String {
        self.hub.public_url()
    }

    fn factory(&self) -> Option<SharedTokenFactory> {
        self.hub.factory()
    }

    fn publish(&self, update: &Update) -> Result<String> {
        self.messages
            .trace(&self.stopwatch, Self::CLASS, update, || {
                self.hub.publish(update)
            })
    }

    fn protocol_version(&self) -> ProtocolVersion {
        self.hub.protocol_version()
    }

    fn cookie_name(&self) -> String {
        self.hub.cookie_name()
    }

    fn as_remote(&self) -> Option<&dyn RemoteHubInterface> {
        Some(self)
    }

    fn provider_method(&self) -> Option<Result<SharedTokenProvider>> {
        Some(self.provider())
    }
}

impl RemoteHubInterface for TraceableHub {
    fn url(&self) -> Result<String> {
        self.hub.url_method().unwrap_or_else(|| {
            Err(Error::new(
                Kind::PhpRuntime,
                "The getUrl() method is not implemented by the decorated hub.",
            ))
        })
    }
}
