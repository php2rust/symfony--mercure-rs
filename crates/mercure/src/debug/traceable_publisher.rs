//! A publisher that records what it publishes, for the profiler
//! (deprecated since 0.5: use
//! [`TraceableHub`](crate::debug::traceable_hub::TraceableHub)).
//!
//! Upstream: symfony/mercure src/Debug/TraceablePublisher.php

#![expect(
    clippy::disallowed_types,
    reason = "the publisher and the stopwatch are shared services"
)]

use std::sync::Arc;

use symfony_stopwatch::Stopwatch;

use crate::debug::{Message, Messages};
use crate::exception::Result;
use crate::publisher_interface::{PublisherInterface, trigger_interface_deprecation};
use crate::update::Update;

/// `TraceablePublisher` (deprecated).
#[derive(Debug)]
pub struct TraceablePublisher {
    publisher: Arc<dyn PublisherInterface>,
    stopwatch: Arc<Stopwatch>,
    messages: Messages,
}

impl TraceablePublisher {
    /// `TraceablePublisher::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Debug\\TraceablePublisher";

    /// `new TraceablePublisher($publisher, $stopwatch)`; triggers the
    /// class's deprecation.
    pub fn new(publisher: Arc<dyn PublisherInterface>, stopwatch: Arc<Stopwatch>) -> Self {
        crate::deprecated_class(
            Self::CLASS,
            "Symfony\\Component\\Mercure\\Debug\\TraceableHub",
        );
        trigger_interface_deprecation();
        Self {
            publisher,
            stopwatch,
            messages: Messages::default(),
        }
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

impl PublisherInterface for TraceablePublisher {
    fn call(&self, update: &Update) -> Result<String> {
        self.messages
            .trace(&self.stopwatch, Self::CLASS, update, || {
                self.publisher.call(update)
            })
    }
}
