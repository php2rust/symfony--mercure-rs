//! Port of Symfony\Component\Notifier\Bridge\Mercure\MercureTransportFactory.
//!
//! Symfony source copyright (c) Fabien Potencier; distributed under MIT.
//!
//! Upstream: symfony/mercure-notifier MercureTransportFactory.php

#![expect(
    clippy::disallowed_types,
    reason = "transports and dispatchers are shared services, as in PHP"
)]

use std::sync::Arc;

use mercure::hub_registry::HubRegistry;
use php2rs_compatibility_tools::value::Value;
use symfony_event_dispatcher_contracts::EventDispatcherInterface;
use symfony_notifier::transport::{
    AbstractTransportFactory, Dsn, SharedTransport, TransportFactoryInterface,
};
use symfony_notifier::{Error, Result};

use crate::{MercureTransport, Topics};

const SCHEME: &str = "mercure";

/// `final class MercureTransportFactory extends AbstractTransportFactory`.
#[derive(Debug, Clone)]
pub struct MercureTransportFactory {
    registry: HubRegistry,
    base: AbstractTransportFactory,
}

impl MercureTransportFactory {
    /// `MercureTransportFactory::class`.
    pub const CLASS: &'static str =
        "Symfony\\Component\\Notifier\\Bridge\\Mercure\\MercureTransportFactory";

    /// `new MercureTransportFactory($registry, $dispatcher)`. The HTTP client
    /// of the parent class is not used: the hub has its own client.
    #[must_use]
    pub fn new(
        registry: HubRegistry,
        dispatcher: Option<Arc<dyn EventDispatcherInterface>>,
    ) -> Self {
        Self {
            registry,
            base: AbstractTransportFactory::new(dispatcher),
        }
    }

    /// `create($dsn)` as a `MercureTransport`.
    pub fn create_mercure(&self, dsn: &Dsn) -> Result<MercureTransport> {
        if dsn.get_scheme() != SCHEME {
            return Err(Error::unsupported_scheme(dsn, Some(SCHEME), &[SCHEME]));
        }

        let hub_id = dsn.get_host();
        let topic = match dsn.get_option("topic", Value::Null) {
            Value::Null => None,
            Value::Array(topics) => Some(Topics::Many(topics)),
            topic => topic
                .to_php_string()
                .map(|topic| Topics::One(topic.to_string_lossy().into_owned())),
        };

        let hub = self.registry.hub(Some(hub_id)).map_err(|_| {
            let names: Vec<_> = self
                .registry
                .all()
                .iter()
                .map(|(name, _)| &**name)
                .collect();
            let message = format!(
                "Hub \"{hub_id}\" not found. Did you mean one of: \"{}\"?",
                names.join("\", \"")
            );
            Error::incomplete_dsn(&message, None)
        })?;

        let dispatcher = self.base.dispatcher().cloned();
        Ok(MercureTransport::new(hub, hub_id, topic, dispatcher))
    }
}

impl TransportFactoryInterface for MercureTransportFactory {
    fn create(&self, dsn: &Dsn) -> Result<SharedTransport> {
        Ok(Arc::new(self.create_mercure(dsn)?))
    }

    fn supports(&self, dsn: &Dsn) -> bool {
        AbstractTransportFactory::supports(dsn, &[SCHEME])
    }
}
