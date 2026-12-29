//! A hub whose methods are not called.
//!
//! Upstream: symfony/mercure-notifier Tests/Fixtures/DummyHub.php

use mercure::hub_interface::HubInterface;
use mercure::jwt::token_factory_interface::SharedTokenFactory;
use mercure::{ProtocolVersion, Result, Update};

#[derive(Debug)]
pub struct DummyHub;

impl HubInterface for DummyHub {
    fn public_url(&self) -> String {
        panic!("not called")
    }

    fn factory(&self) -> Option<SharedTokenFactory> {
        None
    }

    fn publish(&self, _: &Update) -> Result<String> {
        panic!("not called")
    }

    fn protocol_version(&self) -> ProtocolVersion {
        panic!("not called")
    }

    fn cookie_name(&self) -> String {
        panic!("not called")
    }
}
