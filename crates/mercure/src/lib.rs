//! A Rust port of symfony/mercure: publishes updates to a Mercure hub and
//! builds the JWTs and cookies that authorize publishers and subscribers.
//!
//! Upstream: none

use std::sync::Mutex;

pub mod authorization;
pub mod debug;
pub mod discovery;
pub mod event_subscriber;
pub mod exception;
pub mod franken_php_hub;
pub mod http;
pub mod hub;
pub mod hub_interface;
pub mod hub_registry;
pub mod internal;
pub mod jose;
pub mod jwt;
pub mod keys;
pub mod lcobucci;
pub mod matcher_input;
pub mod messenger;
pub mod mock_hub;
pub mod protocol_version;
pub mod publisher;
pub mod publisher_interface;
pub mod twig;
pub mod update;

pub use exception::{Error, Result};
pub use jwt::grant::Grant;
pub use protocol_version::ProtocolVersion;
pub use update::Update;

/// `trigger_deprecation('symfony/mercure', '0.5', 'Class "%s" is
/// deprecated, use "%s" instead.', ...)`, which PHP runs when the class
/// file loads: once per class.
pub(crate) fn deprecated_class(class: &'static str, replacement: &'static str) {
    deprecated_once(
        class,
        &format!("Class \"{class}\" is deprecated, use \"{replacement}\" instead."),
    );
}

/// A deprecation of symfony/mercure 0.5 that PHP triggers when a file
/// loads: once per `key`.
pub(crate) fn deprecated_once(key: &'static str, message: &str) {
    static TRIGGERED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let first = TRIGGERED.lock().is_ok_and(|mut triggered| {
        let first = !triggered.contains(&key);
        if first {
            triggered.push(key);
        }
        first
    });
    if first {
        symfony_deprecation_contracts::trigger_deprecation(
            b"symfony/mercure",
            b"0.5",
            message.as_bytes(),
        );
    }
}
