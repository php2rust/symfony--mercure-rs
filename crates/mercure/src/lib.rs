//! A Rust port of symfony/mercure: publishes updates to a Mercure hub and
//! builds the JWTs and cookies that authorize publishers and subscribers.
//!
//! Upstream: none

use std::sync::Mutex;

pub mod exception;
pub mod http;
pub mod internal;
pub mod jose;
pub mod jwt;
pub mod keys;
pub mod lcobucci;
pub mod matcher_input;
pub mod protocol_version;
pub mod update;

pub use exception::{Error, Result};
pub use jwt::grant::Grant;
pub use protocol_version::ProtocolVersion;
pub use update::Update;

/// `trigger_deprecation('symfony/mercure', '0.5', 'Class "%s" is
/// deprecated, use "%s" instead.', ...)`, which PHP runs when the class
/// file loads: once per class.
pub(crate) fn deprecated_class(class: &'static str, replacement: &'static str) {
    static TRIGGERED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let first = TRIGGERED.lock().is_ok_and(|mut triggered| {
        let first = !triggered.contains(&class);
        if first {
            triggered.push(class);
        }
        first
    });
    if first {
        symfony_deprecation_contracts::trigger_deprecation(
            b"symfony/mercure",
            b"0.5",
            format!("Class \"{class}\" is deprecated, use \"{replacement}\" instead.").as_bytes(),
        );
    }
}
