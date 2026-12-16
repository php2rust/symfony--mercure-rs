//! Port of tests/FrankenPhpHubTest.php.
//!
//! `mercure_publish()` is defined for one thread only: each test runs on
//! its own thread, as `testPublish` runs in its own process upstream.
//!
//! Upstream: symfony/mercure tests/FrankenPhpHubTest.php

use mercure::franken_php_hub::{FrankenPhpHub, define_mercure_publish, mercure_publish_exists};
use mercure::hub_interface::HubInterface;
use mercure::{ProtocolVersion, Update};

use crate::support::assert_error;

const PUBLIC_URL: &str = "https://example.com/.well-known/mercure";
const RUNTIME: &str = "Symfony\\Component\\Mercure\\Exception\\RuntimeException";

/// `tests/Fixtures/mercure_publish.php`
fn mercure_publish(
    _topics: &[String],
    _data: &str,
    _private: bool,
    _id: Option<&str>,
    _type: Option<&str>,
    _retry: Option<i64>,
) -> String {
    "urn:uuid:published".to_owned()
}

#[test]
fn testSubscribingWorksWithoutFrankenPhp() {
    assert!(!mercure_publish_exists());

    let hub = FrankenPhpHub::new(
        PUBLIC_URL,
        None,
        Some("custom_cookie".to_owned()),
        ProtocolVersion::Legacy,
    );

    assert_eq!(PUBLIC_URL, hub.public_url());
    assert_eq!("custom_cookie", hub.cookie_name());
    assert_eq!(ProtocolVersion::Legacy, hub.protocol_version());
}

#[test]
fn testPublishWithoutFrankenPhpThrows() {
    assert!(!mercure_publish_exists());

    assert_error(
        FrankenPhpHub::new(PUBLIC_URL, None, None, ProtocolVersion::V1)
            .publish(&Update::simple("https://example.com/books/1", "data")),
        RUNTIME,
        "The mercure_publish() function is not available",
    );
}

#[test]
fn testPublish() {
    define_mercure_publish(mercure_publish);

    assert_eq!(
        "urn:uuid:published",
        FrankenPhpHub::new(PUBLIC_URL, None, None, ProtocolVersion::V1)
            .publish(&Update::simple("https://example.com/books/1", "data"))
            .unwrap()
    );
}
