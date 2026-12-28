//! Port of tests/HubTest.php.
//!
//! Upstream: symfony/mercure tests/HubTest.php

#![expect(
    clippy::disallowed_types,
    reason = "the hub takes its HTTP client as a shared service"
)]

use std::sync::Arc;

use mercure::hub::{Hub, HubOptions};
use mercure::hub_interface::HubInterface;
use mercure::{ProtocolVersion, Update};
use php2rs_compatibility_tools::value::{Key, PhpArray, Value, php_array};
use symfony_http_client::{
    Exception, HttpClientInterface, MockHttpClient, MockResponse, ResponseFactory,
};

use crate::support::{INVALID_ARGUMENT, assert_error, at, static_provider};

/// `HubTest::URL`.
pub const URL: &str = "https://demo.mercure.rocks/.well-known/mercure";
/// `HubTest::JWT`.
pub const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJtZXJjdXJlIjp7InN1YnNjcmliZSI6WyIqIl0sInB1Ymxpc2giOlsiKiJdfX0.M1yJUov4a6oLrigTqBZQO_ohWUsg3Uz1bnLD4MIyWLo";
const RUNTIME: &str = "Symfony\\Component\\Mercure\\Exception\\RuntimeException";
const BODY: &str = "topic=https%3A%2F%2Fdemo.mercure.rocks%2Fdemo%2Fbooks%2F1.jsonld&data=Hi+from+Symfony%21&private=on&id=id&retry=3";

/// `HubTest::AUTH_HEADER`.
pub fn auth_header() -> String {
    format!("Authorization: Bearer {JWT}")
}

/// `$options['normalized_headers'][$name][0]`.
pub fn header(options: &PhpArray, name: &str) -> Value {
    at(
        options,
        &[
            Key::from("normalized_headers"),
            Key::from(name),
            Key::Int(0),
        ],
    )
}

/// The assertions every callback of these tests makes on the request.
pub fn assert_publish_request(method: &str, url: &[u8], options: &PhpArray) {
    assert_eq!("POST", method);
    assert_eq!(URL.as_bytes(), url);
    assert_eq!(Value::from(auth_header()), header(options, "authorization"));
    assert_eq!(Value::from(BODY), at(options, &[Key::from("body")]));
}

/// The update these tests publish.
pub fn book_update() -> Update {
    Update::new(
        "https://demo.mercure.rocks/demo/books/1.jsonld",
        "Hi from Symfony!",
        true,
        Some("id".to_owned()),
        None,
        Some(3),
    )
}

#[test]
fn testPublish() {
    let http_client = MockHttpClient::with_factory(ResponseFactory::callback(
        |method: &str, url: &[u8], options: &PhpArray| {
            assert_publish_request(method, url, options);
            assert_eq!(
                Value::from("Content-Type: application/x-www-form-urlencoded"),
                header(options, "content-type")
            );
            Ok(MockResponse::new("id", PhpArray::new()).into())
        },
    ));
    let http_client = http_client
        .with_options(php_array!["headers" => php_array!["Content-Type" => "application/json"]])
        .unwrap();

    let hub = Hub::new(
        URL,
        static_provider(JWT),
        HubOptions {
            http_client: Some(Arc::new(http_client)),
            ..HubOptions::default()
        },
    )
    .unwrap();
    let id = hub.publish(&book_update()).unwrap();

    assert_eq!("id", id);
}

#[test]
fn testNetworkIssue() {
    let http_client = MockHttpClient::with_factory(ResponseFactory::callback(
        |method: &str, url: &[u8], options: &PhpArray| {
            assert_publish_request(method, url, options);
            Err(Exception::transport("Ops."))
        },
    ));
    let hub = Hub::new(
        URL,
        static_provider(JWT),
        HubOptions {
            http_client: Some(Arc::new(http_client)),
            ..HubOptions::default()
        },
    )
    .unwrap();

    assert_error(
        hub.publish(&book_update()),
        RUNTIME,
        "Failed to send an update.",
    );
}

#[test]
fn testInvalidJwt() {
    let hub = Hub::new(
        URL,
        static_provider("invalid\r\njwt"),
        HubOptions::default(),
    )
    .unwrap();

    assert_error(
        hub.publish(&Update::simple(
            "https://demo.mercure.rocks/demo/books/1.jsonld",
            "Hi from Symfony!",
        )),
        INVALID_ARGUMENT,
        "The provided JWT is not valid",
    );
}

#[test]
fn testDefaultsToV1ProtocolVersionAndCookieName() {
    let hub = Hub::new(URL, static_provider(JWT), HubOptions::default()).unwrap();

    assert_eq!(ProtocolVersion::V1, hub.protocol_version());
    assert_eq!("__Secure-mercure_access_token", hub.cookie_name());
}

#[test]
fn testExplicitProtocolVersionAndCustomCookieName() {
    let hub = Hub::new(
        URL,
        static_provider(JWT),
        HubOptions {
            protocol_version: Some(ProtocolVersion::V1),
            cookie_name: Some("custom_cookie".to_owned()),
            ..HubOptions::default()
        },
    )
    .unwrap();

    assert_eq!(ProtocolVersion::V1, hub.protocol_version());
    assert_eq!("custom_cookie", hub.cookie_name());
}

#[test]
fn testDefaultCookieNameForLegacyProtocol() {
    let hub = Hub::new(
        URL,
        static_provider(JWT),
        HubOptions {
            protocol_version: Some(ProtocolVersion::Legacy),
            ..HubOptions::default()
        },
    )
    .unwrap();

    assert_eq!("mercureAuthorization", hub.cookie_name());
}
