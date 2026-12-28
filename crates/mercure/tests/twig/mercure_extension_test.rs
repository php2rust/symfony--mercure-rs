//! Port of tests/Twig/MercureExtensionTest.php.
//!
//! Upstream: symfony/mercure tests/Twig/MercureExtensionTest.php

#![expect(
    clippy::disallowed_types,
    reason = "token factories are shared services"
)]

use std::sync::Arc;

use mercure::authorization::Authorization;
use mercure::hub_registry::HubRegistry;
use mercure::jwt::lcobucci_factory::LcobucciFactory;
use mercure::mock_hub::MockHubOptions;
use mercure::twig::mercure_extension::MercureExtension;
use mercure::{Grant, ProtocolVersion};
use php2rs_compatibility_tools::value::{Handle, Key, PhpArray, Value, php_array};
use symfony_http_foundation::request::Request;
use symfony_http_foundation::request_stack::{RequestHandle, RequestStack};

use crate::support::{
    INVALID_ARGUMENT, RecordingFactory, assert_error, at, authorization_cookie, decode, mock_hub,
    request,
};

const HUB_URL: &str = "https://example.com/.well-known/mercure";

fn registry_with(
    factory: Arc<RecordingFactory>,
    protocol_version: Option<ProtocolVersion>,
) -> HubRegistry {
    HubRegistry::new(
        mock_hub(
            HUB_URL,
            Some(factory),
            MockHubOptions {
                protocol_version,
                ..MockHubOptions::default()
            },
        ),
        Vec::new(),
    )
}

/// The extension with an authorization helper and a request stack that
/// holds a request to `https://example.com/`.
fn extension_with_request(registry: HubRegistry) -> (MercureExtension, RequestHandle) {
    let request_stack = RequestStack::new([]);
    let request: RequestHandle = Handle::new(request("https://example.com/"));
    request_stack.push(request.clone());
    let extension = MercureExtension::new(
        registry.clone(),
        Some(Authorization::new(registry)),
        Some(request_stack),
    );
    (extension, request)
}

fn cookie_is_set(request: &RequestHandle) {
    request.with(|request: &Request| {
        authorization_cookie(request, "");
    });
}

#[test]
fn testMercure() {
    let (extension, request) =
        extension_with_request(registry_with(Arc::new(RecordingFactory::default()), None));

    let url = extension
        .mercure(
            &php_array!["https://foo/bar"].into(),
            &php_array!["subscribe" => php_array!["https://foo/{id}"]],
        )
        .unwrap();

    assert_eq!(
        "https://example.com/.well-known/mercure?match=https%3A%2F%2Ffoo%2Fbar",
        url
    );
    cookie_is_set(&request);
}

#[test]
fn testMercureCalledTwiceMergesTheAuthorizationCookie() {
    let factory = LcobucciFactory::new(
        "looooooooooooongenoughtestsecret",
        "hmac.sha256",
        Some(3600),
        "",
        ProtocolVersion::V1,
    )
    .unwrap();
    let hub = mock_hub(HUB_URL, Some(Arc::new(factory)), MockHubOptions::default());
    let (extension, request) = extension_with_request(HubRegistry::new(hub, Vec::new()));
    let claims = php_array![
        "iss" => "https://example.com",
        "aud" => "https://example.com",
        "sub" => "urn:uuid:1",
        "client_id" => "https://example.com",
    ];

    extension
        .mercure(
            &"notifications".into(),
            &php_array!["subscribe" => "notifications", "additionalClaims" => claims.clone()],
        )
        .unwrap();
    extension
        .mercure(
            &"books/1".into(),
            &php_array!["subscribe" => php_array!["books/1"], "additionalClaims" => claims],
        )
        .unwrap();

    let cookie = request.with(|request: &Request| authorization_cookie(request, ""));
    let (_, payload) = decode(&String::from_utf8_lossy(cookie.value().unwrap().as_bytes()));
    let details = at(&payload, &[Key::from("authorization_details")]);
    let expected = php_array![
        php_array!["match" => "notifications"],
        php_array!["match" => "books/1"]
    ];
    assert_eq!(Some(1), details.as_array().map(PhpArray::len));
    let detail = |name| {
        at(
            &payload,
            &[
                Key::from("authorization_details"),
                Key::Int(0),
                Key::from(name),
            ],
        )
    };
    assert_eq!(Value::from(php_array!["subscribe"]), detail("actions"));
    assert_eq!(Value::from(expected), detail("topics"));
}

#[test]
fn testMercureLastEventId() {
    let (extension, _) =
        extension_with_request(registry_with(Arc::new(RecordingFactory::default()), None));

    let url = extension
        .mercure(
            &php_array!["https://foo/bar"].into(),
            &php_array!["lastEventId" => "urn:uuid:13697bc5-e3c6-48cf-99c8-9d64c26f1a2f"],
        )
        .unwrap();

    assert_eq!(
        "https://example.com/.well-known/mercure?match=https%3A%2F%2Ffoo%2Fbar&lastEventID=urn%3Auuid%3A13697bc5-e3c6-48cf-99c8-9d64c26f1a2f&Last-Event-ID=urn%3Auuid%3A13697bc5-e3c6-48cf-99c8-9d64c26f1a2f",
        url
    );
}

#[test]
fn testMercureWithGrantsOption() {
    let (extension, request) =
        extension_with_request(registry_with(Arc::new(RecordingFactory::default()), None));

    extension
        .mercure(
            &Value::Null,
            &php_array!["grants" => php_array!["https://foo/bar"]],
        )
        .unwrap();

    cookie_is_set(&request);
}

#[test]
fn testMercureWithGrantShapedArrayOption() {
    let factory = Arc::new(RecordingFactory::default());
    let (extension, request) = extension_with_request(registry_with(factory.clone(), None));

    extension
        .mercure(
            &Value::Null,
            &php_array!["grants" => php_array![php_array![
                "actions" => php_array![Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
                "topics" => php_array!["https://foo/bar"],
            ]]],
        )
        .unwrap();

    let calls = factory.calls();
    assert_eq!(1, calls.len());
    assert_eq!(
        vec![Grant::with_topics(
            &[Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
            &["https://foo/bar"]
        )],
        calls[0].0
    );
    cookie_is_set(&request);
}

#[test]
fn testMercurePublishOptionIsTranslatedToAGrant() {
    let factory = Arc::new(RecordingFactory::default());
    let (extension, request) = extension_with_request(registry_with(factory.clone(), None));

    // "publish" stays a supported, non-deprecated option of this function: it must not be
    // forwarded to Authorization::setCookie()'s deprecated $publish parameter
    extension
        .mercure(
            &Value::Null,
            &php_array!["publish" => php_array!["https://foo/bar"]],
        )
        .unwrap();

    let calls = factory.calls();
    assert_eq!(1, calls.len());
    assert_eq!(
        vec![Grant::with_topics(
            &[Grant::ACTION_PUBLISH],
            &["https://foo/bar"]
        )],
        calls[0].0
    );
    cookie_is_set(&request);
}

#[test]
fn testMercurePayloadWithoutSubscribeThrows() {
    let (extension, _) =
        extension_with_request(registry_with(Arc::new(RecordingFactory::default()), None));

    assert_error(
        extension.mercure(&Value::Null, &php_array!["payload" => "foo"]),
        INVALID_ARGUMENT,
        "A \"payload\" option requires a non-null \"subscribe\" option.",
    );
}

fn extension(protocol_version: ProtocolVersion) -> MercureExtension {
    MercureExtension::new(
        registry_with(
            Arc::new(RecordingFactory::default()),
            Some(protocol_version),
        ),
        None,
        None,
    )
}

#[test]
fn testMercureV1FlatListIsExact() {
    let url = extension(ProtocolVersion::V1)
        .mercure(&php_array!["https://foo/bar"].into(), &PhpArray::new())
        .unwrap();

    assert_eq!(
        "https://example.com/.well-known/mercure?match=https%3A%2F%2Ffoo%2Fbar",
        url
    );
}

#[test]
fn testMercureV1MatcherTypedTopics() {
    let url = extension(ProtocolVersion::V1)
        .mercure(
            &php_array![
                "exact" => php_array!["https://foo/bar"],
                "urlpattern" => php_array!["https://foo/books/:id"],
            ]
            .into(),
            &PhpArray::new(),
        )
        .unwrap();

    assert_eq!(
        "https://example.com/.well-known/mercure?match=https%3A%2F%2Ffoo%2Fbar&match_urlpattern=https%3A%2F%2Ffoo%2Fbooks%2F%3Aid",
        url
    );
}

#[test]
fn testMercureV1MatcherTypeIsUrlEncoded() {
    let url = extension(ProtocolVersion::V1)
        .mercure(
            &php_array!["urlpattern&topic=evil" => php_array!["https://foo/bar"]].into(),
            &PhpArray::new(),
        )
        .unwrap();

    assert_eq!(
        "https://example.com/.well-known/mercure?match_urlpattern%26topic%3Devil=https%3A%2F%2Ffoo%2Fbar",
        url
    );
}

#[test]
fn testMercureLegacyHubThrowsOnNonExactMatcherType() {
    assert_error(
        extension(ProtocolVersion::Legacy).mercure(
            &php_array!["urlpattern" => php_array!["https://foo/books/:id"]].into(),
            &PhpArray::new(),
        ),
        INVALID_ARGUMENT,
        "Topic matcher type(s) \"urlpattern\" require the Mercure protocol 1.0",
    );
}

#[test]
fn testMercureLegacyHubAcceptsPureExactMatcherArray() {
    let url = extension(ProtocolVersion::Legacy)
        .mercure(
            &php_array!["exact" => php_array!["https://foo/bar"]].into(),
            &PhpArray::new(),
        )
        .unwrap();

    assert_eq!(
        "https://example.com/.well-known/mercure?topic=https%3A%2F%2Ffoo%2Fbar",
        url
    );
}
