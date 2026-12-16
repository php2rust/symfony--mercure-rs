//! Port of tests/AuthorizationTest.php.
//!
//! Upstream: symfony/mercure tests/AuthorizationTest.php

#![expect(
    clippy::disallowed_types,
    reason = "token factories are shared services"
)]

use std::sync::Arc;

use mercure::authorization::Authorization;
use mercure::hub_registry::HubRegistry;
use mercure::jwt::lcobucci_factory::LcobucciFactory;
use mercure::jwt::token_factory_interface::SharedTokenFactory;
use mercure::mock_hub::MockHubOptions;
use mercure::{Grant, ProtocolVersion};
use php_value::{Key, PhpArray, PhpString, Value, json as php_json, php_array};
use rstest::rstest;
use symfony_http_foundation::cookie::SameSite;

use crate::support::{
    INVALID_ARGUMENT, RecordingFactory, assert_error, authorization_cookie, base64_url_decode,
    mock_hub, request,
};

const HUB_URL: &str = "https://example.com/.well-known/mercure";
const RUNTIME: &str = "Symfony\\Component\\Mercure\\Exception\\RuntimeException";

fn lcobucci() -> SharedTokenFactory {
    Arc::new(
        LcobucciFactory::new(
            "looooooooooooongenoughtestsecret",
            "hmac.sha256",
            Some(3600),
            "",
            ProtocolVersion::Legacy,
        )
        .unwrap(),
    )
}

fn registry(url: &str, factory: SharedTokenFactory) -> HubRegistry {
    HubRegistry::new(
        mock_hub(url, Some(factory), MockHubOptions::default()),
        Vec::new(),
    )
}

fn v1_registry(url: &str, cookie_name: Option<&str>) -> HubRegistry {
    HubRegistry::new(
        mock_hub(
            url,
            Some(Arc::new(RecordingFactory::default())),
            MockHubOptions {
                cookie_name: cookie_name.map(str::to_owned),
                protocol_version: Some(ProtocolVersion::V1),
                ..MockHubOptions::default()
            },
        ),
        Vec::new(),
    )
}

/// `$this->arrayHasKey('x-foo')`.
fn has_x_foo(claims: &PhpArray) -> bool {
    claims.contains_key(&Key::from("x-foo"))
}

#[test]
fn testJwtLifetime() {
    let authorization = Authorization::new(registry(HUB_URL, lcobucci()));
    let cookie = authorization
        .create_cookie(
            &mut request("https://example.com"),
            &PhpArray::new().into(),
            None,
            PhpArray::new(),
            None,
        )
        .unwrap();

    let value = String::from_utf8(cookie.value().unwrap().as_bytes().to_vec()).unwrap();
    let payload = php_json::decode_assoc(
        &base64_url_decode(value.split('.').nth(1).unwrap()),
        512,
        false,
    )
    .unwrap();
    let Value::Array(payload) = payload else {
        panic!("not an array");
    };
    assert!(payload.contains_key(&Key::from("exp")));
    assert!(matches!(
        payload.get(&Key::from("exp")),
        Some(Value::Int(_) | Value::Float(_))
    ));
}

#[test]
fn testSetCookie() {
    let factory = Arc::new(RecordingFactory::default());
    let authorization = Authorization::with_options(
        registry(HUB_URL, factory.clone()),
        Some(0),
        Some(SameSite::Lax.as_str().to_owned()),
    );
    let mut request = request("https://example.com");
    authorization
        .set_cookie(
            &mut request,
            &php_array!["foo"].into(),
            Some(&php_array!["bar"].into()),
            php_array!["x-foo" => "bar"],
            None,
        )
        .unwrap();

    let calls = factory.calls();
    assert_eq!(1, calls.len());
    assert_eq!(
        vec![
            Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["foo"]),
            Grant::with_topics(&[Grant::ACTION_PUBLISH], &["bar"]),
        ],
        calls[0].0
    );
    assert!(has_x_foo(&calls[0].1));
    let cookie = authorization_cookie(&request, "");
    assert!(cookie.value().is_some());
    assert_eq!(0, cookie.expires_time());
    assert_eq!(Some(SameSite::Lax), cookie.same_site());
}

#[test]
fn testSetCookieWithPublishGrant() {
    let factory = Arc::new(RecordingFactory::default());
    let authorization = Authorization::with_options(
        registry(HUB_URL, factory.clone()),
        Some(0),
        Some(SameSite::Lax.as_str().to_owned()),
    );
    let mut request = request("https://example.com");
    let grants = vec![
        Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["foo"]),
        Grant::with_topics(&[Grant::ACTION_PUBLISH], &["bar"]),
    ];
    authorization
        .set_cookie(
            &mut request,
            &PhpArray::list(grants.iter().cloned().map(Value::new_object)).into(),
            None,
            php_array!["x-foo" => "bar"],
            None,
        )
        .unwrap();

    let calls = factory.calls();
    assert_eq!(1, calls.len());
    assert_eq!(grants, calls[0].0);
    assert!(has_x_foo(&calls[0].1));
    let cookie = authorization_cookie(&request, "");
    assert!(cookie.value().is_some());
    assert_eq!(0, cookie.expires_time());
    assert_eq!(Some(SameSite::Lax), cookie.same_site());
}

/// The shorthand tests: `$grants` is normalized to `$expected`.
fn shorthand(grants: &Value, expected: &[Grant]) {
    let factory = Arc::new(RecordingFactory::default());
    let authorization = Authorization::new(registry(HUB_URL, factory.clone()));
    let mut request = request("https://example.com");
    authorization
        .set_cookie(&mut request, grants, None, PhpArray::new(), None)
        .unwrap();

    let calls = factory.calls();
    assert_eq!(1, calls.len());
    assert_eq!(expected, calls[0].0.as_slice());
    assert!(authorization_cookie(&request, "").value().is_some());
}

#[test]
fn testSetCookieWithTopicShorthand() {
    shorthand(
        &php_array!["foo"].into(),
        &[Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["foo"])],
    );
}

#[test]
fn testSetCookieWithStringShorthand() {
    shorthand(
        &"foo".into(),
        &[Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["foo"])],
    );
}

#[test]
fn testSetCookieWithGrantShapedArray() {
    shorthand(
        &php_array![php_array![
            "actions" => php_array![Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
            "topics" => php_array!["foo"],
            "payload" => "x",
        ]]
        .into(),
        &[Grant::new(
            &[Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
            php_array!["foo"],
            "x".into(),
        )],
    );
}

#[test]
fn testClearCookie() {
    let authorization =
        Authorization::new(registry(HUB_URL, Arc::new(RecordingFactory::default())));
    let mut request = request("https://example.com");
    authorization.clear_cookie(&mut request, None).unwrap();

    let cookie = authorization_cookie(&request, "");
    assert!(cookie.value().is_none());
    assert_eq!(1, cookie.expires_time());
}

#[rstest]
#[case(
    Some(".example.com"),
    "https://foo.bar.baz.example.com",
    "https://foo.bar.baz.qux.example.com"
)]
#[case(
    Some(".foo.bar.baz.example.com"),
    "https://mercure.foo.bar.baz.example.com",
    "https://app.foo.bar.baz.example.com"
)]
#[case(Some("example.com"), "https://demo.example.com", "https://example.com")]
#[case(
    Some(".example.com"),
    "https://mercure.example.com",
    "https://app.example.com"
)]
#[case(
    Some(".example.com"),
    "https://example.com/.well-known/mercure",
    "https://app.example.com"
)]
#[case(None, "https://example.com/.well-known/mercure", "https://example.com")]
fn testApplicableCookieDomains(
    #[case] expected: Option<&str>,
    #[case] hub_url: &str,
    #[case] request_url: &str,
) {
    let authorization = Authorization::new(registry(hub_url, lcobucci()));
    let cookie = authorization
        .create_cookie(
            &mut request(request_url),
            &PhpArray::new().into(),
            None,
            PhpArray::new(),
            None,
        )
        .unwrap();

    assert_eq!(
        expected.map(str::as_bytes),
        cookie.domain().map(PhpString::as_bytes)
    );
}

#[rstest]
#[case("https://demo.mercure.com", "https://example.com")]
#[case("https://mercure.internal.com", "https://external.com")]
fn testNonApplicableCookieDomains(#[case] hub_url: &str, #[case] request_url: &str) {
    let authorization = Authorization::new(registry(hub_url, lcobucci()));

    assert_error(
        authorization.create_cookie(
            &mut request(request_url),
            &PhpArray::new().into(),
            None,
            PhpArray::new(),
            None,
        ),
        RUNTIME,
        "Unable to create authorization cookie for a hub on the different second-level domain",
    );
}

#[test]
fn testSetMultipleCookies() {
    let authorization =
        Authorization::new(registry(HUB_URL, Arc::new(RecordingFactory::default())));
    let mut request = request("https://example.com");
    authorization
        .set_cookie(
            &mut request,
            &PhpArray::new().into(),
            None,
            PhpArray::new(),
            None,
        )
        .unwrap();

    assert_error(authorization.clear_cookie(&mut request, None), RUNTIME, "");
}

#[test]
fn testSetNullCookieTopics() {
    let factory = Arc::new(RecordingFactory::default());
    let authorization = Authorization::new(registry(HUB_URL, factory.clone()));
    let mut request = request("https://example.com");
    authorization
        .set_cookie(
            &mut request,
            &Value::Null,
            None,
            php_array!["x-foo" => "bar"],
            None,
        )
        .unwrap();

    let calls = factory.calls();
    assert_eq!(1, calls.len());
    assert_eq!(Vec::<Grant>::new(), calls[0].0);
    assert!(has_x_foo(&calls[0].1));
    assert!(authorization_cookie(&request, "").value().is_some());
}

#[test]
fn testCookieNameComesFromTheHub() {
    let authorization = Authorization::new(v1_registry(HUB_URL, None));
    let cookie = authorization
        .create_cookie(
            &mut request("https://example.com"),
            &PhpArray::new().into(),
            None,
            PhpArray::new(),
            None,
        )
        .unwrap();

    assert_eq!(b"__Secure-mercure_access_token", cookie.name().as_bytes());
}

#[test]
fn testPrefixedCookieNameOnPlainHttpHubThrowsWithAHint() {
    let authorization =
        Authorization::new(v1_registry("http://localhost/.well-known/mercure", None));

    assert_error(
        authorization.create_cookie(
            &mut request("http://localhost"),
            &PhpArray::new().into(),
            None,
            PhpArray::new(),
            None,
        ),
        INVALID_ARGUMENT,
        "configure a prefix-less cookie name on the hub for plain-HTTP development",
    );
}

#[test]
fn testPrefixLessCookieNameOnPlainHttpHubWorks() {
    let authorization = Authorization::new(v1_registry(
        "http://localhost/.well-known/mercure",
        Some("mercure_access_token"),
    ));
    let cookie = authorization
        .create_cookie(
            &mut request("http://localhost"),
            &PhpArray::new().into(),
            None,
            PhpArray::new(),
            None,
        )
        .unwrap();

    assert_eq!(b"mercure_access_token", cookie.name().as_bytes());
    assert!(!cookie.is_secure());
}
