//! Port of tests/AuthorizationTest.php.
//!
//! Upstream: symfony/mercure tests/AuthorizationTest.php

#![expect(
    clippy::disallowed_types,
    reason = "token factories are shared services"
)]

use std::sync::Arc;

use mercure::authorization::{Authorization, COOKIES_ATTRIBUTE};
use mercure::hub_interface::SharedHub;
use mercure::hub_registry::HubRegistry;
use mercure::jwt::lcobucci_factory::LcobucciFactory;
use mercure::jwt::token_factory_interface::SharedTokenFactory;
use mercure::mock_hub::MockHubOptions;
use mercure::{Grant, ProtocolVersion};
use php2rs_compatibility_tools::value::datetime::{DateTimeImmutable, TimeZone};
use php2rs_compatibility_tools::value::{
    Key, PhpArray, PhpString, Value, json as php_json, php_array,
};
use rstest::rstest;
use symfony_http_foundation::cookie::{Cookie, Options, SameSite};
use symfony_http_foundation::cookie_object::CookieObject;
use symfony_http_foundation::request::Request;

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

/// `new Authorization($this->createRegistry($tokenFactory))`.
fn authorization_with(factory: Arc<RecordingFactory>) -> Authorization {
    Authorization::new(registry(HUB_URL, factory))
}

/// `$authorization->setCookie($request, $grants, additionalClaims:
/// $claims, hub: $hub)`.
fn set(
    authorization: &Authorization,
    request: &mut Request,
    grants: impl Into<Value>,
    claims: PhpArray,
    hub: Option<&str>,
) -> mercure::Result<()> {
    authorization.set_cookie(request, &grants.into(), None, claims, hub)
}

/// A list of `Grant` objects.
fn grant_list(grants: impl IntoIterator<Item = Grant>) -> PhpArray {
    PhpArray::list(grants.into_iter().map(Value::new_object))
}

fn subscribe(topics: &[&str]) -> Grant {
    Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], topics)
}

fn publish(topics: &[&str]) -> Grant {
    Grant::with_topics(&[Grant::ACTION_PUBLISH], topics)
}

/// `$request->attributes->get('_mercure_authorization_cookies')`.
fn cookies(request: &Request) -> PhpArray {
    match request.attributes().get(COOKIES_ATTRIBUTE, Value::Null) {
        Value::Array(cookies) => cookies,
        other => panic!("not an array: {other:?}"),
    }
}

/// `new \DateTimeImmutable("+$seconds seconds")`.
fn in_seconds(seconds: i64) -> DateTimeImmutable {
    let now = DateTimeImmutable::now(TimeZone::Utc);
    DateTimeImmutable::from_timestamp(now.timestamp() + seconds, now.microsecond(), now.timezone())
}

const ALREADY_SET: &str = "The subscriber authorization cookie for the \"default\" hub has already been set. You cannot set it two times during the same request.";

#[test]
fn testSetCookieTwiceMergesGrants() {
    let factory = RecordingFactory::numbered();
    let authorization = authorization_with(factory.clone());
    let mut request = request("https://example.com");

    set(
        &authorization,
        &mut request,
        php_array!["notifications", "shared"],
        PhpArray::new(),
        None,
    )
    .unwrap();
    let with_payload = Grant::new(
        &[Grant::ACTION_SUBSCRIBE],
        php_array!["books/2"],
        Value::from("payload"),
    );
    let grants = grant_list([
        Grant::new(
            &[Grant::ACTION_SUBSCRIBE],
            php_array!["exact" => php_array!["shared", "books/1"], "urlpattern" => php_array!["/books/*"]],
            Value::Null,
        ),
        with_payload.clone(),
        publish(&["books/1"]),
    ]);
    set(&authorization, &mut request, grants, PhpArray::new(), None).unwrap();

    let calls = factory.calls();
    assert_eq!(2, calls.len());
    assert_eq!(
        vec![
            Grant::new(
                &[Grant::ACTION_SUBSCRIBE],
                php_array!["exact" => php_array!["notifications", "shared", "books/1"], "urlpattern" => php_array!["/books/*"]],
                Value::Null,
            ),
            with_payload,
            publish(&["books/1"]),
        ],
        calls[1].0
    );
    assert_eq!(1, cookies(&request).len());
    assert_eq!(
        Some(&PhpString::from("token-2")),
        authorization_cookie(&request, "").value()
    );
}

#[test]
fn testSetCookieTwiceMergesAdditionalClaims() {
    let factory = RecordingFactory::numbered();
    let authorization = authorization_with(factory.clone());
    let mut request = request("https://example.com");
    let shared = php_array!["a" => 1];

    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        php_array!["x-foo" => "foo", "x-shared" => shared.clone()],
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["bar"],
        php_array!["x-bar" => "bar", "x-shared" => shared.clone()],
        None,
    )
    .unwrap();

    let claims = &factory.calls()[1].1;
    assert_eq!(Some(&Value::from("foo")), claims.get(&Key::from("x-foo")));
    assert_eq!(Some(&Value::from("bar")), claims.get(&Key::from("x-bar")));
    assert_eq!(
        Some(&Value::from(shared)),
        claims.get(&Key::from("x-shared"))
    );
    assert!(claims.contains_key(&Key::from("exp")));
}

/// `$tokenFactory->calls[$call]['additionalClaims']['exp']`.
fn exp(factory: &RecordingFactory, call: usize) -> Value {
    factory.calls()[call]
        .1
        .get(&Key::from("exp"))
        .cloned()
        .unwrap()
}

#[test]
fn testSetCookieTwiceKeepsAnExplicitExpiration() {
    let factory = RecordingFactory::numbered();
    let authorization = authorization_with(factory.clone());
    let mut request = request("https://example.com");
    let date = in_seconds(86_400);
    let expiration = date.clone().object();
    let same = date.clone().object();

    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        php_array!["exp" => expiration.clone()],
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["bar"],
        php_array!["exp" => same],
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["baz"],
        PhpArray::new(),
        None,
    )
    .unwrap();

    assert!(expiration.identical(&exp(&factory, 2)));
    assert_eq!(
        date.timestamp(),
        authorization_cookie(&request, "").expires_time()
    );
}

#[test]
fn testSetCookieTwiceKeepsTheEarliestExpiration() {
    let factory = RecordingFactory::numbered();
    let authorization = authorization_with(factory.clone());
    let mut request = request("https://example.com");
    let earliest = in_seconds(3600).object();

    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        php_array!["exp" => in_seconds(7200).object()],
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["bar"],
        php_array!["exp" => earliest.clone()],
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["baz"],
        php_array!["exp" => in_seconds(3600).object()],
        None,
    )
    .unwrap();

    assert!(earliest.identical(&exp(&factory, 2)));
}

#[test]
fn testSetCookieTwiceKeepsTheEarliestExpirationTimestamp() {
    let factory = RecordingFactory::numbered();
    let authorization = authorization_with(factory.clone());
    let mut request = request("https://example.com");

    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        php_array!["exp" => 1_900_000_001],
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["bar"],
        php_array!["exp" => 1_900_000_000],
        None,
    )
    .unwrap();

    assert_eq!(Value::Int(1_900_000_000), exp(&factory, 1));
}

#[test]
fn testSetCookieTwiceWithExpirationsOfDifferentTypesThrows() {
    let authorization = authorization_with(RecordingFactory::numbered());
    let mut request = request("https://example.com");
    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        php_array!["exp" => in_seconds(3600).object()],
        None,
    )
    .unwrap();

    assert_error(
        set(
            &authorization,
            &mut request,
            php_array!["bar"],
            php_array!["exp" => 1_900_000_000],
            None,
        ),
        RUNTIME,
        "different value for the \"exp\" claim",
    );
}

#[test]
fn testSetCookieTwiceWithConflictingAdditionalClaimsThrows() {
    let authorization = authorization_with(RecordingFactory::numbered());
    let mut request = request("https://example.com");
    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        php_array!["sub" => "alice"],
        None,
    )
    .unwrap();

    assert_error(
        set(
            &authorization,
            &mut request,
            php_array!["bar"],
            php_array!["sub" => "bob"],
            None,
        ),
        RUNTIME,
        "The subscriber authorization cookie for the \"default\" hub has already been set with a different value for the \"sub\" claim during the same request.",
    );
}

/// `$this->createHub($tokenFactory, $url)`.
fn hub(factory: Arc<RecordingFactory>, url: &str) -> SharedHub {
    mock_hub(url, Some(factory), MockHubOptions::default())
}

#[test]
fn testSetCookieForDifferentHubsDoesNotMerge() {
    let default_factory = RecordingFactory::numbered();
    let other_factory = RecordingFactory::numbered();
    let authorization = Authorization::new(HubRegistry::new(
        hub(default_factory.clone(), HUB_URL),
        vec![
            ("default".to_owned(), hub(default_factory.clone(), HUB_URL)),
            (
                "other".to_owned(),
                hub(
                    other_factory.clone(),
                    "https://other.example.com/.well-known/mercure",
                ),
            ),
        ],
    ));
    let mut request = request("https://example.com");

    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        PhpArray::new(),
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["bar"],
        PhpArray::new(),
        Some("other"),
    )
    .unwrap();

    assert_eq!(vec![subscribe(&["foo"])], default_factory.calls()[0].0);
    assert_eq!(vec![subscribe(&["bar"])], other_factory.calls()[0].0);
    assert_eq!(2, cookies(&request).len());
}

#[test]
fn testSetCookieForTheDefaultHubAndForItsNameMerges() {
    let factory = RecordingFactory::numbered();
    let hub = hub(factory.clone(), HUB_URL);
    let authorization = Authorization::new(HubRegistry::new(
        hub.clone(),
        vec![("default".to_owned(), hub)],
    ));
    let mut request = request("https://example.com");

    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        PhpArray::new(),
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        php_array!["bar"],
        PhpArray::new(),
        Some("default"),
    )
    .unwrap();

    assert_eq!(
        vec![Grant::new(
            &[Grant::ACTION_SUBSCRIBE],
            php_array!["exact" => php_array!["foo", "bar"]],
            Value::Null
        )],
        factory.calls()[1].0
    );
    assert_eq!(
        vec![&Key::from("")],
        cookies(&request).keys().collect::<Vec<_>>()
    );
    assert_eq!(
        Some(&PhpString::from("token-2")),
        authorization_cookie(&request, "").value()
    );
}

#[test]
fn testSetCookieTwiceDoesNotMergeTheGrantsOfASingleCall() {
    let factory = RecordingFactory::numbered();
    let authorization = authorization_with(factory.clone());
    let mut request = request("https://example.com");

    let first = [subscribe(&["a"]), subscribe(&["b"])];
    let second = [publish(&["x"]), publish(&["y"])];
    set(
        &authorization,
        &mut request,
        grant_list(first.clone()),
        PhpArray::new(),
        None,
    )
    .unwrap();
    set(
        &authorization,
        &mut request,
        grant_list(second.clone()),
        PhpArray::new(),
        None,
    )
    .unwrap();

    assert_eq!([first, second].concat(), factory.calls()[1].0);
}

#[test]
fn testSetCookieTwiceOnDifferentRequestsDoesNotMerge() {
    let factory = RecordingFactory::numbered();
    let authorization = authorization_with(factory.clone());

    for topic in ["foo", "bar"] {
        let mut request = request("https://example.com");
        set(
            &authorization,
            &mut request,
            php_array![topic],
            PhpArray::new(),
            None,
        )
        .unwrap();
    }

    assert_eq!(vec![subscribe(&["bar"])], factory.calls()[1].0);
}

#[test]
fn testSetCookieAfterClearCookieThrows() {
    let authorization = authorization_with(RecordingFactory::numbered());
    let mut request = request("https://example.com");
    authorization.clear_cookie(&mut request, None).unwrap();

    assert_error(
        set(
            &authorization,
            &mut request,
            php_array!["foo"],
            PhpArray::new(),
            None,
        ),
        RUNTIME,
        ALREADY_SET,
    );
}

#[test]
fn testSetCookieAfterClearCookieOnANamedHubThrows() {
    let hub = hub(RecordingFactory::numbered(), HUB_URL);
    let authorization =
        Authorization::new(HubRegistry::new(hub.clone(), vec![("foo".to_owned(), hub)]));
    let mut request = request("https://example.com");
    authorization
        .clear_cookie(&mut request, Some("foo"))
        .unwrap();

    assert_error(
        set(
            &authorization,
            &mut request,
            php_array!["bar"],
            PhpArray::new(),
            Some("foo"),
        ),
        RUNTIME,
        "The subscriber authorization cookie for the \"foo\" hub has already been set. You cannot set it two times during the same request.",
    );
}

#[test]
fn testSetCookieDoesNotMergeIntoACookieItDidNotSet() {
    let authorization = authorization_with(RecordingFactory::numbered());
    let mut request = request("https://example.com");
    set(
        &authorization,
        &mut request,
        php_array!["foo"],
        PhpArray::new(),
        None,
    )
    .unwrap();
    let external = Cookie::create(
        "mercureAuthorization",
        Options {
            value: Some(PhpString::from("external")),
            ..Options::default()
        },
    )
    .unwrap();
    request.attributes_mut().set(
        COOKIES_ATTRIBUTE,
        php_array!["" => CookieObject::value(external)].into(),
    );

    assert_error(
        set(
            &authorization,
            &mut request,
            php_array!["bar"],
            PhpArray::new(),
            None,
        ),
        RUNTIME,
        ALREADY_SET,
    );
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
