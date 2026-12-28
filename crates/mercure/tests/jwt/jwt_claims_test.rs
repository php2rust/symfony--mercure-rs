//! Port of tests/Jwt/JwtClaimsTest.php.
//!
//! PHP reads `session.cookie_lifetime` from php.ini; the port has PHP's
//! default, `0`.
//!
//! Upstream: symfony/mercure tests/Jwt/JwtClaimsTest.php

use mercure::Grant;
use mercure::jwt::jwt_claims::{
    SESSION_COOKIE_LIFETIME, build_authorization_details, resolve_lifetime,
};
use php2rs_compatibility_tools::value::{Key, PhpArray, Value, php_array};
use rstest::{fixture, rstest};

use crate::support::{INVALID_ARGUMENT, assert_error};

#[fixture]
fn required_claims() -> PhpArray {
    php_array![
        "iss" => "https://example.com",
        "aud" => "https://hub.example.com/.well-known/mercure",
        "sub" => "urn:uuid:1",
        "client_id" => "https://example.com",
    ]
}

/// `$claims['authorization_details'][$index]['actions']`.
fn actions(claims: &PhpArray, index: i64) -> Value {
    let Some(Value::Array(details)) = claims.get(&Key::from("authorization_details")) else {
        panic!("no authorization_details");
    };
    let Some(Value::Array(entry)) = details.get(&Key::Int(index)) else {
        panic!("no entry {index}");
    };
    entry.get(&Key::from("actions")).cloned().unwrap()
}

fn details_count(claims: &PhpArray) -> usize {
    match claims.get(&Key::from("authorization_details")) {
        Some(Value::Array(details)) => details.len(),
        _ => panic!("no authorization_details"),
    }
}

#[test]
fn testResolveLifetimeNullMeansNoAutoExpiration() {
    assert_eq!(None, resolve_lifetime(None));
}

#[test]
fn testResolveLifetimeExplicitValueIsReturnedAsIs() {
    assert_eq!(Some(3600), resolve_lifetime(Some(3600)));
}

#[test]
fn testResolveLifetimeZeroFallsBackToSessionCookieLifetimeOrDefault() {
    let expected = if SESSION_COOKIE_LIFETIME == 0 {
        3600
    } else {
        SESSION_COOKIE_LIFETIME
    };
    assert_eq!(Some(expected), resolve_lifetime(Some(0)));
}

#[rstest]
fn testMultipleGrantsProduceMultipleEntries(required_claims: PhpArray) {
    let claims = build_authorization_details(
        &[
            Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["a"]),
            Grant::with_topics(&[Grant::ACTION_PUBLISH], &["b"]),
        ],
        &required_claims,
        None,
    )
    .unwrap();

    assert_eq!(2, details_count(&claims));
    assert_eq!(Value::from(php_array!["subscribe"]), actions(&claims, 0));
    assert_eq!(Value::from(php_array!["publish"]), actions(&claims, 1));
}

#[rstest]
fn testSingleGrantWithMultipleActionsProducesOneEntry(required_claims: PhpArray) {
    let claims = build_authorization_details(
        &[Grant::with_topics(
            &[Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
            &["a"],
        )],
        &required_claims,
        None,
    )
    .unwrap();

    assert_eq!(1, details_count(&claims));
    assert_eq!(
        Value::from(php_array!["subscribe", "publish"]),
        actions(&claims, 0)
    );
}

#[rstest]
fn testGrantWithNoActionsThrows(required_claims: PhpArray) {
    assert_error(
        build_authorization_details(
            &[Grant::with_topics::<&str, _>(&[], &["a"])],
            &required_claims,
            None,
        ),
        INVALID_ARGUMENT,
        "A grant must declare at least one action.",
    );
}

#[rstest]
fn testEmptyTopicsGrantContributesNothing(required_claims: PhpArray) {
    let claims = build_authorization_details(
        &[Grant::with_topics::<_, &str>(
            &[Grant::ACTION_SUBSCRIBE],
            &[],
        )],
        &required_claims,
        None,
    )
    .unwrap();

    assert!(!claims.contains_key(&Key::from("authorization_details")));
}

#[rstest]
fn testEmptyTopicsGrantWithPayloadThrows(required_claims: PhpArray) {
    assert_error(
        build_authorization_details(
            &[Grant::new(
                &[Grant::ACTION_SUBSCRIBE],
                PhpArray::new(),
                php_array!["foo" => "bar"].into(),
            )],
            &required_claims,
            None,
        ),
        INVALID_ARGUMENT,
        "requires at least one topic",
    );
}

#[rstest]
fn testPayloadOnNonSubscribeGrantThrows(required_claims: PhpArray) {
    assert_error(
        build_authorization_details(
            &[Grant::new(
                &[Grant::ACTION_PUBLISH],
                php_array!["a"],
                php_array!["foo" => "bar"].into(),
            )],
            &required_claims,
            None,
        ),
        INVALID_ARGUMENT,
        "only meaningful when its \"actions\" include \"subscribe\"",
    );
}
