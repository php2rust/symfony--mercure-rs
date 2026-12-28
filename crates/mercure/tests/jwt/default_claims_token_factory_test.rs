//! Port of tests/Jwt/DefaultClaimsTokenFactoryTest.php.
//!
//! Upstream: symfony/mercure tests/Jwt/DefaultClaimsTokenFactoryTest.php

#![expect(
    clippy::disallowed_types,
    reason = "the factory decorates a shared factory service"
)]

use std::sync::Arc;

use mercure::Grant;
use mercure::jwt::default_claims_token_factory::DefaultClaimsTokenFactory;
use mercure::jwt::token_factory_interface::TokenFactoryInterface;
use php2rs_compatibility_tools::value::{PhpArray, php_array};

use crate::support::RecordingFactory;

fn default_claims() -> PhpArray {
    php_array!["iss" => "https://example.com", "sub" => "default-sub"]
}

#[test]
fn testDefaultClaimsAreMergedIn() {
    let grants = vec![Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["a"])];
    let decorated = Arc::new(RecordingFactory::default());

    let factory = DefaultClaimsTokenFactory::new(decorated.clone(), default_claims());
    factory.create(&grants, &PhpArray::new()).unwrap();

    assert_eq!(
        vec![(
            grants,
            php_array!["iss" => "https://example.com", "sub" => "default-sub"]
        )],
        decorated.calls()
    );
}

#[test]
fn testCallTimeClaimsOverrideDefaults() {
    let grants = vec![Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["a"])];
    let decorated = Arc::new(RecordingFactory::default());

    let factory = DefaultClaimsTokenFactory::new(decorated.clone(), default_claims());
    factory
        .create(&grants, &php_array!["sub" => "per-request-sub"])
        .unwrap();

    assert_eq!(
        vec![(
            grants,
            php_array!["sub" => "per-request-sub", "iss" => "https://example.com"]
        )],
        decorated.calls()
    );
}
