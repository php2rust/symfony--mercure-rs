//! Port of tests/Jwt/FactoryTokenProviderTest.php.
//!
//! Upstream: symfony/mercure tests/Jwt/FactoryTokenProviderTest.php

#![expect(
    clippy::disallowed_types,
    reason = "the provider takes its factory as a shared service"
)]

use std::sync::Arc;

use mercure::jwt::factory_token_provider::FactoryTokenProvider;
use mercure::jwt::lcobucci_factory::LcobucciFactory;
use mercure::jwt::token_provider_interface::TokenProviderInterface;
use mercure::{Grant, ProtocolVersion};
use php2rs_compatibility_tools::value::{PhpArray, php_array};

use crate::support::RecordingFactory;

#[test]
fn testGetToken() {
    let factory = LcobucciFactory::new(
        "looooooooooooongenoughtestsecret",
        "hmac.sha256",
        None,
        "",
        ProtocolVersion::Legacy,
    )
    .unwrap();
    let provider = FactoryTokenProvider::new(
        Arc::new(factory),
        vec![
            Grant::with_topics(&[Grant::ACTION_PUBLISH], &["*"]),
            Grant::with_topics::<_, &str>(&[Grant::ACTION_SUBSCRIBE], &[]),
        ],
        PhpArray::new(),
    );

    assert_eq!(
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJtZXJjdXJlIjp7InB1Ymxpc2giOlsiKiJdLCJzdWJzY3JpYmUiOltdfX0.ZTK3JhEKO1338LAgRMw6j0lkGRMoaZtU4EtGiAylAns",
        provider.get_jwt().unwrap()
    );
}

#[test]
fn testAdditionalClaimsAreForwardedToTheFactory() {
    let grants = vec![
        Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["a"]),
        Grant::with_topics(&[Grant::ACTION_PUBLISH], &["b"]),
    ];
    let factory = Arc::new(RecordingFactory::default());

    let provider = FactoryTokenProvider::new(
        factory.clone(),
        grants.clone(),
        php_array!["iss" => "https://example.com"],
    );
    provider.get_jwt().unwrap();

    assert_eq!(
        vec![(grants, php_array!["iss" => "https://example.com"])],
        factory.calls()
    );
}
