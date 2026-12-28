//! Port of tests/Jwt/WebTokenFactoryTest.php.
//!
//! The keys are in `tests/data`. `testEd25519RequiresWebToken43` is
//! skipped upstream with web-token/jwt-library 4.3, the pinned version.
//!
//! Upstream: symfony/mercure tests/Jwt/WebTokenFactoryTest.php

#![expect(
    clippy::disallowed_types,
    reason = "the factory takes its HTTP client as Arc, as a shared service"
)]

use std::sync::Arc;

use mercure::Grant;
use mercure::jose::{Algorithm, AlgorithmManager, Jwk, JwsBuilder};
use mercure::jwt::token_factory_interface::TokenFactoryInterface;
use mercure::jwt::web_token_factory::WebTokenFactory;
use mercure::lcobucci::Hash;
use php2rs_compatibility_tools::value::{
    Key, PhpArray, Value, base64, json as php_json, php_array,
};
use rstest::{fixture, rstest};
use symfony_http_client::{MockHttpClient, MockResponse, ResponseFactory};

use crate::support::{INVALID_ARGUMENT, assert_error, at, decode};

const SECRET: &str = "looooooooooooongenoughtestsecret";

#[fixture]
fn required_claims() -> PhpArray {
    php_array![
        "iss" => "https://example.com",
        "aud" => "https://hub.example.com/.well-known/mercure",
        "sub" => "urn:uuid:1",
        "client_id" => "https://example.com",
    ]
}

fn private_rsa_key() -> &'static str {
    include_str!("../data/private_rsa_key.pem").trim_end()
}

fn private_ed25519_key() -> &'static str {
    include_str!("../data/private_ed25519_key.pem").trim_end()
}

fn key(name: &str) -> Key {
    Key::from(name)
}

/// The helper `secretJwk()`.
fn secret_jwk(values: &PhpArray) -> Jwk {
    let encoded = base64::encode(SECRET.as_bytes());
    let k = encoded.replace('+', "-").replace('/', "_");
    let mut all = php_array!["kty" => "oct", "k" => k.trim_end_matches('=')];
    for (name, value) in values.iter() {
        if !all.contains_key(name) {
            all.insert(name.clone(), value.clone());
        }
    }
    Jwk::new(all).unwrap()
}

fn subscribe_a() -> Vec<Grant> {
    vec![Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["a"])]
}

/// A mock client answering with the JWK Set of `secretJwk(['kid' => 'key1'])`.
fn jwks_client() -> Arc<MockHttpClient> {
    let jwk = secret_jwk(&php_array!["kid" => "key1"]);
    let body = php_json::encode(
        &php_array!["keys" => php_array![jwk.json_serialize()]].into(),
        0,
        512,
    )
    .unwrap()
    .json
    .unwrap();
    Arc::new(MockHttpClient::with_factory(ResponseFactory::response(
        MockResponse::new(body, PhpArray::new()),
    )))
}

#[test]
fn testInvalidAlgorithm() {
    assert_error(
        WebTokenFactory::from_secret(SECRET, "md5", Some(0), ""),
        INVALID_ARGUMENT,
        "Unsupported algorithm \"md5\", expected one of \"HS256\", \"HS384\", \"HS512\", \"ES256\", \"ES384\", \"ES512\", \"RS256\", \"RS384\", \"RS512\", \"PS256\", \"PS384\", \"PS512\", \"EdDSA\", \"Ed25519\".",
    );
}

#[test]
fn testRequiresRegisteredClaims() {
    let factory = WebTokenFactory::from_secret(SECRET, "HS256", Some(0), "").unwrap();

    assert_error(
        factory.create(&subscribe_a(), &PhpArray::new()),
        INVALID_ARGUMENT,
        "The \"iss\" additional claim is required",
    );
}

#[test]
fn testRejectsNullOrEmptyRegisteredClaims() {
    let factory = WebTokenFactory::from_secret(SECRET, "HS256", Some(0), "").unwrap();

    assert_error(
        factory.create(
            &subscribe_a(),
            &php_array![
                "iss" => "https://example.com",
                "aud" => "",
                "sub" => "urn:uuid:1",
                "client_id" => "https://example.com",
            ],
        ),
        INVALID_ARGUMENT,
        "The \"aud\" additional claim is required",
    );
}

#[rstest]
fn testClaimShape(required_claims: PhpArray) {
    let factory = WebTokenFactory::from_secret(SECRET, "HS256", Some(3600), "").unwrap();

    let (header, payload) = decode(
        &factory
            .create(
                &[
                    Grant::new(
                        &[Grant::ACTION_SUBSCRIBE],
                        php_array![
                            "exact" => php_array!["https://example.com/books/1"],
                            "urlpattern" => php_array!["https://example.com/reviews/:id"],
                        ],
                        Value::Null,
                    ),
                    Grant::with_topics(&[Grant::ACTION_PUBLISH], &["*"]),
                ],
                &required_claims,
            )
            .unwrap(),
    );

    assert_eq!(Value::from("HS256"), at(&header, &[key("alg")]));
    assert_eq!(Value::from("at+jwt"), at(&header, &[key("typ")]));
    assert!(!payload.contains_key(&key("mercure")));
    let Value::Array(details) = at(&payload, &[key("authorization_details")]) else {
        panic!("no authorization_details");
    };
    assert_eq!(2, details.len());

    assert_eq!(
        Value::from("https://mercure.rocks/authorization-detail"),
        at(&details, &[Key::Int(0), key("type")])
    );
    assert_eq!(
        Value::from(php_array!["subscribe"]),
        at(&details, &[Key::Int(0), key("actions")])
    );
    assert_eq!(
        Value::from(php_array![
            php_array!["match" => "https://example.com/books/1"],
            php_array!["match" => "https://example.com/reviews/:id", "match_type" => "urlpattern"],
        ]),
        at(&details, &[Key::Int(0), key("topics")])
    );

    assert_eq!(
        Value::from(php_array!["publish"]),
        at(&details, &[Key::Int(1), key("actions")])
    );
    assert_eq!(
        Value::from(php_array![php_array!["match" => "*"]]),
        at(&details, &[Key::Int(1), key("topics")])
    );

    assert!(matches!(at(&payload, &[key("exp")]), Value::Int(_)));
    assert!(matches!(at(&payload, &[key("iat")]), Value::Int(_)));
    assert!(matches!(at(&payload, &[key("jti")]), Value::String(_)));
}

#[rstest]
fn testPayloadIsAttachedToSubscribeDetail(required_claims: PhpArray) {
    let factory = WebTokenFactory::from_secret(SECRET, "HS256", Some(0), "").unwrap();

    let (_, payload) = decode(
        &factory
            .create(
                &[Grant::new(
                    &[Grant::ACTION_SUBSCRIBE],
                    php_array!["a"],
                    php_array!["foo" => "bar"].into(),
                )],
                &required_claims,
            )
            .unwrap(),
    );

    assert_eq!(
        Value::from(php_array!["foo" => "bar"]),
        at(
            &payload,
            &[key("authorization_details"), Key::Int(0), key("payload")]
        )
    );
}

#[rstest]
fn testPayloadWithoutTopicsThrows(required_claims: PhpArray) {
    let factory = WebTokenFactory::from_secret(SECRET, "HS256", Some(0), "").unwrap();

    assert_error(
        factory.create(
            &[Grant::new(
                &[Grant::ACTION_SUBSCRIBE],
                PhpArray::new(),
                php_array!["foo" => "bar"].into(),
            )],
            &required_claims,
        ),
        INVALID_ARGUMENT,
        "requires at least one topic",
    );
}

/// The header's `alg` and the first detail's actions of a token.
fn alg_and_actions(factory: &WebTokenFactory, claims: &PhpArray) -> (Value, Value) {
    let (header, payload) = decode(&factory.create(&subscribe_a(), claims).unwrap());
    (
        at(&header, &[key("alg")]),
        at(
            &payload,
            &[key("authorization_details"), Key::Int(0), key("actions")],
        ),
    )
}

#[rstest]
fn testSupportsRsaPssAlgorithm(required_claims: PhpArray) {
    let factory = WebTokenFactory::from_secret(private_rsa_key(), "PS256", Some(0), "").unwrap();

    let (alg, actions) = alg_and_actions(&factory, &required_claims);

    assert_eq!(Value::from("PS256"), alg);
    assert_eq!(Value::from(php_array!["subscribe"]), actions);
}

#[rstest]
fn testSupportsEdDsaAlgorithm(required_claims: PhpArray) {
    let factory =
        WebTokenFactory::from_secret(private_ed25519_key(), "EdDSA", Some(0), "").unwrap();

    let (alg, actions) = alg_and_actions(&factory, &required_claims);

    assert_eq!(Value::from("EdDSA"), alg);
    assert_eq!(Value::from(php_array!["subscribe"]), actions);
}

#[rstest]
fn testSupportsEd25519Algorithm(required_claims: PhpArray) {
    let factory =
        WebTokenFactory::from_secret(private_ed25519_key(), "Ed25519", Some(0), "").unwrap();

    let (alg, actions) = alg_and_actions(&factory, &required_claims);

    assert_eq!(Value::from("Ed25519"), alg);
    assert_eq!(Value::from(php_array!["subscribe"]), actions);
}

#[rstest]
fn testAcceptsAPreconfiguredJwsBuilder(required_claims: PhpArray) {
    let jws_builder = JwsBuilder::new(AlgorithmManager::new(vec![
        Algorithm::Hmac(Hash::Sha384),
        Algorithm::Hmac(Hash::Sha256),
    ]));
    let factory =
        WebTokenFactory::new(jws_builder, secret_jwk(&PhpArray::new()), "HS256", Some(0)).unwrap();

    let (alg, actions) = alg_and_actions(&factory, &required_claims);

    assert_eq!(Value::from("HS256"), alg);
    assert_eq!(Value::from(php_array!["subscribe"]), actions);
}

#[test]
fn testRejectsAnAlgorithmTheJwsBuilderDoesNotSupport() {
    let jws_builder = JwsBuilder::new(AlgorithmManager::new(vec![Algorithm::Hmac(Hash::Sha384)]));

    assert_error(
        WebTokenFactory::new(jws_builder, secret_jwk(&PhpArray::new()), "HS256", Some(0)),
        INVALID_ARGUMENT,
        "Unsupported algorithm \"HS256\", expected one of \"HS384\".",
    );
}

#[rstest]
fn testFromJwksUri(required_claims: PhpArray) {
    let factory = WebTokenFactory::from_jwks_uri(
        "https://example.com/jwks.json",
        Some(jwks_client()),
        "HS256",
        Some("key1"),
        Some(0),
    )
    .unwrap();

    let (alg, actions) = alg_and_actions(&factory, &required_claims);

    assert_eq!(Value::from("HS256"), alg);
    assert_eq!(Value::from(php_array!["subscribe"]), actions);
}

#[test]
fn testFromJwksUriThrowsWhenKeyIdNotFound() {
    assert_error(
        WebTokenFactory::from_jwks_uri(
            "https://example.com/jwks.json",
            Some(jwks_client()),
            "HS256",
            Some("unknown"),
            Some(0),
        ),
        INVALID_ARGUMENT,
        "No signing key matching algorithm \"HS256\" and key ID \"unknown\" was found",
    );
}
