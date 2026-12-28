//! Port of tests/Jwt/LcobucciFactoryTest.php.
//!
//! The keys are in `tests/data`. `testPre08TopicListGrantsThrow` calls
//! the factory with a PHP array of topics, as an untyped caller does
//! ([`TokenFactoryInterface::create_from_array`]).
//!
//! Upstream: symfony/mercure tests/Jwt/LcobucciFactoryTest.php

use mercure::jwt::lcobucci_factory::LcobucciFactory;
use mercure::jwt::token_factory_interface::TokenFactoryInterface;
use mercure::{Grant, ProtocolVersion};
use php2rs_compatibility_tools::value::{Key, PhpArray, Value, php_array};
use rstest::{fixture, rstest};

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

fn private_ecdsa_key() -> &'static str {
    include_str!("../data/private_ecdsa_key.pem").trim_end()
}

fn private_rsa_encrypted_key() -> &'static str {
    include_str!("../data/private_rsa_encrypted_key.pem").trim_end()
}

/// The helper `grants()`: publish first, then subscribe.
fn grants(subscribe: Option<PhpArray>, publish: Option<PhpArray>) -> Vec<Grant> {
    let mut grants = Vec::new();
    if let Some(publish) = publish {
        grants.push(Grant::new(&[Grant::ACTION_PUBLISH], publish, Value::Null));
    }
    if let Some(subscribe) = subscribe {
        grants.push(Grant::new(
            &[Grant::ACTION_SUBSCRIBE],
            subscribe,
            Value::Null,
        ));
    }
    grants
}

fn legacy(secret: &str, algorithm: &str) -> LcobucciFactory {
    LcobucciFactory::new(secret, algorithm, None, "", ProtocolVersion::Legacy).unwrap()
}

fn v1() -> LcobucciFactory {
    LcobucciFactory::new(SECRET, "hmac.sha256", Some(0), "", ProtocolVersion::V1).unwrap()
}

fn key(name: &str) -> Key {
    Key::from(name)
}

#[rstest]
#[case::empty(
    "looooooooooooongenoughtestsecret",
    "hmac.sha256",
    None,
    None,
    PhpArray::new(),
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJtZXJjdXJlIjpbXX0.V7YsSEFCPfzyvt38oIID7b9iE4NYjfcV07CxPUyBeLk"
)]
#[case::sha256(
    "looooooooooooongenoughtestsecret",
    "hmac.sha256",
    Some(PhpArray::new()),
    Some(php_array!["*"]),
    PhpArray::new(),
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJtZXJjdXJlIjp7InB1Ymxpc2giOlsiKiJdLCJzdWJzY3JpYmUiOltdfX0.ZTK3JhEKO1338LAgRMw6j0lkGRMoaZtU4EtGiAylAns"
)]
#[case::sha384(
    "looooooooooooooooooooooooooooongenoughtestsecret",
    "hmac.sha384",
    Some(PhpArray::new()),
    Some(php_array!["*"]),
    PhpArray::new(),
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzM4NCJ9.eyJtZXJjdXJlIjp7InB1Ymxpc2giOlsiKiJdLCJzdWJzY3JpYmUiOltdfX0.ERwjuquA1VXjCx_Q05zHHIVWU40maCOLsu493IKD4osTk0l0bTs9t9S8_tgM32Ih"
)]
#[case::sha512(
    "loooooooooooooooooooooooooooooooooooooooooooooongenoughtestsecret",
    "hmac.sha512",
    Some(PhpArray::new()),
    Some(php_array!["*"]),
    PhpArray::new(),
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzUxMiJ9.eyJtZXJjdXJlIjp7InB1Ymxpc2giOlsiKiJdLCJzdWJzY3JpYmUiOltdfX0.eMSnFpi3G0i0lvM_f55E5vUcxkT1GqyVY7qu7c_mZTjKAh4wX3mIJOGoftX7WQRlE1qTVs0OsJ0qyeyet3Yb-g"
)]
#[case::overridden(
    "looooooooooooongenoughtestsecret",
    "hmac.sha256",
    Some(PhpArray::new()),
    Some(php_array!["*"]),
    php_array!["mercure" => php_array![
        "publish" => php_array!["overridden"],
        "subscribe" => php_array!["overridden"],
        "payload" => php_array!["foo" => "bar"],
    ]],
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJtZXJjdXJlIjp7InB1Ymxpc2giOlsib3ZlcnJpZGRlbiJdLCJzdWJzY3JpYmUiOlsib3ZlcnJpZGRlbiJdLCJwYXlsb2FkIjp7ImZvbyI6ImJhciJ9fX0.owz54sSlMuVq2PqtBGFPdrYSXvMKTQc6UQdLEMOlP5s"
)]
fn testCreate(
    #[case] secret: &str,
    #[case] algorithm: &str,
    #[case] subscribe: Option<PhpArray>,
    #[case] publish: Option<PhpArray>,
    #[case] additional_claims: PhpArray,
    #[case] expected_jwt: &str,
) {
    let factory = legacy(secret, algorithm);

    assert_eq!(
        expected_jwt,
        factory
            .create(&grants(subscribe, publish), &additional_claims)
            .unwrap()
    );
}

#[test]
fn testCreateWithEcdsaAlgorithm() {
    let factory = legacy(private_ecdsa_key(), "ecdsa.sha256");

    assert!(
        factory
            .create(
                &grants(Some(PhpArray::new()), Some(php_array!["*"])),
                &PhpArray::new()
            )
            .unwrap()
            .starts_with("eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9")
    );
}

#[test]
fn testCreateWithEncryptedRSAAlgorithm() {
    let factory = LcobucciFactory::new(
        private_rsa_encrypted_key(),
        "rsa.sha512",
        None,
        "testing",
        ProtocolVersion::Legacy,
    )
    .unwrap();

    assert_eq!(
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzUxMiJ9.eyJtZXJjdXJlIjp7InB1Ymxpc2giOlsiKiJdLCJzdWJzY3JpYmUiOltdfX0.AHKMv2PQOGq5M8VhEM1Snf7QMHoTEyeuY0-L7GjRGkaygb3TyRWFO__uvIkStj1shOykO293tqGd_pijtRrbvul4ZdOQKYBjOxk7tNsQ_gQgepptneYr4eL8F9r2_KgUVrb-xcl0YzobH389OKBhuJ8HRQ-gADniBqbSuURwFyKXcEXz-GiZ_y9hTJ4tQ4bY28SlER_-LpjRCadUik4SqXLt--8VIoJ7zHvxCSOMIHFbLZ1CFaycMuXly1w7W8XKCfpshCobbi5Xt2QndAhTgpfvmnx1mn7e1ng9QDYzNHqNb6iZzxSbZ8bnttCwVv7uuBU2tEDxBXQB-TeVSD71pw",
        factory
            .create(
                &grants(Some(PhpArray::new()), Some(php_array!["*"])),
                &PhpArray::new()
            )
            .unwrap()
    );
}

#[test]
fn testInvalidAlgorithm() {
    assert_error(
        LcobucciFactory::new("!ChangeMe!", "md5", Some(0), "", ProtocolVersion::V1),
        INVALID_ARGUMENT,
        "Unsupported algorithm \"md5\", expected one of \"hmac.sha256\", \"hmac.sha384\", \"hmac.sha512\", \"ecdsa.sha256\", \"ecdsa.sha384\", \"ecdsa.sha512\", \"rsa.sha256\", \"rsa.sha384\", \"rsa.sha512\".",
    );
}

#[test]
fn testPureExactMatcherArrayIsEquivalentToFlatList() {
    let factory = legacy(SECRET, "hmac.sha256");

    assert_eq!(
        factory
            .create(
                &grants(
                    Some(PhpArray::new()),
                    Some(php_array!["exact" => php_array!["*"]])
                ),
                &PhpArray::new()
            )
            .unwrap(),
        factory
            .create(
                &grants(Some(PhpArray::new()), Some(php_array!["*"])),
                &PhpArray::new()
            )
            .unwrap()
    );
}

#[test]
fn testNonExactMatcherTypeThrows() {
    let factory = legacy(SECRET, "hmac.sha256");

    assert_error(
        factory.create(
            &grants(
                Some(PhpArray::new()),
                Some(php_array!["urlpattern" => php_array!["https://example.com/books/:id"]]),
            ),
            &PhpArray::new(),
        ),
        INVALID_ARGUMENT,
        "Topic matcher type(s) \"urlpattern\" require the Mercure protocol 1.0",
    );
}

#[test]
fn testV1RequiresRegisteredClaims() {
    assert_error(
        v1().create(
            &[Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["a"])],
            &PhpArray::new(),
        ),
        INVALID_ARGUMENT,
        "The \"iss\" additional claim is required",
    );
}

#[test]
fn testV1RejectsNullOrEmptyRegisteredClaims() {
    assert_error(
        v1().create(
            &[Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["a"])],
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
fn testV1ClaimShape(required_claims: PhpArray) {
    let factory =
        LcobucciFactory::new(SECRET, "hmac.sha256", Some(3600), "", ProtocolVersion::V1).unwrap();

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

    let subscribe_detail = at(&details, &[Key::Int(0)]);
    let Value::Array(subscribe_detail) = subscribe_detail else {
        panic!("not an array");
    };
    assert_eq!(
        Value::from("https://mercure.rocks/authorization-detail"),
        at(&subscribe_detail, &[key("type")])
    );
    assert_eq!(
        Value::from(php_array!["subscribe"]),
        at(&subscribe_detail, &[key("actions")])
    );
    assert_eq!(
        Value::from(php_array![
            php_array!["match" => "https://example.com/books/1"],
            php_array!["match" => "https://example.com/reviews/:id", "match_type" => "urlpattern"],
        ]),
        at(&subscribe_detail, &[key("topics")])
    );

    assert_eq!(
        Value::from(php_array!["publish"]),
        at(&details, &[Key::Int(1), key("actions")])
    );
    assert_eq!(
        Value::from(php_array![php_array!["match" => "*"]]),
        at(&details, &[Key::Int(1), key("topics")])
    );

    assert!(matches!(at(&payload, &[key("exp")]), Value::Float(_)));
    assert!(matches!(at(&payload, &[key("iat")]), Value::Float(_)));
    assert!(matches!(at(&payload, &[key("jti")]), Value::String(_)));
}

#[rstest]
fn testV1SingleGrantWithBothActionsProducesOneEntry(required_claims: PhpArray) {
    let (_, payload) = decode(
        &v1()
            .create(
                &[Grant::with_topics(
                    &[Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
                    &["a"],
                )],
                &required_claims,
            )
            .unwrap(),
    );

    let Value::Array(details) = at(&payload, &[key("authorization_details")]) else {
        panic!("no authorization_details");
    };
    assert_eq!(1, details.len());
    assert_eq!(
        Value::from(php_array!["subscribe", "publish"]),
        at(&details, &[Key::Int(0), key("actions")])
    );
    assert_eq!(
        Value::from(php_array![php_array!["match" => "a"]]),
        at(&details, &[Key::Int(0), key("topics")])
    );
}

#[rstest]
fn testV1PayloadIsAttachedToSubscribeDetail(required_claims: PhpArray) {
    let (_, payload) = decode(
        &v1()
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
fn testV1PayloadWithoutTopicsThrows(required_claims: PhpArray) {
    assert_error(
        v1().create(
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

#[rstest]
fn testV1PayloadOnPublishOnlyGrantThrows(required_claims: PhpArray) {
    assert_error(
        v1().create(
            &[Grant::new(
                &[Grant::ACTION_PUBLISH],
                php_array!["a"],
                php_array!["foo" => "bar"].into(),
            )],
            &required_claims,
        ),
        INVALID_ARGUMENT,
        "only meaningful when its \"actions\" include \"subscribe\"",
    );
}

#[test]
fn testPre08TopicListGrantsThrow() {
    let factory =
        LcobucciFactory::new(SECRET, "hmac.sha256", None, "", ProtocolVersion::V1).unwrap();

    assert_error(
        factory.create_from_array(&php_array!["https://example.com/books/1"], &php_array!["*"]),
        INVALID_ARGUMENT,
        "As of symfony/mercure 0.8, TokenFactoryInterface::create() takes a list of grants",
    );
}

#[test]
fn testPre08IntegerKeyedAdditionalClaimsThrow() {
    let factory =
        LcobucciFactory::new(SECRET, "hmac.sha256", None, "", ProtocolVersion::V1).unwrap();

    assert_error(
        factory.create(&[], &php_array!["*"]),
        INVALID_ARGUMENT,
        "\"$additionalClaims\" must be indexed by claim name",
    );
}
