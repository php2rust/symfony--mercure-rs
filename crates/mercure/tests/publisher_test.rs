//! Port of tests/PublisherTest.php.
//!
//! Upstream: symfony/mercure tests/PublisherTest.php

#![expect(
    clippy::disallowed_types,
    reason = "the HTTP client is a shared service"
)]

use std::sync::Arc;

use mercure::Update;
use mercure::jwt::static_jwt_provider::StaticJwtProvider;
use mercure::publisher::{JwtProvider, Publisher};
use mercure::publisher_interface::PublisherInterface;
use php2rs_compatibility_tools::value::PhpArray;
use symfony_http_client::{MockHttpClient, MockResponse, ResponseFactory};

use crate::hub_test::{JWT, URL, assert_publish_request, book_update};
use crate::support::{INVALID_ARGUMENT, assert_error};

/// `new StaticJwtProvider($jwt)` as the publisher's callable.
pub fn static_jwt(jwt: &str) -> JwtProvider {
    let provider = StaticJwtProvider::new(jwt);
    JwtProvider::Callable(Box::new(move |_| Ok(provider.call())))
}

#[test]
fn testPublish() {
    let http_client = MockHttpClient::with_factory(ResponseFactory::callback(
        |method: &str, url: &[u8], options: &PhpArray| {
            assert_publish_request(method, url, options);
            Ok(MockResponse::new("id", PhpArray::new()).into())
        },
    ));

    let publisher = Publisher::new(URL, static_jwt(JWT), Some(Arc::new(http_client))).unwrap();
    let id = publisher.call(&book_update()).unwrap();

    assert_eq!("id", id);
}

#[test]
fn testInvalidJwt() {
    let publisher = Publisher::new(URL, static_jwt("foo"), None).unwrap();

    assert_error(
        publisher.call(&Update::simple(
            "https://demo.mercure.rocks/demo/books/1.jsonld",
            "Hi from Symfony!",
        )),
        INVALID_ARGUMENT,
        "The provided JWT is not valid",
    );
}
