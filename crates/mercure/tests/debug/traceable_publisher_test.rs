//! Port of tests/Debug/TraceablePublisherTest.php.
//!
//! Upstream: symfony/mercure tests/Debug/TraceablePublisherTest.php

#![expect(
    clippy::disallowed_types,
    reason = "publishers and the stopwatch are shared services"
)]

use std::sync::Arc;

use mercure::Update;
use mercure::debug::traceable_publisher::TraceablePublisher;
use mercure::publisher::Publisher;
use mercure::publisher_interface::PublisherInterface;
use symfony_http_client::{MockHttpClient, ResponseFactory};
use symfony_stopwatch::Stopwatch;

use crate::publisher_test::static_jwt;

const URL: &str = "https://demo.mercure.rocks/.well-known/mercure";
const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJtZXJjdXJlIjp7InN1YnNjcmliZSI6WyJmb28iLCJiYXIiXSwicHVibGlzaCI6WyJmb28iXX19.afLx2f2ut3YgNVFStCx95Zm_UND1mZJ69OenXaDuZL8";

#[test]
fn testPublish() {
    let publisher = Publisher::new(
        URL,
        static_jwt(JWT),
        Some(Arc::new(MockHttpClient::with_factory(
            ResponseFactory::None,
        ))),
    )
    .unwrap();
    let traceable_publisher =
        TraceablePublisher::new(Arc::new(publisher), Arc::new(Stopwatch::new(false)));

    let update = Update::new(
        "https://demo.mercure.rocks/demo/books/1.jsonld",
        "Hi from Symfony!",
        false,
        Some("id".to_owned()),
        None,
        Some(3),
    );
    traceable_publisher.call(&update).unwrap();

    assert_eq!(1, traceable_publisher.count());
    assert_eq!(update, traceable_publisher.messages()[0].object);
}
