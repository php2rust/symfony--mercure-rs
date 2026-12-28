//! Port of tests/Messenger/UpdateHandlerTest.php.
//!
//! Upstream: symfony/mercure tests/Messenger/UpdateHandlerTest.php

#![expect(
    clippy::disallowed_types,
    reason = "hubs and clients are shared services"
)]

use std::sync::Arc;

use mercure::hub::{Hub, HubOptions};
use mercure::messenger::update_handler::{Target, UpdateHandler};
use mercure::publisher::Publisher;
use php2rs_compatibility_tools::value::PhpArray;
use symfony_http_client::{MockHttpClient, MockResponse, ResponseFactory};

use crate::hub_test::{JWT, URL, assert_publish_request, book_update};
use crate::publisher_test::static_jwt;
use crate::support::static_provider;

fn http_client() -> Arc<MockHttpClient> {
    Arc::new(MockHttpClient::with_factory(ResponseFactory::callback(
        |method: &str, url: &[u8], options: &PhpArray| {
            assert_publish_request(method, url, options);
            Ok(MockResponse::new("id", PhpArray::new()).into())
        },
    )))
}

#[test]
fn testInvoke() {
    let hub = Hub::new(
        URL,
        static_provider(JWT),
        HubOptions {
            http_client: Some(http_client()),
            ..HubOptions::default()
        },
    )
    .unwrap();
    let handler = UpdateHandler::new(Target::Hub(Arc::new(hub)));

    let result = handler.call(&book_update()).unwrap();

    assert_eq!("id", result);
}

#[test]
fn testInvokeWithPublisher() {
    let publisher = Publisher::new(URL, static_jwt(JWT), Some(http_client())).unwrap();
    let handler = UpdateHandler::new(Target::Publisher(Arc::new(publisher)));

    let result = handler.call(&book_update()).unwrap();

    assert_eq!("id", result);
}
