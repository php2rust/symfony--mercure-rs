//! Port of tests/EventSubscriber/SetCookieSubscriberTest.php.
//!
//! Upstream: symfony/mercure tests/EventSubscriber/SetCookieSubscriberTest.php

#![expect(clippy::disallowed_types, reason = "the kernel is a shared service")]

use std::sync::Arc;

use mercure::authorization::COOKIES_ATTRIBUTE;
use mercure::event_subscriber::set_cookie_subscriber::SetCookieSubscriber;
use php2rs_compatibility_tools::value::{Handle, PhpArray, Value};
use symfony_event_dispatcher::EventSubscriber;
use symfony_http_foundation::cookie::{Cookie, Options};
use symfony_http_foundation::cookie_object::CookieObject;
use symfony_http_foundation::header_bag::{Cookies, ResponseHeaderBag};
use symfony_http_foundation::request_stack::RequestHandle;
use symfony_http_foundation::response::Response;
use symfony_http_kernel::controller::ResponseHandle;
use symfony_http_kernel::event::ResponseEvent;
use symfony_http_kernel::exception::Throwable;
use symfony_http_kernel::http_kernel::{HttpKernelInterface, KernelEvents};

use crate::support::request;

/// `$this->createMock(HttpKernelInterface::class)`.
struct StubKernel;

impl HttpKernelInterface for StubKernel {
    fn handle(&self, _: &RequestHandle, _: i64, _: bool) -> Result<ResponseHandle, Throwable> {
        Ok(Handle::new(Response::default()))
    }
}

#[test]
fn testOnKernelResponse() {
    let subscriber = SetCookieSubscriber;

    let request: RequestHandle = Handle::new(request("/"));
    let cookie = Cookie::create("mercureAuthorization", Options::default()).unwrap();
    let mut cookies = PhpArray::new();
    cookies.insert("", CookieObject::value(cookie.clone()));
    request.with_mut(|request| {
        request
            .attributes_mut()
            .set(COOKIES_ATTRIBUTE, Value::Array(cookies));
    });
    let response: ResponseHandle = Handle::new(Response::default());
    let event = ResponseEvent::new(
        Arc::new(StubKernel),
        request.clone(),
        1, // HttpKernelInterface::MAIN_REQUEST
        response.clone(),
        None,
    );

    subscriber.on_kernel_response(&event);

    assert!(!request.with(|request| request.attributes().has(COOKIES_ATTRIBUTE)));
    let Cookies::Flat(set) = response
        .with(|response| {
            response
                .headers()
                .get_cookies(ResponseHeaderBag::COOKIES_FLAT)
        })
        .unwrap()
    else {
        panic!("not flat");
    };
    assert_eq!(vec![cookie], set);
}

#[test]
fn testWiring() {
    let subscriber: &dyn EventSubscriber = &SetCookieSubscriber;
    assert!(
        subscriber
            .subscribed_events()
            .iter()
            .any(|(event, _)| *event == KernelEvents::RESPONSE)
    );
}
