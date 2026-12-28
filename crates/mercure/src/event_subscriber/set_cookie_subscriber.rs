//! Sets the cookies created by the [`Authorization`] helper.
//!
//! [`Authorization`]: crate::authorization::Authorization
//!
//! Upstream: symfony/mercure src/EventSubscriber/SetCookieSubscriber.php

use php2rs_compatibility_tools::value::Value;
use symfony_event_dispatcher::{
    Callable, EventDispatcherInterface, EventObject, EventSubscriber, Subscription, UndefinedMethod,
};
use symfony_http_foundation::cookie_object::CookieObject;
use symfony_http_kernel::event::ResponseEvent;
use symfony_http_kernel::http_kernel::KernelEvents;

use crate::authorization::COOKIES_ATTRIBUTE;
use crate::exception::Error;

/// `SetCookieSubscriber`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SetCookieSubscriber;

impl SetCookieSubscriber {
    /// `SetCookieSubscriber::class`.
    pub const CLASS: &'static str =
        "Symfony\\Component\\Mercure\\EventSubscriber\\SetCookieSubscriber";

    /// `onKernelResponse($event)`.
    #[expect(
        clippy::unused_self,
        clippy::trivially_copy_pass_by_ref,
        reason = "upstream's instance method"
    )]
    pub fn on_kernel_response(&self, event: &ResponseEvent) {
        if !event.is_main_request() {
            return;
        }
        let cookies = event.get_request().with_mut(|request| {
            let cookies = request.attributes().get(COOKIES_ATTRIBUTE, Value::Null);
            if !cookies.is_null() {
                request.attributes_mut().remove(COOKIES_ATTRIBUTE);
            }
            cookies
        });
        let Value::Array(cookies) = cookies else {
            return;
        };
        event.get_response().with_mut(|response| {
            for (_, cookie) in cookies.iter() {
                if let Some(cookie) = CookieObject::cookie(cookie) {
                    response.headers_mut().set_cookie(cookie);
                }
            }
        });
    }

    /// `getSubscribedEvents()`.
    pub fn get_subscribed_events() -> Vec<(&'static str, Subscription)> {
        vec![(
            KernelEvents::RESPONSE,
            Subscription::Method("onKernelResponse"),
        )]
    }
}

impl Callable for SetCookieSubscriber {
    fn class(&self) -> &'static str {
        Self::CLASS
    }

    fn call(
        &self,
        method: &str,
        event: &mut dyn EventObject,
        _event_name: &str,
        _dispatcher: &dyn EventDispatcherInterface,
    ) -> Result<(), symfony_event_dispatcher::Throwable> {
        match method {
            "onKernelResponse" => {
                let Some(event) = event.downcast_ref::<ResponseEvent>() else {
                    return Err(Box::new(Error::with_class(
                        "TypeError",
                        Vec::new(),
                        format!(
                            "{}::onKernelResponse(): Argument #1 ($event) must be of type {}",
                            Self::CLASS,
                            ResponseEvent::CLASS
                        ),
                        None,
                    )));
                };
                self.on_kernel_response(event);
                Ok(())
            }
            other => Err(UndefinedMethod::error(Self::CLASS, other)),
        }
    }
}

impl EventSubscriber for SetCookieSubscriber {
    fn subscribed_events(&self) -> Vec<(&'static str, Subscription)> {
        Self::get_subscribed_events()
    }
}
