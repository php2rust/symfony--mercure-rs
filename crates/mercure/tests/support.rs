//! Helpers shared by the tests.
//!
//! Upstream: none

#![expect(
    clippy::disallowed_types,
    reason = "hubs, providers and factories are shared services"
)]

use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use mercure::authorization::COOKIES_ATTRIBUTE;
use mercure::hub_interface::SharedHub;
use mercure::jwt::static_token_provider::StaticTokenProvider;
use mercure::jwt::token_factory_interface::{SharedTokenFactory, TokenFactoryInterface};
use mercure::jwt::token_provider_interface::SharedTokenProvider;
use mercure::mock_hub::{MockHub, MockHubOptions};
use mercure::{Error, Grant, Update};
use php2rs_compatibility_tools::value::{Key, PhpArray, Value, base64, json as php_json};
use symfony_http_foundation::cookie::Cookie;
use symfony_http_foundation::cookie_object::CookieObject;
use symfony_http_foundation::request::Request;

/// `expectException($class)` and `expectExceptionMessage($message)`: the
/// error is an instance of `class` and its message contains `message`.
#[track_caller]
pub fn assert_error<T: Debug>(result: Result<T, Error>, class: &str, message: &str) {
    let error = result.expect_err("an exception");
    assert!(
        error.is_instance_of(class),
        "{} is not an instance of {class}",
        error.class()
    );
    assert!(
        error.message().contains(message),
        "\"{}\" does not contain \"{message}\"",
        error.message()
    );
}

/// `Symfony\Component\Mercure\Exception\InvalidArgumentException`.
pub const INVALID_ARGUMENT: &str =
    "Symfony\\Component\\Mercure\\Exception\\InvalidArgumentException";

/// `base64_decode(strtr($data, '-_', '+/') . padding, true)`.
pub fn base64_url_decode(data: &str) -> Vec<u8> {
    let standard = data.replace('-', "+").replace('_', "/");
    let padding = (4 - standard.len() % 4) % 4;
    base64::decode_strict(format!("{standard}{}", "=".repeat(padding)).as_bytes()).unwrap()
}

/// The JWT's header and payload, `json_decode()`d as arrays.
pub fn decode(jwt: &str) -> (PhpArray, PhpArray) {
    let mut parts = jwt.split('.');
    let mut next =
        || match php_json::decode_assoc(&base64_url_decode(parts.next().unwrap()), 512, false)
            .unwrap()
        {
            Value::Array(array) => array,
            other => panic!("not an array: {other:?}"),
        };
    (next(), next())
}

/// `$array[$key]` for a string or integer key path.
pub fn at(array: &PhpArray, path: &[Key]) -> Value {
    let mut value = Value::Array(array.clone());
    for key in path {
        let Value::Array(current) = value else {
            panic!("not an array at {key:?}");
        };
        value = current
            .get(key)
            .cloned()
            .unwrap_or_else(|| panic!("no key {key:?}"));
    }
    value
}

/// A `createMock(TokenFactoryInterface::class)` that records the calls to
/// `create()` and returns an empty token.
#[derive(Debug, Default)]
pub struct RecordingFactory {
    calls: Mutex<Vec<(Vec<Grant>, PhpArray)>>,
    numbered: bool,
}

impl RecordingFactory {
    /// `createRecordingTokenFactory()`: the tokens are `token-1`,
    /// `token-2` and so on.
    pub fn numbered() -> Arc<Self> {
        Arc::new(Self {
            numbered: true,
            ..Self::default()
        })
    }

    /// The `create()` calls.
    pub fn calls(&self) -> Vec<(Vec<Grant>, PhpArray)> {
        self.calls.lock().unwrap().clone()
    }
}

impl TokenFactoryInterface for RecordingFactory {
    fn create(&self, grants: &[Grant], additional_claims: &PhpArray) -> mercure::Result<String> {
        let mut calls = self.calls.lock().unwrap();
        calls.push((grants.to_vec(), additional_claims.clone()));
        let count = calls.len();
        drop(calls);
        Ok(if self.numbered {
            format!("token-{count}")
        } else {
            String::new()
        })
    }
}

/// `new StaticTokenProvider($jwt)`, shared.
pub fn static_provider(jwt: &str) -> SharedTokenProvider {
    Arc::new(StaticTokenProvider::new(jwt))
}

/// `new MockHub($url, new StaticTokenProvider('foo.bar.baz'), static fn
/// (Update $u): string => 'dummy', $factory, ...)`, shared.
pub fn mock_hub(
    url: &str,
    factory: Option<SharedTokenFactory>,
    options: MockHubOptions,
) -> SharedHub {
    Arc::new(MockHub::new(
        url,
        static_provider("foo.bar.baz"),
        |_: &Update| Ok("dummy".to_owned()),
        MockHubOptions {
            jwt_factory: factory,
            ..options
        },
    ))
}

/// `Request::create($uri)`.
pub fn request(uri: &str) -> Request {
    Request::create(uri).unwrap()
}

/// `$request->attributes->get('_mercure_authorization_cookies')[$hub]`.
pub fn authorization_cookie(request: &Request, hub: &str) -> Cookie {
    let Value::Array(cookies) = request.attributes().get(COOKIES_ATTRIBUTE, Value::Null) else {
        panic!("no cookies");
    };
    CookieObject::cookie(cookies.get(&Key::from(hub)).unwrap()).unwrap()
}
