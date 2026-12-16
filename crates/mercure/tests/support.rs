//! Helpers shared by the tests.
//!
//! Upstream: none

use std::sync::Mutex;

use mercure::jwt::token_factory_interface::TokenFactoryInterface;
use mercure::{Error, Grant};
use php_value::{Key, PhpArray, Value, base64, json as php_json};

/// `expectException($class)` and `expectExceptionMessage($message)`: the
/// error is an instance of `class` and its message contains `message`.
#[track_caller]
pub fn assert_error<T: std::fmt::Debug>(result: Result<T, Error>, class: &str, message: &str) {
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
}

impl RecordingFactory {
    /// The `create()` calls.
    pub fn calls(&self) -> Vec<(Vec<Grant>, PhpArray)> {
        self.calls.lock().unwrap().clone()
    }
}

impl TokenFactoryInterface for RecordingFactory {
    fn create(&self, grants: &[Grant], additional_claims: &PhpArray) -> mercure::Result<String> {
        self.calls
            .lock()
            .unwrap()
            .push((grants.to_vec(), additional_claims.clone()));
        Ok(String::new())
    }
}
