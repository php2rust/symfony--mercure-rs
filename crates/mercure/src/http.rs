//! HTTP client glue: the client a hub creates by default, and the
//! component's handling of the client's exceptions.
//!
//! Upstream: none

#![expect(
    clippy::disallowed_types,
    reason = "the HTTP client is shared by every hub and publisher that uses it, as PHP shares the object"
)]

use std::sync::Arc;

use php2rs_compatibility_tools::value::PhpArray;
use symfony_http_client::{Exception, HttpClient, HttpClientInterface};

use crate::exception::Error;

/// A shared HTTP client.
pub type SharedHttpClient = Arc<dyn HttpClientInterface>;

/// `HttpClient::create()`.
pub fn default_client() -> Result<SharedHttpClient, Error> {
    HttpClient::create(PhpArray::new(), 6, 50)
        .map(|client| Arc::new(client) as SharedHttpClient)
        .map_err(rethrow)
}

/// `catch (ExceptionInterface $exception) { throw new
/// RuntimeException($message, 0, $exception); }`: the client's contract
/// exceptions are wrapped, the others go through as they are.
pub fn wrap(error: Exception, message: &str) -> Error {
    if error.kind().interface().is_some() {
        Error::runtime_with_previous(message, error)
    } else {
        rethrow(error)
    }
}

/// The client's exception, thrown on as it is.
pub fn rethrow(error: Exception) -> Error {
    let message = String::from_utf8_lossy(error.message().as_bytes()).into_owned();
    Error::with_class(error.class(), Vec::new(), message, Some(Box::new(error)))
}
