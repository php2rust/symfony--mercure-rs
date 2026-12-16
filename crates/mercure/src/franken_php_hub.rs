//! The hub built into `FrankenPHP`, published to with its
//! `mercure_publish()` function.
//!
//! A Rust program has no `FrankenPHP`: [`define_mercure_publish`] stands in
//! for the function the server defines when its `mercure` directive is
//! enabled. As a PHP function, it is defined for the thread's requests
//! only, and cannot be undefined.
//!
//! Upstream: symfony/mercure src/FrankenPhpHub.php

use std::cell::RefCell;

use crate::exception::{Error, Result};
use crate::hub_interface::{HubInterface, cookie_name_or_default};
use crate::jwt::token_factory_interface::SharedTokenFactory;
use crate::protocol_version::ProtocolVersion;
use crate::update::Update;

/// `mercure_publish(array $topics, string $data, bool $private, ?string
/// $id, ?string $type, ?int $retry): string`.
pub type MercurePublish = fn(
    topics: &[String],
    data: &str,
    private: bool,
    id: Option<&str>,
    r#type: Option<&str>,
    retry: Option<i64>,
) -> String;

thread_local! {
    static MERCURE_PUBLISH: RefCell<Option<MercurePublish>> = const { RefCell::new(None) };
}

/// Defines `mercure_publish()` for this thread, as `FrankenPHP` does; a
/// second definition is ignored, as `function_exists()` guards it.
pub fn define_mercure_publish(function: MercurePublish) {
    MERCURE_PUBLISH.with(|slot| {
        slot.borrow_mut().get_or_insert(function);
    });
}

/// `function_exists('mercure_publish')`.
pub fn mercure_publish_exists() -> bool {
    MERCURE_PUBLISH.with(|slot| slot.borrow().is_some())
}

/// `FrankenPhpHub`.
#[derive(Debug, Clone)]
pub struct FrankenPhpHub {
    public_url: String,
    jwt_factory: Option<SharedTokenFactory>,
    cookie_name: String,
    protocol_version: ProtocolVersion,
}

impl FrankenPhpHub {
    /// `FrankenPhpHub::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\FrankenPhpHub";

    /// `new FrankenPhpHub($publicUrl, $jwtFactory, $cookieName,
    /// $protocolVersion)`; PHP's defaults are `null`, `null` and
    /// [`ProtocolVersion::V1`].
    pub fn new(
        public_url: impl Into<String>,
        jwt_factory: Option<SharedTokenFactory>,
        cookie_name: Option<String>,
        protocol_version: ProtocolVersion,
    ) -> Self {
        Self {
            public_url: public_url.into(),
            jwt_factory,
            cookie_name: cookie_name_or_default(cookie_name, protocol_version),
            protocol_version,
        }
    }
}

impl HubInterface for FrankenPhpHub {
    fn public_url(&self) -> String {
        self.public_url.clone()
    }

    fn factory(&self) -> Option<SharedTokenFactory> {
        self.jwt_factory.clone()
    }

    fn publish(&self, update: &Update) -> Result<String> {
        // checked here rather than in the constructor: subscribing (public URL, cookie, token
        // factory) works anywhere, e.g. under the CLI, where FrankenPHP doesn't define the function
        let Some(mercure_publish) = MERCURE_PUBLISH.with(|slot| *slot.borrow()) else {
            return Err(Error::runtime(
                "The mercure_publish() function is not available: publish from a request served by FrankenPHP with its \"mercure\" directive enabled, or use Hub to publish to a hub URL.",
            ));
        };
        Ok(mercure_publish(
            update.topics(),
            update.data(),
            update.is_private(),
            update.id(),
            update.r#type(),
            update.retry(),
        ))
    }

    fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }

    fn cookie_name(&self) -> String {
        self.cookie_name.clone()
    }
}
