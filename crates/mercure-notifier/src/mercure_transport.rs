//! Port of Symfony\Component\Notifier\Bridge\Mercure\MercureTransport.
//!
//! Symfony source copyright (c) Fabien Potencier; distributed under MIT.
//!
//! Upstream: symfony/mercure-notifier MercureTransport.php

#![expect(
    clippy::disallowed_types,
    reason = "transports and dispatchers are shared services, as in PHP"
)]

use std::any::Any;
use std::iter;
use std::sync::Arc;

use mercure::Update;
use mercure::exception::{Error as MercureError, Kind};
use mercure::hub_interface::SharedHub;
use php2rs_compatibility_tools::value::json::{EncodeFailure, encode};
use php2rs_compatibility_tools::value::url::http_build_query;
use php2rs_compatibility_tools::value::{PhpArray, Value};
use symfony_event_dispatcher_contracts::EventDispatcherInterface;
use symfony_notifier::message::{ChatMessage, MessageInterface, SentMessage, SharedMessage};
use symfony_notifier::transport::{AbstractTransport, supports_with_options};
use symfony_notifier::{Error, Result};

use crate::{MercureOptions, Topics};

/// `json_encode()`'s default depth.
const JSON_DEPTH: usize = 512;

/// `final class MercureTransport extends AbstractTransport`.
#[derive(Debug)]
pub struct MercureTransport {
    base: AbstractTransport,
    hub: SharedHub,
    hub_id: String,
    topics: Topics,
}

impl MercureTransport {
    /// `MercureTransport::class`.
    pub const CLASS: &'static str =
        "Symfony\\Component\\Notifier\\Bridge\\Mercure\\MercureTransport";

    /// `new MercureTransport($hub, $hubId, $topics, dispatcher: $dispatcher)`.
    /// The HTTP client of the parent class is not used: the hub has its own
    /// client.
    #[must_use]
    pub fn new(
        hub: SharedHub,
        hub_id: impl Into<String>,
        topics: Option<Topics>,
        dispatcher: Option<Arc<dyn EventDispatcherInterface>>,
    ) -> Self {
        Self {
            base: AbstractTransport::new(dispatcher),
            hub,
            hub_id: hub_id.into(),
            topics: topics.unwrap_or_else(|| Topics::from("https://symfony.com/notifier")),
        }
    }

    fn dsn_string(&self) -> String {
        let query = PhpArray::from_iter([("topic", self.topics.clone().into_value())]);
        let query = http_build_query(&query, b"&").unwrap_or_default();
        format!(
            "mercure://{}?{}",
            self.hub_id,
            String::from_utf8_lossy(&query)
        )
    }

    fn supports_message(message: &dyn MessageInterface) -> bool {
        supports_with_options::<ChatMessage, MercureOptions>(message)
    }

    /// See <https://symfony.com/doc/current/mercure.html#publishing>.
    fn do_send(&self, message: &SharedMessage) -> Result<SentMessage> {
        if message.downcast_ref::<ChatMessage>().is_none() {
            return Err(Error::unsupported_message_type(
                Self::CLASS,
                ChatMessage::CLASS,
                message.class(),
            ));
        }

        let given = message.options();
        let options = match &given {
            Some(options) => (&**options as &dyn Any)
                .downcast_ref::<MercureOptions>()
                .cloned()
                .ok_or_else(|| {
                    Error::unsupported_options(Self::CLASS, MercureOptions::CLASS, &options.class())
                })?,
            None => MercureOptions::default(),
        };

        // See https://www.w3.org/TR/activitystreams-core/#jsonld.
        let data = PhpArray::from_iter([
            (
                "@context",
                Value::from("https://www.w3.org/ns/activitystreams"),
            ),
            ("type", Value::from("Announce")),
            ("summary", Value::from(message.subject())),
            ("mediaType", Value::from("application/json")),
            ("content", options.content()),
        ]);
        let topics = options
            .topics()
            .unwrap_or_else(|| self.topics.clone().into_array());
        let update = Update::new(
            topic_list(&topics)?,
            json(&Value::Array(data))?,
            options.private,
            options.id,
            options.r#type,
            options.retry,
        );

        let message_id = self.hub.publish(&update).map_err(hub_error)?;
        let sent = SentMessage::new(message.clone(), self.dsn_string(), PhpArray::new());
        sent.set_message_id(&message_id);
        Ok(sent)
    }
}

/// The topics as strings. PHP throws a `\TypeError` when the hub builds the
/// request with a topic that is an array.
fn topic_list(topics: &PhpArray) -> Result<Vec<String>> {
    topics
        .values()
        .map(|topic| match topic {
            Value::Array(_) => None,
            topic => topic
                .to_php_string()
                .map(|topic| topic.to_string_lossy().into_owned()),
        })
        .collect::<Option<_>>()
        .ok_or_else(|| {
            let ancestry = ["TypeError", "Error", "Throwable"].map(str::to_owned);
            Error::other(ancestry.into(), "A Mercure topic must be of type string.")
        })
}

/// `json_encode($data)`. PHP makes an empty string from the `false` that it
/// returns for data without a JSON form, such as a text that is not UTF-8.
fn json(data: &Value) -> Result<String> {
    match encode(data, 0, JSON_DEPTH) {
        Ok(encoded) => Ok(encoded.json.unwrap_or_default()),
        Err(EncodeFailure::Json { error, .. }) => Err(Error::runtime(error.message())),
        Err(EncodeFailure::Thrown(thrown)) => {
            let ancestry = vec![thrown.class, "Throwable".to_owned()];
            Err(Error::other(ancestry, thrown.message.to_string_lossy()))
        }
    }
}

/// What a failure of the hub gives: a `RuntimeException`, or the exception
/// itself when it is not one of the component.
fn hub_error(error: MercureError) -> Error {
    let new = match error.kind() {
        Kind::Runtime | Kind::InvalidArgument => Error::runtime(format!(
            "Unable to post the Mercure message: {}",
            error.message()
        )),
        _ => Error::other(ancestry(&error), error.message()),
    };
    new.with_previous(Arc::new(error))
}

/// The class of another exception, and its parents that a caller can catch.
fn ancestry(error: &MercureError) -> Vec<String> {
    let parents = [
        "InvalidArgumentException",
        "LogicException",
        "RuntimeException",
        "Exception",
        "Throwable",
    ];
    let parents = parents
        .into_iter()
        .filter(|parent| error.is_instance_of(parent) && *parent != error.class());
    iter::once(error.class())
        .chain(parents)
        .map(str::to_owned)
        .collect()
}

symfony_notifier::abstract_transport!(MercureTransport);
