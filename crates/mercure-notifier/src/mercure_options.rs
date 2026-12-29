//! Port of Symfony\Component\Notifier\Bridge\Mercure\MercureOptions.
//!
//! Symfony source copyright (c) Fabien Potencier; distributed under MIT.
//!
//! Upstream: symfony/mercure-notifier MercureOptions.php

use php2rs_compatibility_tools::value::{PhpArray, Value};
use symfony_notifier::message::MessageOptionsInterface;

use crate::Topics;

/// `final class MercureOptions implements MessageOptionsInterface`: the
/// arguments of its constructor, by name. The default is PHP's.
#[derive(Debug, Clone, Default)]
pub struct MercureOptions {
    /// `$topics`: the topics of the transport when `None`.
    pub topics: Option<Topics>,
    /// `$private`.
    pub private: bool,
    /// `$id`.
    pub id: Option<String>,
    /// `$type`.
    pub r#type: Option<String>,
    /// `$retry`.
    pub retry: Option<i64>,
    /// `$content`: `badge`, `body`, `data`, `dir`, `icon`, `image`, `lang`,
    /// `renotify`, `requireInteraction`, `silent`, `tag`, `timestamp` and
    /// `vibrate`.
    pub content: Option<PhpArray>,
}

impl MercureOptions {
    /// `MercureOptions::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Notifier\\Bridge\\Mercure\\MercureOptions";

    /// `getTopics()`.
    #[must_use]
    pub fn topics(&self) -> Option<PhpArray> {
        self.topics.clone().map(Topics::into_array)
    }

    /// `getContent()` as a PHP value.
    pub(crate) fn content(&self) -> Value {
        self.content.clone().map_or(Value::Null, Value::Array)
    }
}

impl MessageOptionsInterface for MercureOptions {
    fn to_array(&self) -> PhpArray {
        let text = |value: &Option<String>| value.as_deref().map_or(Value::Null, Value::from);
        PhpArray::from_iter([
            ("topics", self.topics().map_or(Value::Null, Value::Array)),
            ("private", Value::Bool(self.private)),
            ("id", text(&self.id)),
            ("type", text(&self.r#type)),
            ("retry", self.retry.map_or(Value::Null, Value::from)),
            ("content", self.content()),
        ])
    }

    fn recipient_id(&self) -> Option<String> {
        None
    }

    fn class(&self) -> String {
        Self::CLASS.to_owned()
    }
}
