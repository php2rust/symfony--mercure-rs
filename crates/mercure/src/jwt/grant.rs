//! One authorization grant: actions on topics.
//!
//! Upstream: symfony/mercure src/Jwt/Grant.php

use php2rs_compatibility_tools::value::{PhpArray, PhpObject, Value};

/// `Grant`.
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    /// `$actions`: [`Grant::ACTION_SUBSCRIBE`], [`Grant::ACTION_PUBLISH`].
    pub actions: Vec<String>,
    /// `$topics`: a list of exact topics, or matcher types mapped to
    /// pattern lists.
    pub topics: PhpArray,
    /// `$payload` (`null` for none).
    pub payload: Value,
}

impl Grant {
    /// `Grant::ACTION_SUBSCRIBE`.
    pub const ACTION_SUBSCRIBE: &'static str = "subscribe";
    /// `Grant::ACTION_PUBLISH`.
    pub const ACTION_PUBLISH: &'static str = "publish";
    /// The class name.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Jwt\\Grant";

    /// `new Grant($actions, $topics, $payload)`.
    pub fn new<A: AsRef<str>>(actions: &[A], topics: PhpArray, payload: Value) -> Self {
        Self {
            actions: actions
                .iter()
                .map(|action| action.as_ref().to_owned())
                .collect(),
            topics,
            payload,
        }
    }

    /// `new Grant($actions, $topics)` with a list of exact topics.
    pub fn with_topics<A: AsRef<str>, T: AsRef<str>>(actions: &[A], topics: &[T]) -> Self {
        Self::new(actions, topic_list(topics), Value::Null)
    }
}

/// A list of topics as a PHP array.
pub fn topic_list<T: AsRef<str>>(topics: &[T]) -> PhpArray {
    PhpArray::list(topics.iter().map(|topic| Value::from(topic.as_ref())))
}

impl PhpObject for Grant {
    fn class(&self) -> &str {
        Self::CLASS
    }

    fn properties(&self) -> PhpArray {
        let mut properties = PhpArray::new();
        properties.insert("actions", topic_list(&self.actions).into());
        properties.insert("topics", self.topics.clone().into());
        properties.insert("payload", self.payload.clone());
        properties
    }
}
