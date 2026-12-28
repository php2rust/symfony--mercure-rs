//! An update to publish.
//!
//! Upstream: symfony/mercure src/Update.php

use php2rs_compatibility_tools::value::{PhpArray, PhpObject, Value};

/// `Update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    topics: Vec<String>,
    data: String,
    private: bool,
    id: Option<String>,
    r#type: Option<String>,
    retry: Option<i64>,
}

impl Update {
    /// `new Update($topics, $data, $private, $id, $type, $retry)`; a single
    /// topic is a one-element list.
    pub fn new(
        topics: impl IntoTopics,
        data: impl Into<String>,
        private: bool,
        id: Option<String>,
        r#type: Option<String>,
        retry: Option<i64>,
    ) -> Self {
        Self {
            topics: topics.into_topics(),
            data: data.into(),
            private,
            id,
            r#type,
            retry,
        }
    }

    /// `new Update($topics, $data)`.
    pub fn simple(topics: impl IntoTopics, data: impl Into<String>) -> Self {
        Self::new(topics, data, false, None, None, None)
    }

    /// `getTopics()`.
    pub fn topics(&self) -> &[String] {
        &self.topics
    }

    /// `getData()`.
    pub fn data(&self) -> &str {
        &self.data
    }

    /// `isPrivate()`.
    pub const fn is_private(&self) -> bool {
        self.private
    }

    /// `getId()`.
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// `getType()`.
    pub fn r#type(&self) -> Option<&str> {
        self.r#type.as_deref()
    }

    /// `getRetry()`.
    pub const fn retry(&self) -> Option<i64> {
        self.retry
    }
}

/// What `array|string $topics` accepts: `(array) $topics`.
pub trait IntoTopics {
    /// The topics as a list.
    fn into_topics(self) -> Vec<String>;
}

impl IntoTopics for &str {
    fn into_topics(self) -> Vec<String> {
        vec![self.to_owned()]
    }
}

impl IntoTopics for String {
    fn into_topics(self) -> Vec<String> {
        vec![self]
    }
}

impl IntoTopics for Vec<String> {
    fn into_topics(self) -> Vec<String> {
        self
    }
}

impl<const N: usize> IntoTopics for [&str; N] {
    fn into_topics(self) -> Vec<String> {
        self.iter().map(|topic| (*topic).to_owned()).collect()
    }
}

impl IntoTopics for &[&str] {
    fn into_topics(self) -> Vec<String> {
        self.iter().map(|topic| (*topic).to_owned()).collect()
    }
}

/// The class name.
pub const CLASS: &str = "Symfony\\Component\\Mercure\\Update";

impl PhpObject for Update {
    fn class(&self) -> &str {
        CLASS
    }

    fn properties(&self) -> PhpArray {
        let mut properties = PhpArray::new();
        properties.insert(
            "topics",
            PhpArray::list(self.topics.iter().map(|topic| Value::from(topic.as_str()))).into(),
        );
        properties.insert("data", self.data.as_str().into());
        properties.insert("private", self.private.into());
        properties.insert("id", self.id.as_deref().map_or(Value::Null, Value::from));
        properties.insert(
            "type",
            self.r#type.as_deref().map_or(Value::Null, Value::from),
        );
        properties.insert("retry", self.retry.map_or(Value::Null, Value::from));
        properties
    }
}
