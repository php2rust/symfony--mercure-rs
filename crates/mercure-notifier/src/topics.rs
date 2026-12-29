//! `string|array $topics`.
//!
//! Upstream: none

use php2rs_compatibility_tools::value::{PhpArray, Value};

/// The topics: one, or an array of them.
#[derive(Debug, Clone, PartialEq)]
pub enum Topics {
    /// A string.
    One(String),
    /// An array.
    Many(PhpArray),
}

impl Topics {
    /// `(array) $topics`.
    pub(crate) fn into_array(self) -> PhpArray {
        match self {
            Self::One(topic) => PhpArray::list([Value::from(topic)]),
            Self::Many(topics) => topics,
        }
    }

    /// The topics as a PHP value.
    pub(crate) fn into_value(self) -> Value {
        match self {
            Self::One(topic) => Value::from(topic),
            Self::Many(topics) => Value::Array(topics),
        }
    }
}

impl From<&str> for Topics {
    fn from(topic: &str) -> Self {
        Self::One(topic.to_owned())
    }
}

impl From<PhpArray> for Topics {
    fn from(topics: PhpArray) -> Self {
        Self::Many(topics)
    }
}

impl<const N: usize> From<[&str; N]> for Topics {
    fn from(topics: [&str; N]) -> Self {
        Self::Many(PhpArray::list(topics.map(Value::from)))
    }
}
