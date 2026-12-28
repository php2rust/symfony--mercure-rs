//! Builds the hub's form body, with repeated keys for lists.
//!
//! Upstream: symfony/mercure src/Internal/QueryBuilder.php

use php2rs_compatibility_tools::value::url::urlencode;

/// A form field's value: one string, or one field per list item; `None`
/// leaves the field out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    /// A string.
    One(String),
    /// A list: one `key=value` pair per item.
    Many(Vec<String>),
}

/// `QueryBuilder::build()`.
pub fn build(data: &[(&str, Option<Field>)]) -> String {
    let mut parts = Vec::new();
    for (key, value) in data {
        match value {
            None => {}
            Some(Field::One(value)) => parts.push(encode(key, value)),
            Some(Field::Many(values)) => {
                parts.extend(values.iter().map(|value| encode(key, value)));
            }
        }
    }
    parts.join("&")
}

fn encode(key: &str, value: &str) -> String {
    // All Mercure's keys are safe, so don't need to be encoded, but it's not a generic solution
    format!(
        "{key}={}",
        String::from_utf8_lossy(&urlencode(value.as_bytes()))
    )
}
