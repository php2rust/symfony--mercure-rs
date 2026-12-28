//! Normalizes the topic and grant arguments of the public API.
//!
//! Upstream: symfony/mercure src/MatcherInput.php

use php2rs_compatibility_tools::value::{Key, PhpArray, Value};

use crate::exception::{Error, Kind, Result};
use crate::jwt::grant::Grant;

/// `MatcherInput::normalize()`: matcher types mapped to pattern lists; a
/// flat list is the `exact` type's.
pub fn normalize(topics: Option<&PhpArray>) -> Result<PhpArray> {
    let Some(topics) = topics.filter(|topics| !topics.is_empty()) else {
        return Ok(PhpArray::new());
    };
    if topics.is_list() {
        let mut normalized = PhpArray::new();
        normalized.insert("exact", topics.clone().into());
        return Ok(normalized);
    }
    for key in topics.keys() {
        if let Key::Int(key) = key {
            return Err(Error::invalid_argument(format!(
                "Topics must be either a flat list of exact topics or an associative array mapping matcher type names to pattern lists; mixed integer and string keys given (integer key {key})."
            )));
        }
    }
    Ok(topics.clone())
}

/// `MatcherInput::flattenToExactOrFail()`: the exact topics; other matcher
/// types need the protocol 1.0.
pub fn flatten_to_exact_or_fail(topics: Option<&PhpArray>) -> Result<Vec<Value>> {
    let normalized = normalize(topics)?;
    let unsupported: Vec<String> = normalized
        .keys()
        .filter(|key| key.bytes().as_ref() != b"exact")
        .map(|key| String::from_utf8_lossy(&key.bytes()).into_owned())
        .collect();
    if !unsupported.is_empty() {
        return Err(Error::invalid_argument(format!(
            "Topic matcher type(s) \"{}\" require the Mercure protocol 1.0 (see Symfony\\Component\\Mercure\\ProtocolVersion::V1); this factory only supports \"exact\" topic matching.",
            unsupported.join("\", \"")
        )));
    }
    Ok(match normalized.get(&Key::from("exact")) {
        Some(Value::Array(exact)) => exact.iter().map(|(_, topic)| topic.clone()).collect(),
        Some(other) => vec![other.clone()],
        None => Vec::new(),
    })
}

/// `MatcherInput::normalizeGrants()`: `null`, a topic, a list of topics, a
/// matcher-type map, a list of [`Grant`] objects or a list of grant-shaped
/// arrays, as a list of grants.
///
/// PHP returns a list whose first item is a `Grant` as it is; here every
/// item must be one, and another value fails with the message
/// `TokenFactoryInterface::create()` gives for it.
pub fn normalize_grants(grants: &Value) -> Result<Vec<Grant>> {
    let grants = match grants {
        Value::Null => return Ok(Vec::new()),
        Value::String(topic) => {
            let mut topics = PhpArray::new();
            let _ = topics.push(Value::String(topic.clone()));
            return Ok(vec![subscribe(topics, Value::Null)]);
        }
        Value::Array(grants) if grants.is_empty() => return Ok(Vec::new()),
        Value::Array(grants) => grants,
        other => return Ok(vec![subscribe(single(other), Value::Null)]),
    };
    if !grants.is_list() {
        return Ok(vec![subscribe(grants.clone(), Value::Null)]);
    }
    match grants.first().map(|(_, first)| first) {
        Some(Value::Object(object)) if object.downcast_ref::<Grant>().is_some() => {
            grants.iter().map(|(_, grant)| grant_of(grant)).collect()
        }
        Some(Value::String(_)) => Ok(vec![subscribe(grants.clone(), Value::Null)]),
        _ => grants.iter().map(|(_, item)| shaped_grant(item)).collect(),
    }
}

/// `new Grant([Grant::ACTION_SUBSCRIBE], $topics, $payload)`.
fn subscribe(topics: PhpArray, payload: Value) -> Grant {
    Grant::new(&[Grant::ACTION_SUBSCRIBE], topics, payload)
}

fn single(value: &Value) -> PhpArray {
    let mut array = PhpArray::new();
    let _ = array.push(value.clone());
    array
}

/// A `Grant` object of a list, or the error a non-grant item gives.
pub fn grant_of(value: &Value) -> Result<Grant> {
    match value {
        Value::Object(object) => object
            .downcast_ref::<Grant>()
            .cloned()
            .ok_or_else(|| not_a_grant(object.class())),
        other => Err(not_a_grant(&other.debug_type())),
    }
}

/// `JwtClaims::assertCreateArguments()`'s message for a non-grant item.
pub fn not_a_grant(debug_type: &str) -> Error {
    Error::invalid_argument(format!(
        "\"$grants\" must be a list of \"{}\" instances, \"{debug_type}\" given. As of symfony/mercure 0.8, TokenFactoryInterface::create() takes a list of grants instead of the former \"$subscribe\"/\"$publish\" topic lists.",
        Grant::CLASS
    ))
}

/// `new Grant($item['actions'] ?? ['subscribe'], $item['topics'] ?? [],
/// $item['payload'] ?? null)`.
fn shaped_grant(item: &Value) -> Result<Grant> {
    let Value::Array(item) = item else {
        return Err(Error::new(
            Kind::Foreign {
                class: "TypeError",
                parents: &["Error"],
            },
            format!(
                "{{closure}}(): Argument #1 ($item) must be of type array, {} given",
                item.debug_type()
            ),
        ));
    };
    let field = |name: &str| item.get(&Key::from(name)).filter(|value| !value.is_null());
    let actions = match field("actions") {
        Some(Value::Array(actions)) => actions
            .iter()
            .map(|(_, action)| string_of(action))
            .collect(),
        _ => vec![Grant::ACTION_SUBSCRIBE.to_owned()],
    };
    let topics = match field("topics") {
        Some(Value::Array(topics)) => topics.clone(),
        _ => PhpArray::new(),
    };
    Ok(Grant {
        actions,
        topics,
        payload: field("payload").cloned().unwrap_or(Value::Null),
    })
}

/// `(string) $value` (arrays and objects as empty strings).
pub fn string_of(value: &Value) -> String {
    value
        .to_php_string()
        .map_or_default(|string| String::from_utf8_lossy(string.as_bytes()).into_owned())
}
