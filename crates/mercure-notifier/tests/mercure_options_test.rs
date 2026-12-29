//! Upstream: symfony/mercure-notifier Tests/MercureOptionsTest.php

use mercure_notifier::{MercureOptions, Topics};
use php2rs_compatibility_tools::value::{PhpArray, Value};
use symfony_notifier::message::MessageOptionsInterface;

#[test]
fn testConstructWithDefaults() {
    let expected = PhpArray::from_iter([
        ("topics", Value::Null),
        ("private", Value::Bool(false)),
        ("id", Value::Null),
        ("type", Value::Null),
        ("retry", Value::Null),
        ("content", Value::Null),
    ]);
    assert_eq!(MercureOptions::default().to_array(), expected);
}

#[test]
fn testConstructWithParameters() {
    let content =
        PhpArray::from_iter([("tag", Value::from("1234")), ("body", Value::from("TEST"))]);
    let options = MercureOptions {
        topics: Some(Topics::from("/topic/1")),
        private: true,
        id: Some("id".into()),
        r#type: Some("type".into()),
        retry: Some(1),
        content: Some(content.clone()),
    };

    let expected = PhpArray::from_iter([
        (
            "topics",
            Value::Array(PhpArray::list([Value::from("/topic/1")])),
        ),
        ("private", Value::Bool(true)),
        ("id", Value::from("id")),
        ("type", Value::from("type")),
        ("retry", Value::Int(1)),
        ("content", Value::Array(content)),
    ]);
    assert_eq!(options.to_array(), expected);
    assert_eq!(options.recipient_id(), None);
}
