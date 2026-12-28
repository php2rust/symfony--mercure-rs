//! Port of tests/MatcherInputTest.php.
//!
//! Upstream: symfony/mercure tests/MatcherInputTest.php

use mercure::Grant;
use mercure::matcher_input::{flatten_to_exact_or_fail, normalize, normalize_grants};
use php2rs_compatibility_tools::value::{PhpArray, Value, php_array};

use crate::support::{INVALID_ARGUMENT, assert_error};

#[test]
fn testNormalizeNull() {
    assert_eq!(PhpArray::new(), normalize(None).unwrap());
}

#[test]
fn testNormalizeEmptyArray() {
    assert_eq!(PhpArray::new(), normalize(Some(&PhpArray::new())).unwrap());
}

#[test]
fn testNormalizeFlatListIsWrappedAsExact() {
    assert_eq!(
        php_array!["exact" => php_array!["a", "b"]],
        normalize(Some(&php_array!["a", "b"])).unwrap()
    );
}

#[test]
fn testNormalizeMatcherTypedArrayIsReturnedAsIs() {
    let input = php_array![
        "exact" => php_array!["a"],
        "urlpattern" => php_array!["https://example.com/books/:id"],
    ];

    assert_eq!(input, normalize(Some(&input)).unwrap());
}

#[test]
fn testNormalizeRejectsMixedIntegerAndStringKeys() {
    let mut input = php_array!["exact" => php_array!["a"]];
    input.push("b".into()).unwrap();

    assert_error(
        normalize(Some(&input)),
        INVALID_ARGUMENT,
        "mixed integer and string keys",
    );
}

#[test]
fn testFlattenToExactOrFailRejectsMixedIntegerAndStringKeys() {
    let mut input = php_array!["exact" => php_array!["a"]];
    input.push("b".into()).unwrap();

    assert_error(
        flatten_to_exact_or_fail(Some(&input)),
        INVALID_ARGUMENT,
        "mixed integer and string keys",
    );
}

#[test]
fn testFlattenToExactOrFailWithNull() {
    assert_eq!(Vec::<Value>::new(), flatten_to_exact_or_fail(None).unwrap());
}

#[test]
fn testFlattenToExactOrFailWithFlatList() {
    assert_eq!(
        vec![Value::from("a"), Value::from("b")],
        flatten_to_exact_or_fail(Some(&php_array!["a", "b"])).unwrap()
    );
}

#[test]
fn testFlattenToExactOrFailWithPureExactMap() {
    assert_eq!(
        vec![Value::from("a"), Value::from("b")],
        flatten_to_exact_or_fail(Some(&php_array!["exact" => php_array!["a", "b"]])).unwrap()
    );
}

#[test]
fn testFlattenToExactOrFailThrowsOnNonExactMatcherType() {
    let input = php_array![
        "exact" => php_array!["a"],
        "urlpattern" => php_array!["https://example.com/books/:id"],
    ];

    assert_error(
        flatten_to_exact_or_fail(Some(&input)),
        INVALID_ARGUMENT,
        "Topic matcher type(s) \"urlpattern\" require the Mercure protocol 1.0",
    );
}

#[test]
fn testNormalizeGrantsNull() {
    assert_eq!(Vec::<Grant>::new(), normalize_grants(&Value::Null).unwrap());
}

#[test]
fn testNormalizeGrantsEmptyArray() {
    assert_eq!(
        Vec::<Grant>::new(),
        normalize_grants(&PhpArray::new().into()).unwrap()
    );
}

#[test]
fn testNormalizeGrantsString() {
    assert_eq!(
        vec![Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["foo"])],
        normalize_grants(&"foo".into()).unwrap()
    );
}

#[test]
fn testNormalizeGrantsFlatTopicList() {
    assert_eq!(
        vec![Grant::with_topics(
            &[Grant::ACTION_SUBSCRIBE],
            &["foo", "bar"]
        )],
        normalize_grants(&php_array!["foo", "bar"].into()).unwrap()
    );
}

#[test]
fn testNormalizeGrantsMatcherTypeMap() {
    let topics = php_array!["urlpattern" => php_array!["https://example.com/books/:id"]];

    assert_eq!(
        vec![Grant::new(
            &[Grant::ACTION_SUBSCRIBE],
            topics.clone(),
            Value::Null
        )],
        normalize_grants(&topics.into()).unwrap()
    );
}

#[test]
fn testNormalizeGrantsGrantListIsReturnedAsIs() {
    let grants = vec![
        Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["foo"]),
        Grant::with_topics(&[Grant::ACTION_PUBLISH], &["bar"]),
    ];
    let input = PhpArray::list(grants.iter().cloned().map(Value::new_object));

    assert_eq!(grants, normalize_grants(&input.into()).unwrap());
}

#[test]
fn testNormalizeGrantsGrantShapedArrayList() {
    let grants = php_array![
        php_array![
            "actions" => php_array![Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
            "topics" => php_array!["foo"],
            "payload" => "x",
        ],
        php_array!["topics" => php_array!["bar"]],
    ];

    assert_eq!(
        vec![
            Grant::new(
                &[Grant::ACTION_SUBSCRIBE, Grant::ACTION_PUBLISH],
                php_array!["foo"],
                "x".into()
            ),
            Grant::with_topics(&[Grant::ACTION_SUBSCRIBE], &["bar"]),
        ],
        normalize_grants(&grants.into()).unwrap()
    );
}
