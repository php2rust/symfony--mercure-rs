//! Port of tests/UpdateTest.php.
//!
//! Upstream: symfony/mercure tests/UpdateTest.php

use mercure::Update;
use rstest::rstest;

#[rstest]
#[case::single_topic(
    vec!["http://example.com/foo"],
    "payload",
    true,
    Some("id"),
    Some("type"),
    Some(1936)
)]
#[case::topic_list(
    vec!["https://mercure.rocks", "https://github.com/dunglas/mercure"],
    "payload",
    false,
    None,
    None,
    None
)]
fn testCreateUpdate(
    #[case] topics: Vec<&str>,
    #[case] data: &str,
    #[case] private: bool,
    #[case] id: Option<&str>,
    #[case] r#type: Option<&str>,
    #[case] retry: Option<i64>,
) {
    let owned: Vec<String> = topics.iter().map(|topic| (*topic).to_owned()).collect();
    let update = if owned.len() == 1 {
        Update::new(
            topics[0],
            data,
            private,
            id.map(str::to_owned),
            r#type.map(str::to_owned),
            retry,
        )
    } else {
        Update::new(
            owned.clone(),
            data,
            private,
            id.map(str::to_owned),
            r#type.map(str::to_owned),
            retry,
        )
    };
    assert_eq!(owned, update.topics());
    assert_eq!(data, update.data());
    assert_eq!(private, update.is_private());
    assert_eq!(id, update.id());
    assert_eq!(r#type, update.r#type());
    assert_eq!(retry, update.retry());
}
