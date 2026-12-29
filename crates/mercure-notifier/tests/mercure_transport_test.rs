//! Upstream: symfony/mercure-notifier Tests/MercureTransportTest.php

use std::sync::Arc;

use mercure::Update;
use mercure::exception::Error as MercureError;
use mercure::hub_interface::SharedHub;
use mercure::jwt::static_token_provider::StaticTokenProvider;
use mercure::mock_hub::{MockHub, MockHubOptions};
use mercure_notifier::{MercureOptions, MercureTransport, Topics};
use php2rs_compatibility_tools::value::{PhpArray, PhpString, Value};
use rstest::rstest;
use symfony_notifier::Error;
use symfony_notifier::message::{SentMessage, SharedMessage};
use symfony_notifier::test::messages::{chat, chat_with, dummy, options, sms};
use symfony_notifier::test::test_options::TestOptions;
use symfony_notifier::test::transport_test_case as test_case;
use symfony_notifier::transport::TransportInterface;

use crate::dummy_hub::DummyHub;

const RUNTIME_EXCEPTION: &str = "Symfony\\Component\\Notifier\\Exception\\RuntimeException";
const DEFAULT_DATA: &str = r#"{"@context":"https:\/\/www.w3.org\/ns\/activitystreams","type":"Announce","summary":"subject","mediaType":"application\/json","content":null}"#;

fn transport(hub: SharedHub) -> MercureTransport {
    MercureTransport::new(hub, "hubId", None, None)
}

fn dummy_transport(hub_id: &str, topics: Option<Topics>) -> MercureTransport {
    MercureTransport::new(Arc::new(DummyHub), hub_id, topics, None)
}

fn mock_hub(
    publisher: impl Fn(&Update) -> mercure::Result<String> + Send + Sync + 'static,
) -> SharedHub {
    Arc::new(MockHub::new(
        "https://foo.com/.well-known/mercure",
        Arc::new(StaticTokenProvider::new("foo")),
        publisher,
        MockHubOptions::default(),
    ))
}

fn send(hub: SharedHub, message: &SharedMessage) -> Result<SentMessage, Error> {
    transport(hub).send(message).map(Option::unwrap)
}

#[rstest]
#[case::d0(
    "mercure://hubId?topic=https%3A%2F%2Fsymfony.com%2Fnotifier",
    dummy_transport("hubId", None)
)]
#[case::d1(
    "mercure://customHubId?topic=%2Ftopic",
    dummy_transport("customHubId", Some(Topics::from("/topic")))
)]
#[case::d2(
    "mercure://customHubId?topic%5B0%5D=%2Ftopic%2F1&topic%5B1%5D%5B0%5D=%2Ftopic%2F2",
    dummy_transport("customHubId", Some(nested_topics()))
)]
fn testToString(#[case] expected: &str, #[case] transport: MercureTransport) {
    test_case::to_string(expected, &transport);
}

/// `['/topic/1', ['/topic/2']]`.
fn nested_topics() -> Topics {
    let inner = PhpArray::list([Value::from("/topic/2")]);
    Topics::from(PhpArray::list([
        Value::from("/topic/1"),
        Value::Array(inner),
    ]))
}

#[test]
fn testSupportedMessages() {
    test_case::supported_messages(&chat("Hello!"), &dummy_transport("hubId", None));
}

#[rstest]
#[case::d0(sms("0611223344", "Hello!"))]
#[case::d1(dummy())]
fn testUnsupportedMessages(#[case] message: SharedMessage) {
    test_case::unsupported_messages(&message, &dummy_transport("hubId", None));
}

#[rstest]
#[case::d0(sms("0611223344", "Hello!"))]
#[case::d1(dummy())]
fn testUnsupportedMessagesTrowUnsupportedMessageTypeExceptionWhenSend(
    #[case] message: SharedMessage,
) {
    test_case::unsupported_messages_throw(&message, &dummy_transport("hubId", None));
}

#[test]
fn testSendWithNonMercureOptionsThrows() {
    let message = chat_with("testMessage", options(TestOptions::new(PhpArray::new())));
    let error = send(Arc::new(DummyHub), &message).unwrap_err();
    assert!(error.is_a("Symfony\\Component\\Notifier\\Exception\\LogicException"));
}

#[test]
fn testSendWithTransportFailureThrows() {
    let hub = mock_hub(|_| Err(MercureError::runtime("Cannot connect to mercure")));
    let error = send(hub, &chat("subject")).unwrap_err();
    assert!(error.is_a(RUNTIME_EXCEPTION));
    assert_eq!(
        error.message(),
        "Unable to post the Mercure message: Cannot connect to mercure"
    );
}

#[test]
fn testSendWithWrongTokenThrows() {
    let hub = mock_hub(|_| {
        Err(MercureError::invalid_argument(
            "The provided JWT is not valid",
        ))
    });
    let error = send(hub, &chat("subject")).unwrap_err();
    assert!(error.is_a(RUNTIME_EXCEPTION));
    assert_eq!(
        error.message(),
        "Unable to post the Mercure message: The provided JWT is not valid"
    );
}

/// PHP publishes the empty string that it makes from `json_encode()`'s
/// `false`.
#[test]
fn content_without_a_json_form_gives_empty_data() {
    let hub = mock_hub(|update| {
        assert_eq!(update.data(), "");
        Ok("id".into())
    });
    let body = Value::from(PhpString::from(&b"\xFF"[..]));
    let given = MercureOptions {
        content: Some(PhpArray::from_iter([("body", body)])),
        ..MercureOptions::default()
    };
    send(hub, &chat_with("subject", options(given))).unwrap();
}

#[rstest]
#[case::testSendWithMercureOptions(
    Some(Topics::from(["/topic/1", "/topic/2"])),
    Some(PhpArray::from_iter([("tag", Value::from("1234")), ("body", Value::from("TEST"))])),
    &["/topic/1", "/topic/2"],
    r#"{"@context":"https:\/\/www.w3.org\/ns\/activitystreams","type":"Announce","summary":"subject","mediaType":"application\/json","content":{"tag":"1234","body":"TEST"}}"#
)]
#[case::testSendWithMercureOptionsButWithoutOptionTopic(
    None,
    None,
    &["https://symfony.com/notifier"],
    DEFAULT_DATA
)]
fn testSendWithMercureOptions(
    #[case] topics: Option<Topics>,
    #[case] content: Option<PhpArray>,
    #[case] expected_topics: &'static [&'static str],
    #[case] expected_data: &'static str,
) {
    let hub = mock_hub(move |update| {
        assert_eq!(update.topics(), expected_topics);
        assert_eq!(update.data(), expected_data);
        assert_eq!(update.id(), Some("id"));
        assert_eq!(update.r#type(), Some("type"));
        assert_eq!(update.retry(), Some(1));
        assert!(update.is_private());
        Ok("id".into())
    });
    let given = MercureOptions {
        topics,
        private: true,
        id: Some("id".into()),
        r#type: Some("type".into()),
        retry: Some(1),
        content,
    };
    send(hub, &chat_with("subject", options(given))).unwrap();
}

#[test]
fn testSendWithoutMercureOptions() {
    let hub = mock_hub(|update| {
        assert_eq!(update.topics(), ["https://symfony.com/notifier"]);
        assert_eq!(update.data(), DEFAULT_DATA);
        assert!(!update.is_private());
        Ok("id".into())
    });
    send(hub, &chat("subject")).unwrap();
}

#[test]
fn testSendSuccessfully() {
    const MESSAGE_ID: &str = "urn:uuid:a7045be0-a75d-4d40-8bd2-29fa4e5dd10b";
    let sent = send(mock_hub(|_| Ok(MESSAGE_ID.into())), &chat("subject")).unwrap();
    assert_eq!(sent.get_message_id().as_deref(), Some(MESSAGE_ID));
}

/// A topic that is an array: PHP throws a `\TypeError` in the hub.
#[test]
fn a_nested_topic_is_refused_when_a_message_is_sent() {
    let transport = dummy_transport("hubId", Some(nested_topics()));
    let error = transport.send(&chat("subject")).unwrap_err();
    assert!(error.is_a("TypeError"));
}
