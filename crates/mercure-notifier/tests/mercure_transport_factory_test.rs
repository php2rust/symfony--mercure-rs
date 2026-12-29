//! Upstream: symfony/mercure-notifier Tests/MercureTransportFactoryTest.php

use std::sync::Arc;

use mercure::hub_interface::SharedHub;
use mercure::hub_registry::HubRegistry;
use mercure_notifier::MercureTransportFactory;
use rstest::{fixture, rstest};
use symfony_notifier::test::abstract_transport_factory_test_case as test_case;
use symfony_notifier::transport::Dsn;

use crate::dummy_hub::DummyHub;

fn factory_with(hub_ids: &[&str]) -> MercureTransportFactory {
    let hub: SharedHub = Arc::new(DummyHub);
    let hubs = hub_ids
        .iter()
        .map(|id| ((*id).to_owned(), Arc::clone(&hub)))
        .collect();
    MercureTransportFactory::new(HubRegistry::new(hub, hubs), None)
}

#[fixture]
fn factory() -> MercureTransportFactory {
    factory_with(&["hubId"])
}

#[rstest]
#[case::d0("mercure://hubId?topic=%2Ftopic%2F1", "mercure://hubId?topic=/topic/1")]
#[case::d1(
    "mercure://hubId?topic%5B0%5D=%2Ftopic%2F1&topic%5B1%5D=%2Ftopic%2F2",
    "mercure://hubId?topic[]=/topic/1&topic[]=/topic/2"
)]
#[case::d2(
    "mercure://hubId?topic=https%3A%2F%2Fsymfony.com%2Fnotifier",
    "mercure://hubId"
)]
fn testCreate(factory: MercureTransportFactory, #[case] expected: &str, #[case] dsn: &str) {
    test_case::create(&factory, expected, dsn);
}

#[rstest]
#[case::d0(true, "mercure://hubId?topic=topic")]
#[case::d1(false, "somethingElse://hubId?topic=topic")]
fn testSupports(factory: MercureTransportFactory, #[case] expected: bool, #[case] dsn: &str) {
    test_case::supports(&factory, expected, dsn);
}

#[rstest]
fn testUnsupportedSchemeException(factory: MercureTransportFactory) {
    test_case::unsupported_scheme_exception(&factory, "somethingElse://hubId?topic=topic", None);
}

#[test]
fn testNotFoundHubThrows() {
    let error = factory_with(&["hubId", "anotherHubId"])
        .create_mercure(&Dsn::new("mercure://wrongHubId").unwrap())
        .unwrap_err();

    assert!(error.is_a("Symfony\\Component\\Notifier\\Exception\\IncompleteDsnException"));
    assert_eq!(
        error.message(),
        "Hub \"wrongHubId\" not found. Did you mean one of: \"hubId\", \"anotherHubId\"?"
    );
}
