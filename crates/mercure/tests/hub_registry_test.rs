//! Port of tests/HubRegistryTest.php.
//!
//! Upstream: symfony/mercure tests/HubRegistryTest.php

#![expect(clippy::disallowed_types, reason = "hubs are shared services")]

use std::sync::Arc;

use mercure::hub_interface::SharedHub;
use mercure::hub_registry::HubRegistry;
use mercure::mock_hub::{MockHub, MockHubOptions};

use crate::support::{INVALID_ARGUMENT, assert_error, static_provider};

fn hub(name: &'static str) -> SharedHub {
    Arc::new(MockHub::new(
        format!("{name}Url"),
        static_provider(&format!("{name}Token")),
        move |_| Ok(name.to_owned()),
        MockHubOptions::default(),
    ))
}

#[test]
fn testGetHubByName() {
    let foo_hub = hub("foo");
    let bar_hub = hub("bar");
    let registry = HubRegistry::new(
        foo_hub.clone(),
        vec![
            ("foo".to_owned(), foo_hub.clone()),
            ("bar".to_owned(), bar_hub),
        ],
    );

    assert!(Arc::ptr_eq(&foo_hub, &registry.hub(Some("foo")).unwrap()));
}

#[test]
fn testGetDefaultHub() {
    let foo_hub = hub("foo");
    let bar_hub = hub("bar");
    let registry = HubRegistry::new(
        foo_hub.clone(),
        vec![
            ("foo".to_owned(), foo_hub.clone()),
            ("bar".to_owned(), bar_hub),
        ],
    );

    assert!(Arc::ptr_eq(&foo_hub, &registry.hub(None).unwrap()));
}

#[test]
fn testGetMissingHubThrows() {
    let foo_hub = hub("foo");
    let registry = HubRegistry::new(foo_hub.clone(), vec![("foo".to_owned(), foo_hub)]);

    assert_error(registry.hub(Some("bar")), INVALID_ARGUMENT, "");
}

#[test]
fn testGetAllHubs() {
    let foo_hub = hub("foo");
    let bar_hub = hub("bar");
    let registry = HubRegistry::new(
        foo_hub.clone(),
        vec![
            ("foo".to_owned(), foo_hub.clone()),
            ("bar".to_owned(), bar_hub.clone()),
        ],
    );

    let all = registry.all();
    assert_eq!(2, all.len());
    assert_eq!("foo", all[0].0);
    assert!(Arc::ptr_eq(&foo_hub, &all[0].1));
    assert_eq!("bar", all[1].0);
    assert!(Arc::ptr_eq(&bar_hub, &all[1].1));
}
