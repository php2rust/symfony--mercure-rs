//! The tests, built as one binary: each upstream test file is a module;
//! the shared helpers are here.
//!
//! Upstream: none

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    non_snake_case,
    reason = "test code; a panic is a test failure"
)]

mod authorization_test;
mod debug;
mod event_subscriber;
mod franken_php_hub_test;
mod hub_registry_test;
mod hub_test;
mod jwt;
mod matcher_input_test;
mod messenger;
mod publisher_test;
mod support;
mod twig;
mod update_test;
