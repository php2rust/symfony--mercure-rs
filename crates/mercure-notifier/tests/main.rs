//! The tests, built as one binary: each upstream test file is a module.
//!
//! Upstream: none

#![allow(
    clippy::disallowed_types,
    clippy::expect_used,
    clippy::unwrap_used,
    non_snake_case,
    reason = "test code; a panic is a test failure, and hubs are shared services"
)]

mod dummy_hub;
mod mercure_options_test;
mod mercure_transport_factory_test;
mod mercure_transport_test;
