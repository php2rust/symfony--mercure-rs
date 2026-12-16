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

mod jwt;
mod matcher_input_test;
mod support;
mod update_test;
