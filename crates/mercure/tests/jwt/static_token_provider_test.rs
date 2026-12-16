//! Port of tests/Jwt/StaticTokenProviderTest.php.
//!
//! Upstream: symfony/mercure tests/Jwt/StaticTokenProviderTest.php

use mercure::jwt::static_token_provider::StaticTokenProvider;
use mercure::jwt::token_provider_interface::TokenProviderInterface;

/// `StaticTokenProviderTest::JWT`.
pub const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJtZXJjdXJlLXRlc3QiLCJuYW1lIjoiS8OpdmluIER1bmdsYXMiLCJpYXQiOjE1MTYyMzkwMjJ9.n0KvJ31TCswaK7KuHiN22cLzpjC2UT2rhWqhIDprfmA";

#[test]
fn testGetToken() {
    let provider = StaticTokenProvider::new(JWT);
    assert_eq!(JWT, provider.get_jwt().unwrap());
}
