//! The claims of the Mercure protocol 1.0's RFC 9068 access tokens, shared
//! by the token factories.
//!
//! Upstream: symfony/mercure src/Jwt/JwtClaims.php

use php2rs_compatibility_tools::value::datetime::{DateTimeImmutable, date_default_timezone_get};
use php2rs_compatibility_tools::value::{Key, PhpArray, Value, url};

use crate::exception::{Error, Kind, Result};
use crate::jwt::grant::{Grant, topic_list};
use crate::matcher_input;

const AUTHORIZATION_DETAIL_TYPE: &str = "https://mercure.rocks/authorization-detail";

/// PHP's `session.cookie_lifetime` ini default: `0`.
pub const SESSION_COOKIE_LIFETIME: i64 = 0;

/// `JwtClaims::resolveLifetime()`: `0` means `session.cookie_lifetime`, or
/// an hour when that is `0` too; `null` means no expiration.
pub const fn resolve_lifetime(jwt_lifetime: Option<i64>) -> Option<i64> {
    match jwt_lifetime {
        Some(0) => Some(if SESSION_COOKIE_LIFETIME == 0 {
            3600
        } else {
            SESSION_COOKIE_LIFETIME
        }),
        other => other,
    }
}

/// `JwtClaims::assertCreateArguments()`: the claims are indexed by name.
/// (A list of grants is typed here.)
pub fn assert_create_arguments(additional_claims: &PhpArray) -> Result<()> {
    for key in additional_claims.keys() {
        if let Key::Int(key) = key {
            return Err(Error::invalid_argument(format!(
                "\"$additionalClaims\" must be indexed by claim name, integer key {key} given. As of symfony/mercure 0.8, TokenFactoryInterface::create() takes ($grants, $additionalClaims) instead of the former ($subscribe, $publish, $additionalClaims)."
            )));
        }
    }
    Ok(())
}

/// `JwtClaims::buildAuthorizationDetails()`: the claims with the grants as
/// `authorization_details`, checked for the RFC 9068 registered claims,
/// with `iat`, `jti` and `exp` added when missing.
pub fn build_authorization_details(
    grants: &[Grant],
    additional_claims: &PhpArray,
    jwt_lifetime: Option<i64>,
) -> Result<PhpArray> {
    let mut claims = additional_claims.clone();
    let mut entries = PhpArray::new();
    for grant in grants {
        if grant.actions.is_empty() {
            return Err(Error::invalid_argument(
                "A grant must declare at least one action.",
            ));
        }
        let topics = to_topic_objects(&matcher_input::normalize(Some(&grant.topics))?);
        if topics.is_empty() {
            if !grant.payload.is_null() {
                return Err(Error::invalid_argument(
                    "A grant \"payload\" requires at least one topic.",
                ));
            }
            continue;
        }
        if !grant.payload.is_null()
            && !grant
                .actions
                .iter()
                .any(|action| action == Grant::ACTION_SUBSCRIBE)
        {
            return Err(Error::invalid_argument(
                "A grant \"payload\" is only meaningful when its \"actions\" include \"subscribe\"; the hub never surfaces one on a publish-only grant.",
            ));
        }
        let mut entry = PhpArray::new();
        entry.insert("type", AUTHORIZATION_DETAIL_TYPE.into());
        entry.insert("actions", topic_list(&grant.actions).into());
        entry.insert("topics", topics.into());
        if !grant.payload.is_null() {
            entry.insert("payload", grant.payload.clone());
        }
        let _ = entries.push(entry.into());
    }
    if !entries.is_empty() {
        claims.insert("authorization_details", entries.into());
    }
    for required in ["iss", "aud", "sub", "client_id"] {
        let missing = match claims.get(&Key::from(required)) {
            None | Some(Value::Null) => true,
            Some(Value::String(value)) => value.as_bytes().is_empty(),
            Some(Value::Array(value)) => value.is_empty(),
            Some(_) => false,
        };
        if missing {
            return Err(Error::invalid_argument(format!(
                "The \"{required}\" additional claim is required by RFC 9068 access tokens."
            )));
        }
    }
    if is_unset(&claims, "iat") {
        claims.insert("iat", now().object());
    }
    if is_unset(&claims, "jti") {
        claims.insert("jti", random_hex(16)?.into());
    }
    if let Some(lifetime) = jwt_lifetime
        && !claims.contains_key(&Key::from("exp"))
    {
        claims.insert("exp", in_seconds(lifetime).object());
    }
    Ok(claims)
}

/// Whether `$claims[$name] ??= ...` assigns: the claim is missing or null.
pub fn is_unset(claims: &PhpArray, name: &str) -> bool {
    claims.get(&Key::from(name)).is_none_or(Value::is_null)
}

/// `new \DateTimeImmutable()`.
pub fn now() -> DateTimeImmutable {
    DateTimeImmutable::now(date_default_timezone_get())
}

/// `new \DateTimeImmutable("+{$seconds} seconds")`.
pub fn in_seconds(seconds: i64) -> DateTimeImmutable {
    let now = now();
    DateTimeImmutable::from_timestamp(
        now.timestamp().saturating_add(seconds),
        now.microsecond(),
        now.timezone(),
    )
}

/// `bin2hex(random_bytes($length))`.
pub fn random_hex(length: usize) -> Result<String> {
    let mut bytes = vec![0; length];
    getrandom::fill(&mut bytes).map_err(|error| {
        Error::new(
            Kind::Foreign {
                class: "Random\\RandomException",
                parents: &["Exception"],
            },
            format!("Cannot gather sufficient random data ({error})"),
        )
    })?;
    Ok(String::from_utf8_lossy(&url::bin2hex(&bytes)).into_owned())
}

fn to_topic_objects(normalized: &PhpArray) -> PhpArray {
    let mut topics = PhpArray::new();
    for (matcher_type, patterns) in normalized.iter() {
        let patterns: Vec<Value> = match patterns {
            Value::Array(patterns) => patterns
                .iter()
                .map(|(_, pattern)| pattern.clone())
                .collect(),
            other => vec![other.clone()],
        };
        for pattern in patterns {
            let mut topic = PhpArray::new();
            topic.insert("match", pattern);
            if matcher_type.bytes().as_ref() != b"exact" {
                topic.insert("match_type", Value::from(matcher_type.clone()));
            }
            let _ = topics.push(topic.into());
        }
    }
    topics
}
