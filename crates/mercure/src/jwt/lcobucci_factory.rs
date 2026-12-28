//! Creates JWTs with lcobucci/jwt.
//!
//! Upstream: symfony/mercure src/Jwt/LcobucciFactory.php

use php2rs_compatibility_tools::value::datetime::DateTimeImmutable;
use php2rs_compatibility_tools::value::{Key, PhpArray, Value};

use crate::exception::{Error, Result};
use crate::jwt::grant::Grant;
use crate::jwt::jwt_claims;
use crate::jwt::token_factory_interface::TokenFactoryInterface;
use crate::lcobucci::{Builder, Configuration, Hash, InMemory, Signer, TYPE_ERROR};
use crate::matcher_input::{self, string_of};
use crate::protocol_version::ProtocolVersion;

/// `LcobucciFactory::SIGN_ALGORITHMS`.
pub const SIGN_ALGORITHMS: [(&str, Signer); 9] = [
    ("hmac.sha256", Signer::Hmac(Hash::Sha256)),
    ("hmac.sha384", Signer::Hmac(Hash::Sha384)),
    ("hmac.sha512", Signer::Hmac(Hash::Sha512)),
    ("ecdsa.sha256", Signer::Ecdsa(Hash::Sha256)),
    ("ecdsa.sha384", Signer::Ecdsa(Hash::Sha384)),
    ("ecdsa.sha512", Signer::Ecdsa(Hash::Sha512)),
    ("rsa.sha256", Signer::Rsa(Hash::Sha256)),
    ("rsa.sha384", Signer::Rsa(Hash::Sha384)),
    ("rsa.sha512", Signer::Rsa(Hash::Sha512)),
];

/// `LcobucciFactory`.
#[derive(Debug, Clone)]
pub struct LcobucciFactory {
    configurations: Configuration,
    jwt_lifetime: Option<i64>,
    protocol_version: ProtocolVersion,
}

impl LcobucciFactory {
    /// The class name.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Jwt\\LcobucciFactory";

    /// `new LcobucciFactory($secret, $algorithm, $jwtLifetime, $passphrase,
    /// $protocolVersion)`; PHP's defaults are `'hmac.sha256'`, `0`, `''`
    /// and [`ProtocolVersion::V1`].
    pub fn new(
        secret: &str,
        algorithm: &str,
        jwt_lifetime: Option<i64>,
        passphrase: &str,
        protocol_version: ProtocolVersion,
    ) -> Result<Self> {
        let Some((_, signer)) = SIGN_ALGORITHMS.iter().find(|(name, _)| *name == algorithm) else {
            let names: Vec<&str> = SIGN_ALGORITHMS.iter().map(|(name, _)| *name).collect();
            return Err(Error::for_invalid_algorithm(algorithm, &names));
        };
        let configurations =
            Configuration::for_symmetric_signer(*signer, InMemory::plain_text(secret, passphrase)?);
        Ok(Self {
            configurations,
            jwt_lifetime: jwt_claims::resolve_lifetime(jwt_lifetime),
            protocol_version,
        })
    }

    /// `new LcobucciFactory($secret)`: HMAC SHA-256, the default lifetime
    /// and the protocol 1.0.
    pub fn with_secret(secret: &str) -> Result<Self> {
        Self::new(secret, "hmac.sha256", Some(0), "", ProtocolVersion::V1)
    }

    fn create_legacy(&self, grants: &[Grant], additional_claims: &PhpArray) -> Result<String> {
        let mut claims = additional_claims.clone();
        if let Some(lifetime) = self.jwt_lifetime
            && !claims.contains_key(&Key::from("exp"))
        {
            claims.insert("exp", jwt_claims::in_seconds(lifetime).object());
        }
        let mut tokens = PhpArray::new();
        for grant in grants {
            if !grant.payload.is_null() {
                return Err(Error::invalid_argument(
                    "A grant \"payload\" is only meaningful under the Mercure protocol 1.0; this factory is configured for the legacy protocol.",
                ));
            }
            let topics = matcher_input::flatten_to_exact_or_fail(Some(&grant.topics))?;
            for action in &grant.actions {
                let mut merged: Vec<Value> = match tokens.get(&Key::from(action.as_str())) {
                    Some(Value::Array(existing)) => {
                        existing.iter().map(|(_, value)| value.clone()).collect()
                    }
                    _ => Vec::new(),
                };
                merged.extend(topics.iter().cloned());
                tokens.insert(action.as_str(), PhpArray::list(merged).into());
            }
        }
        // array_merge($tokens, $additionalClaims['mercure'] ?? [])
        if let Some(Value::Array(mercure)) = claims.get(&Key::from("mercure")) {
            for (key, value) in mercure.iter() {
                match key {
                    Key::Int(_) => {
                        let _ = tokens.push(value.clone());
                    }
                    Key::Str(_) => tokens.insert(key.clone(), value.clone()),
                }
            }
        }
        claims.insert("mercure", tokens.into());
        self.build_token(self.configurations.builder(), &claims, &[])
    }

    fn create_v1(&self, grants: &[Grant], additional_claims: &PhpArray) -> Result<String> {
        let claims =
            jwt_claims::build_authorization_details(grants, additional_claims, self.jwt_lifetime)?;
        self.build_token(
            self.configurations.builder(),
            &claims,
            &[("typ", Value::from("at+jwt"))],
        )
    }

    fn build_token(
        &self,
        builder: Builder,
        additional_claims: &PhpArray,
        headers: &[(&str, Value)],
    ) -> Result<String> {
        let mut builder = builder;
        for (name, value) in headers {
            builder = builder.with_header(name, value.clone());
        }
        for (name, value) in additional_claims.iter() {
            builder = apply_claim(&builder, &String::from_utf8_lossy(&name.bytes()), value)?;
        }
        builder.get_token(
            self.configurations.signer(),
            self.configurations.signing_key(),
        )
    }
}

/// `LcobucciFactory::applyClaim()`: the registered claims go through their
/// builder methods.
fn apply_claim(builder: &Builder, name: &str, value: &Value) -> Result<Builder> {
    Ok(match name {
        "aud" => {
            let audiences: Vec<Value> = match value {
                Value::Array(audiences) => audiences
                    .iter()
                    .map(|(_, audience)| audience.clone())
                    .collect(),
                Value::Null => Vec::new(),
                other => vec![other.clone()],
            };
            let audiences = audiences
                .iter()
                .enumerate()
                .map(|(position, audience)| match audience {
                    Value::String(_) => Ok(string_of(audience)),
                    other => Err(type_error(
                        "permittedFor",
                        position + 1,
                        "audiences",
                        "string",
                        other,
                    )),
                })
                .collect::<Result<Vec<String>>>()?;
            builder.permitted_for(&audiences)
        }
        "exp" if value.is_null() => builder.clone(),
        "exp" => builder.expires_at(date(value, "expiresAt", "expiration")?),
        "iat" => builder.issued_at(date(value, "issuedAt", "issuedAt")?),
        "nbf" => builder.can_only_be_used_after(date(value, "canOnlyBeUsedAfter", "notBefore")?),
        "iss" => builder.issued_by(&string(value, "issuedBy", "issuer")?),
        "sub" => builder.related_to(&string(value, "relatedTo", "subject")?),
        "jti" => builder.identified_by(&string(value, "identifiedBy", "id")?),
        _ => builder.with_claim(name, value.clone())?,
    })
}

fn date(value: &Value, method: &str, parameter: &str) -> Result<DateTimeImmutable> {
    match value {
        Value::Object(object) => object.downcast_ref::<DateTimeImmutable>().cloned(),
        _ => None,
    }
    .ok_or_else(|| type_error(method, 1, parameter, "DateTimeImmutable", value))
}

fn string(value: &Value, method: &str, parameter: &str) -> Result<String> {
    match value {
        Value::String(_) => Ok(string_of(value)),
        other => Err(type_error(method, 1, parameter, "string", other)),
    }
}

/// The `TypeError` of a builder method called with a value of the wrong
/// type (PHP adds where it was called from).
fn type_error(
    method: &str,
    position: usize,
    parameter: &str,
    expected: &str,
    given: &Value,
) -> Error {
    Error::new(
        TYPE_ERROR,
        format!(
            "Lcobucci\\JWT\\Token\\Builder::{method}(): Argument #{position} (${parameter}) must be of type {expected}, {} given",
            given.debug_type()
        ),
    )
}

impl TokenFactoryInterface for LcobucciFactory {
    fn create(&self, grants: &[Grant], additional_claims: &PhpArray) -> Result<String> {
        jwt_claims::assert_create_arguments(additional_claims)?;
        if self.protocol_version == ProtocolVersion::V1 {
            self.create_v1(grants, additional_claims)
        } else {
            self.create_legacy(grants, additional_claims)
        }
    }
}
