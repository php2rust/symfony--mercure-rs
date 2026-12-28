//! Creates JWTs with web-token/jwt-library.
//!
//! Upstream: symfony/mercure src/Jwt/WebTokenFactory.php

use php_json::JSON_THROW_ON_ERROR;
use php2rs_compatibility_tools::value::datetime::DateTimeImmutable;
use php2rs_compatibility_tools::value::{Key, PhpArray, Value, json as php_json};

use crate::exception::{Error, Kind, Result};
use crate::http::{self, SharedHttpClient};
use crate::jose::{Algorithm, AlgorithmManager, Jwk, JwkFactory, JwkSet, JwsBuilder};
use crate::jwt::grant::Grant;
use crate::jwt::jwt_claims;
use crate::jwt::token_factory_interface::TokenFactoryInterface;

/// `WebTokenFactory::SIGN_ALGORITHMS`.
pub const SIGN_ALGORITHMS: [&str; 14] = [
    "HS256", "HS384", "HS512", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256",
    "PS384", "PS512", "EdDSA", "Ed25519",
];

/// `WebTokenFactory`.
#[derive(Debug, Clone)]
pub struct WebTokenFactory {
    jws_builder: JwsBuilder,
    jwk: Jwk,
    algorithm: String,
    jwt_lifetime: Option<i64>,
}

impl WebTokenFactory {
    /// `new WebTokenFactory($jwsBuilder, $jwk, $algorithm, $jwtLifetime)`;
    /// PHP's defaults are `'HS256'` and `0`.
    pub fn new(
        jws_builder: JwsBuilder,
        jwk: Jwk,
        algorithm: &str,
        jwt_lifetime: Option<i64>,
    ) -> Result<Self> {
        let manager = jws_builder.signature_algorithm_manager();
        if !manager.has(algorithm) {
            return Err(Error::for_invalid_algorithm(algorithm, &manager.list()));
        }
        Ok(Self {
            jws_builder,
            jwk,
            algorithm: algorithm.to_owned(),
            jwt_lifetime: jwt_claims::resolve_lifetime(jwt_lifetime),
        })
    }

    /// `WebTokenFactory::fromSecret($secret, $algorithm, $jwtLifetime,
    /// $passphrase)`: a MAC algorithm's secret, or another's PEM private
    /// key.
    pub fn from_secret(
        secret: &str,
        algorithm: &str,
        jwt_lifetime: Option<i64>,
        passphrase: &str,
    ) -> Result<Self> {
        let algorithm_instance = resolve_algorithm(algorithm)?;
        let password = (!passphrase.is_empty()).then_some(passphrase);
        let jwk = if algorithm_instance.is_mac() {
            JwkFactory::from_secret(secret.as_bytes())
        } else {
            JwkFactory::from_key(secret, password)?
        };
        Self::new(
            create_jws_builder(algorithm_instance),
            jwk,
            algorithm,
            jwt_lifetime,
        )
    }

    /// `WebTokenFactory::fromJwksUri($jwksUri, $httpClient, $algorithm,
    /// $keyId, $jwtLifetime)`: the signing key of a JWK Set.
    pub fn from_jwks_uri(
        jwks_uri: &str,
        http_client: Option<SharedHttpClient>,
        algorithm: &str,
        key_id: Option<&str>,
        jwt_lifetime: Option<i64>,
    ) -> Result<Self> {
        let algorithm_instance = resolve_algorithm(algorithm)?;
        let client = match http_client {
            Some(client) => client,
            None => http::default_client()?,
        };
        let message = format!("Failed to fetch the JWK Set at \"{jwks_uri}\".");
        let content = client
            .request("GET", jwks_uri.as_bytes(), PhpArray::new())
            .and_then(|response| response.get_content(true))
            .map_err(|error| http::wrap(error, &message))?;
        let restrictions: Vec<(&str, &str)> =
            key_id.map(|key_id| ("kid", key_id)).into_iter().collect();
        let jwk = JwkSet::create_from_json(content.as_bytes())?
            .select_key("sig", Some(algorithm_instance), &restrictions)
            .ok_or_else(|| {
                Error::invalid_argument(format!(
                    "No signing key matching algorithm \"{algorithm}\"{} was found in the JWK Set at \"{jwks_uri}\".",
                    key_id.map_or_else(String::new, |key_id| format!(" and key ID \"{key_id}\""))
                ))
            })?;
        Self::new(
            create_jws_builder(algorithm_instance),
            jwk,
            algorithm,
            jwt_lifetime,
        )
    }
}

fn resolve_algorithm(algorithm: &str) -> Result<Algorithm> {
    if !SIGN_ALGORITHMS.contains(&algorithm) {
        return Err(Error::for_invalid_algorithm(algorithm, &SIGN_ALGORITHMS));
    }
    Algorithm::from_name(algorithm).ok_or_else(|| {
        Error::logic(format!(
            "The \"{algorithm}\" algorithm is not supported by the installed version of \"web-token/jwt-library\". Try running \"composer update web-token/jwt-library\"."
        ))
    })
}

fn create_jws_builder(algorithm: Algorithm) -> JwsBuilder {
    JwsBuilder::new(AlgorithmManager::new(vec![algorithm]))
}

impl TokenFactoryInterface for WebTokenFactory {
    fn create(&self, grants: &[Grant], additional_claims: &PhpArray) -> Result<String> {
        jwt_claims::assert_create_arguments(additional_claims)?;
        let mut claims =
            jwt_claims::build_authorization_details(grants, additional_claims, self.jwt_lifetime)?;
        for date_claim in ["exp", "iat", "nbf"] {
            let timestamp = match claims.get(&Key::from(date_claim)) {
                Some(Value::Object(date)) => date
                    .downcast_ref::<DateTimeImmutable>()
                    .map(DateTimeImmutable::timestamp),
                _ => None,
            };
            if let Some(timestamp) = timestamp {
                claims.insert(date_claim, Value::Int(timestamp));
            }
        }
        let payload = php_json::encode(&claims.into(), JSON_THROW_ON_ERROR, 512)
            .ok()
            .and_then(|encoded| encoded.json)
            .ok_or_else(|| {
                Error::new(
                    Kind::Foreign {
                        class: "JsonException",
                        parents: &[],
                    },
                    "Malformed UTF-8 characters, possibly incorrectly encoded",
                )
            })?;
        let mut header = PhpArray::new();
        header.insert("alg", self.algorithm.as_str().into());
        header.insert("typ", "at+jwt".into());
        self.jws_builder.build_compact(&payload, &self.jwk, &header)
    }
}
