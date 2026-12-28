//! A stand-in for the parts of lcobucci/jwt 5.7.0 that `LcobucciFactory`
//! uses.
//!
//! These are `Configuration::forSymmetricSigner()`, `Key\InMemory`, the token
//! `Builder` with the default claim formatters (`UnifyAudience`,
//! `MicrosecondBasedDateConversion`) and `JoseEncoder`, and the HMAC,
//! ECDSA and RSA signers. The signatures come from `RustCrypto` crates,
//! which do what `hash_hmac()` and `openssl_sign()` do for lcobucci/jwt.
//!
//! Upstream: none

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa as ecdsa256;
use p384::ecdsa as ecdsa384;
use p521::ecdsa as ecdsa521;
use php_json::{JSON_THROW_ON_ERROR, JSON_UNESCAPED_SLASHES, JSON_UNESCAPED_UNICODE};
use php2rs_compatibility_tools::value::datetime::DateTimeImmutable;
use php2rs_compatibility_tools::value::{
    Key as ArrayKey, PhpArray, Value, base64, json as php_json,
};
use rsa::pkcs1v15;
use sha2::{Sha256, Sha384, Sha512};

use crate::exception::{Error, Kind};
use crate::keys::{KeyType, PrivateKey, read_private_key};
use crate::matcher_input::string_of;

const INVALID_KEY_PROVIDED: Kind = Kind::Foreign {
    class: "Lcobucci\\JWT\\Signer\\InvalidKeyProvided",
    parents: &[
        "InvalidArgumentException",
        "LogicException",
        "Lcobucci\\JWT\\Exception",
    ],
};
const REGISTERED_CLAIM_GIVEN: Kind = Kind::Foreign {
    class: "Lcobucci\\JWT\\Token\\RegisteredClaimGiven",
    parents: &[
        "InvalidArgumentException",
        "LogicException",
        "Lcobucci\\JWT\\Exception",
    ],
};
const CANNOT_ENCODE_CONTENT: Kind = Kind::Foreign {
    class: "Lcobucci\\JWT\\Encoding\\CannotEncodeContent",
    parents: &["RuntimeException", "Lcobucci\\JWT\\Exception"],
};
const CANNOT_SIGN_PAYLOAD: Kind = Kind::Foreign {
    class: "Lcobucci\\JWT\\Signer\\CannotSignPayload",
    parents: &[
        "InvalidArgumentException",
        "LogicException",
        "Lcobucci\\JWT\\Exception",
    ],
};
/// PHP's `\TypeError`.
pub const TYPE_ERROR: Kind = Kind::Foreign {
    class: "TypeError",
    parents: &["Error"],
};

/// `RegisteredClaims::ALL`.
pub const REGISTERED_CLAIMS: [&str; 7] = ["aud", "exp", "jti", "iat", "iss", "nbf", "sub"];
/// `RegisteredClaims::DATE_CLAIMS`.
const DATE_CLAIMS: [&str; 3] = ["iat", "nbf", "exp"];

/// `Key\InMemory`.
#[derive(Clone)]
pub struct InMemory {
    contents: String,
    passphrase: String,
}

impl fmt::Debug for InMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // #[SensitiveParameter]
        f.debug_struct("InMemory").finish_non_exhaustive()
    }
}

impl InMemory {
    /// `InMemory::plainText($contents, $passphrase)`.
    pub fn plain_text(contents: &str, passphrase: &str) -> Result<Self, Error> {
        if contents.is_empty() {
            return Err(Error::new(INVALID_KEY_PROVIDED, "Key cannot be empty"));
        }
        Ok(Self {
            contents: contents.to_owned(),
            passphrase: passphrase.to_owned(),
        })
    }
}

/// The hash of a signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Hash {
    const fn bits(self) -> u32 {
        match self {
            Self::Sha256 => 256,
            Self::Sha384 => 384,
            Self::Sha512 => 512,
        }
    }
}

/// A `Signer`: `Hmac\Sha*`, `Ecdsa\Sha*` or `Rsa\Sha*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// `Signer\Hmac\Sha*`.
    Hmac(Hash),
    /// `Signer\Ecdsa\Sha*`.
    Ecdsa(Hash),
    /// `Signer\Rsa\Sha*`.
    Rsa(Hash),
}

impl Signer {
    /// `algorithmId()`.
    pub const fn algorithm_id(self) -> &'static str {
        match self {
            Self::Hmac(Hash::Sha256) => "HS256",
            Self::Hmac(Hash::Sha384) => "HS384",
            Self::Hmac(Hash::Sha512) => "HS512",
            Self::Ecdsa(Hash::Sha256) => "ES256",
            Self::Ecdsa(Hash::Sha384) => "ES384",
            Self::Ecdsa(Hash::Sha512) => "ES512",
            Self::Rsa(Hash::Sha256) => "RS256",
            Self::Rsa(Hash::Sha384) => "RS384",
            Self::Rsa(Hash::Sha512) => "RS512",
        }
    }

    /// `sign($payload, $key)`.
    pub fn sign(self, payload: &[u8], key: &InMemory) -> Result<Vec<u8>, Error> {
        match self {
            Self::Hmac(hash) => hmac_sign(hash, payload, key.contents.as_bytes()),
            Self::Ecdsa(hash) => {
                let private = private_key(key)?;
                if private.key_type() != KeyType::Ec {
                    return Err(incompatible_key_type("EC", &private));
                }
                let expected = match hash {
                    Hash::Sha256 => 256,
                    Hash::Sha384 => 384,
                    Hash::Sha512 => 521,
                };
                if private.bits() != expected {
                    return Err(Error::new(
                        INVALID_KEY_PROVIDED,
                        format!(
                            "The length of the provided key is different than {expected} bits, {} bits provided",
                            private.bits()
                        ),
                    ));
                }
                ecdsa_sign(&private, payload)
            }
            Self::Rsa(hash) => {
                let private = private_key(key)?;
                let PrivateKey::Rsa(rsa_key) = &private else {
                    return Err(incompatible_key_type("RSA", &private));
                };
                if private.bits() < 2048 {
                    return Err(too_short(2048, private.bits()));
                }
                rsa_sign(hash, rsa_key, payload)
            }
        }
    }
}

fn too_short(expected: u32, actual: u32) -> Error {
    Error::new(
        INVALID_KEY_PROVIDED,
        format!("Key provided is shorter than {expected} bits, only {actual} bits provided"),
    )
}

fn incompatible_key_type(expected: &str, key: &PrivateKey) -> Error {
    let actual = match key.key_type() {
        KeyType::Rsa => "RSA",
        KeyType::Ec => "EC",
        KeyType::Ed25519 => "",
    };
    Error::new(
        INVALID_KEY_PROVIDED,
        format!("The type of the provided key is not \"{expected}\", \"{actual}\" provided"),
    )
}

/// `openssl_pkey_get_private($pem, $passphrase)`; OpenSSL's own error
/// strings are not reproduced (one line names the reason instead).
fn private_key(key: &InMemory) -> Result<PrivateKey, Error> {
    let passphrase = (!key.passphrase.is_empty()).then_some(key.passphrase.as_str());
    read_private_key(&key.contents, passphrase).map_err(|error| {
        Error::new(
            INVALID_KEY_PROVIDED,
            format!(
                "It was not possible to parse your key, reason:\n* {}",
                error.0
            ),
        )
    })
}

/// `hash_hmac()` behind lcobucci's minimum key length.
fn hmac_sign(hash: Hash, payload: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    let actual = u32::try_from(key.len().saturating_mul(8)).unwrap_or(u32::MAX);
    if actual < hash.bits() {
        return Err(too_short(hash.bits(), actual));
    }
    Ok(hmac_bytes(hash, payload, key))
}

/// `hash_hmac($algorithm, $payload, $key, true)`.
pub fn hmac_bytes(hash: Hash, payload: &[u8], key: &[u8]) -> Vec<u8> {
    macro_rules! mac {
        ($digest:ty) => {{
            // HMAC takes keys of any length.
            match <Hmac<$digest> as KeyInit>::new_from_slice(key) {
                Ok(mut mac) => {
                    mac.update(payload);
                    mac.finalize().into_bytes().to_vec()
                }
                Err(_) => Vec::new(),
            }
        }};
    }
    match hash {
        Hash::Sha256 => mac!(Sha256),
        Hash::Sha384 => mac!(Sha384),
        Hash::Sha512 => mac!(Sha512),
    }
}

/// `openssl_sign()` with an EC key, as the fixed-length `r || s` that
/// `MultibyteStringConverter::fromAsn1()` gives. The digest is the one
/// of the key's curve, the one lcobucci's length check allows.
pub fn ecdsa_sign(key: &PrivateKey, payload: &[u8]) -> Result<Vec<u8>, Error> {
    use ecdsa::signature::Signer as _;
    let signature = match key {
        PrivateKey::P256(secret) => {
            let signature: ecdsa256::Signature = ecdsa256::SigningKey::from(secret).sign(payload);
            signature.to_bytes().to_vec()
        }
        PrivateKey::P384(secret) => {
            let signature: ecdsa384::Signature = ecdsa384::SigningKey::from(secret).sign(payload);
            signature.to_bytes().to_vec()
        }
        PrivateKey::P521(secret) => {
            let signing = ecdsa521::SigningKey::from_bytes(&secret.to_bytes())
                .map_err(|error| cannot_sign(&error.to_string()))?;
            let signature: ecdsa521::Signature = signing.sign(payload);
            signature.to_bytes().to_vec()
        }
        PrivateKey::Rsa(_) | PrivateKey::Ed25519(_) => {
            return Err(cannot_sign("not an EC key"));
        }
    };
    Ok(signature)
}

/// `openssl_sign()` with an RSA key (PKCS #1 v1.5).
pub fn rsa_sign(hash: Hash, key: &rsa::PrivateKey, payload: &[u8]) -> Result<Vec<u8>, Error> {
    use rsa::signature::{SignatureEncoding as _, Signer as _};
    let signature = match hash {
        Hash::Sha256 => pkcs1v15::SigningKey::<Sha256>::new(key.clone())
            .try_sign(payload)
            .map(|signature| signature.to_vec()),
        Hash::Sha384 => pkcs1v15::SigningKey::<Sha384>::new(key.clone())
            .try_sign(payload)
            .map(|signature| signature.to_vec()),
        Hash::Sha512 => pkcs1v15::SigningKey::<Sha512>::new(key.clone())
            .try_sign(payload)
            .map(|signature| signature.to_vec()),
    };
    signature.map_err(|error| cannot_sign(&error.to_string()))
}

fn cannot_sign(reason: &str) -> Error {
    Error::new(
        CANNOT_SIGN_PAYLOAD,
        format!("There was an error while creating the signature:\n* {reason}"),
    )
}

/// `Configuration::forSymmetricSigner($signer, $key)`.
#[derive(Debug, Clone)]
pub struct Configuration {
    signer: Signer,
    signing_key: InMemory,
}

impl Configuration {
    /// `Configuration::forSymmetricSigner()`.
    pub const fn for_symmetric_signer(signer: Signer, key: InMemory) -> Self {
        Self {
            signer,
            signing_key: key,
        }
    }

    /// `builder()`.
    #[expect(
        clippy::unused_self,
        reason = "upstream's builder() is a method of the configuration"
    )]
    pub fn builder(&self) -> Builder {
        Builder::new()
    }

    /// `signer()`.
    pub const fn signer(&self) -> Signer {
        self.signer
    }

    /// `signingKey()`.
    pub const fn signing_key(&self) -> &InMemory {
        &self.signing_key
    }
}

/// `Token\Builder` with `JoseEncoder` and `ChainedFormatter::default()`.
#[derive(Debug, Clone)]
pub struct Builder {
    headers: PhpArray,
    claims: PhpArray,
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

impl Builder {
    /// A builder with the `typ` and `alg` headers.
    pub fn new() -> Self {
        let mut headers = PhpArray::new();
        headers.insert("typ", "JWT".into());
        headers.insert("alg", Value::Null);
        Self {
            headers,
            claims: PhpArray::new(),
        }
    }

    /// `permittedFor(...$audiences)`: appends the audiences not set yet.
    #[must_use]
    pub fn permitted_for(&self, audiences: &[String]) -> Self {
        let mut configured: Vec<Value> = match self.claims.get(&ArrayKey::from("aud")) {
            Some(Value::Array(configured)) => {
                configured.iter().map(|(_, value)| value.clone()).collect()
            }
            _ => Vec::new(),
        };
        let known: Vec<String> = configured.iter().map(string_of).collect();
        // array_diff() keeps duplicates of the arguments that are new.
        configured.extend(
            audiences
                .iter()
                .filter(|audience| !known.contains(audience))
                .map(|audience| Value::from(audience.as_str())),
        );
        self.set_claim("aud", PhpArray::list(configured).into())
    }

    /// `expiresAt($expiration)`.
    #[must_use]
    pub fn expires_at(&self, expiration: DateTimeImmutable) -> Self {
        self.set_claim("exp", expiration.object())
    }

    /// `identifiedBy($id)`.
    #[must_use]
    pub fn identified_by(&self, id: &str) -> Self {
        self.set_claim("jti", id.into())
    }

    /// `issuedAt($issuedAt)`.
    #[must_use]
    pub fn issued_at(&self, issued_at: DateTimeImmutable) -> Self {
        self.set_claim("iat", issued_at.object())
    }

    /// `issuedBy($issuer)`.
    #[must_use]
    pub fn issued_by(&self, issuer: &str) -> Self {
        self.set_claim("iss", issuer.into())
    }

    /// `canOnlyBeUsedAfter($notBefore)`.
    #[must_use]
    pub fn can_only_be_used_after(&self, not_before: DateTimeImmutable) -> Self {
        self.set_claim("nbf", not_before.object())
    }

    /// `relatedTo($subject)`.
    #[must_use]
    pub fn related_to(&self, subject: &str) -> Self {
        self.set_claim("sub", subject.into())
    }

    /// `withHeader($name, $value)`.
    #[must_use]
    pub fn with_header(&self, name: &str, value: Value) -> Self {
        let mut new = self.clone();
        new.headers.insert(name, value);
        new
    }

    /// `withClaim($name, $value)`: not for the registered claims.
    pub fn with_claim(&self, name: &str, value: Value) -> Result<Self, Error> {
        if REGISTERED_CLAIMS.contains(&name) {
            return Err(Error::new(
                REGISTERED_CLAIM_GIVEN,
                format!(
                    "Builder#withClaim() is meant to be used for non-registered claims, check the documentation on how to set claim \"{name}\""
                ),
            ));
        }
        Ok(self.set_claim(name, value))
    }

    fn set_claim(&self, name: &str, value: Value) -> Self {
        let mut new = self.clone();
        new.claims.insert(name, value);
        new
    }

    /// `getToken($signer, $key)->toString()`.
    pub fn get_token(&self, signer: Signer, key: &InMemory) -> Result<String, Error> {
        let mut headers = self.headers.clone();
        headers.insert("alg", signer.algorithm_id().into());
        let encoded_headers = encode(&headers.into())?;
        let encoded_claims = encode(&format_claims(&self.claims).into())?;
        let signature = signer.sign(
            format!("{encoded_headers}.{encoded_claims}").as_bytes(),
            key,
        )?;
        Ok(format!(
            "{encoded_headers}.{encoded_claims}.{}",
            base64_url_encode(&signature)
        ))
    }
}

/// `ChainedFormatter::default()`: `UnifyAudience`, then
/// `MicrosecondBasedDateConversion`.
fn format_claims(claims: &PhpArray) -> PhpArray {
    let mut claims = claims.clone();
    if let Some(Value::Array(audience)) = claims.get(&ArrayKey::from("aud"))
        && audience.len() == 1
        && let Some((_, first)) = audience.first()
    {
        let first = first.clone();
        claims.insert("aud", first);
    }
    for claim in DATE_CLAIMS {
        let converted = match claims.get(&ArrayKey::from(claim)) {
            Some(Value::Object(date)) => date.downcast_ref::<DateTimeImmutable>().map(|date| {
                if date.microsecond() == 0 {
                    Value::Int(date.timestamp())
                } else {
                    Value::Float(date.format("U.u").parse::<f64>().unwrap_or_default())
                }
            }),
            _ => None,
        };
        if let Some(converted) = converted {
            claims.insert(claim, converted);
        }
    }
    claims
}

/// `JoseEncoder`: `jsonEncode()` then `base64UrlEncode()`.
fn encode(value: &Value) -> Result<String, Error> {
    let json = php_json::encode(
        value,
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
        512,
    )
    .ok()
    .and_then(|encoded| encoded.json)
    .ok_or_else(|| Error::new(CANNOT_ENCODE_CONTENT, "Error while encoding to JSON"))?;
    Ok(base64_url_encode(json.as_bytes()))
}

/// `sodium_bin2base64($data, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING)`.
pub fn base64_url_encode(data: &[u8]) -> String {
    base64::encode(data)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}
