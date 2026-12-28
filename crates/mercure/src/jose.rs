//! A stand-in for the parts of web-token/jwt-library 4.3.1 that
//! `WebTokenFactory` uses.
//!
//! These are `JWK`, `JWKSet::createFromJson()` and
//! `selectKey()`, `JWKFactory::fromSecret()` and `fromKey()`,
//! `AlgorithmManager`, the signature algorithms (HMAC, ECDSA, RSA PKCS #1
//! v1.5 and PSS, `EdDSA`), `JWSBuilder` and the compact serializer. The
//! signatures come from `RustCrypto` crates, which do what `hash_hmac()`,
//! `openssl_sign()` and sodium do for web-token.
//!
//! Upstream: none

use std::cmp::Reverse;
use std::fmt;

use ed25519_dalek::Signer as _;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use php_json::{JSON_THROW_ON_ERROR, JSON_UNESCAPED_SLASHES, JSON_UNESCAPED_UNICODE};
use php2rs_compatibility_tools::value::{Key, PhpArray, Value, base64, json as php_json};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, pss};

use crate::exception::{Error, Kind};
use crate::keys::{PrivateKey, read_private_key};
use crate::lcobucci::{Hash, base64_url_encode, ecdsa_sign, hmac_bytes, rsa_sign};
use crate::matcher_input::string_of;

const INVALID_KEY: Kind = Kind::Foreign {
    class: "Jose\\Component\\Core\\Exception\\InvalidKeyException",
    parents: &[
        "Jose\\Component\\Core\\Exception\\InvalidArgumentException",
        "InvalidArgumentException",
        "LogicException",
    ],
};
const INVALID_KEY_SET: Kind = Kind::Foreign {
    class: "Jose\\Component\\Core\\Exception\\InvalidKeySetException",
    parents: &[
        "Jose\\Component\\Core\\Exception\\InvalidArgumentException",
        "InvalidArgumentException",
        "LogicException",
    ],
};
const UNSUPPORTED_CURVE: Kind = Kind::Foreign {
    class: "Jose\\Component\\Core\\Exception\\UnsupportedCurveException",
    parents: &[
        "Jose\\Component\\Core\\Exception\\InvalidArgumentException",
        "InvalidArgumentException",
        "LogicException",
    ],
};
const INVALID_ARGUMENT: Kind = Kind::Foreign {
    class: "InvalidArgumentException",
    parents: &["LogicException"],
};
const JSON_EXCEPTION: Kind = Kind::Foreign {
    class: "JsonException",
    parents: &[],
};
const RUNTIME: Kind = Kind::Foreign {
    class: "RuntimeException",
    parents: &[],
};

fn invalid_key(message: impl Into<String>) -> Error {
    Error::new(INVALID_KEY, message)
}

/// `Base64UrlSafe::encodeUnpadded()`.
fn b64(bytes: &[u8]) -> Value {
    base64_url_encode(bytes).into()
}

/// `Base64UrlSafe::decodeNoPadding()`.
fn unb64(text: &str) -> Option<Vec<u8>> {
    let standard = text.replace('-', "+").replace('_', "/");
    let padding = (4 - standard.len() % 4) % 4;
    base64::decode_strict(format!("{standard}{}", "=".repeat(padding)).as_bytes())
}

/// `JWK`: a key's parameters.
#[derive(Clone, PartialEq)]
pub struct Jwk {
    values: PhpArray,
}

impl fmt::Debug for Jwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // #[SensitiveParameter]
        f.debug_struct("Jwk").finish_non_exhaustive()
    }
}

impl Jwk {
    /// `new JWK($values)`: `kty` is mandatory.
    pub fn new(values: PhpArray) -> Result<Self, Error> {
        if values.get(&Key::from("kty")).is_none_or(Value::is_null) {
            return Err(invalid_key("The parameter \"kty\" is mandatory."));
        }
        Ok(Self { values })
    }

    /// `has($key)`.
    pub fn has(&self, key: &str) -> bool {
        self.values.contains_key(&Key::from(key))
    }

    /// `get($key)` (here `None` where PHP throws).
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.get(&Key::from(key))
    }

    fn get_string(&self, key: &str) -> Option<String> {
        match self.get(key) {
            Some(value @ Value::String(_)) => Some(string_of(value)),
            _ => None,
        }
    }

    /// `alg()`.
    pub fn alg(&self) -> Option<String> {
        self.get_string("alg")
    }

    /// `jsonSerialize()`.
    pub fn json_serialize(&self) -> PhpArray {
        self.values.clone()
    }

    fn decoded(&self, key: &str) -> Result<Vec<u8>, Error> {
        self.get_string(key)
            .and_then(|value| unb64(&value))
            .ok_or_else(|| invalid_key(format!("Invalid \"{key}\" parameter.")))
    }
}

/// `JWKFactory`.
#[derive(Debug, Clone, Copy, Default)]
pub struct JwkFactory;

impl JwkFactory {
    /// `fromSecret($secret)`.
    pub fn from_secret(secret: &[u8]) -> Jwk {
        let mut values = PhpArray::new();
        values.insert("kty", "oct".into());
        values.insert("k", b64(secret));
        Jwk { values }
    }

    /// `fromKey($key, $password)`: a PEM private key.
    pub fn from_key(pem: &str, password: Option<&str>) -> Result<Jwk, Error> {
        let key = read_private_key(pem, password).map_err(|error| {
            Error::new(
                INVALID_ARGUMENT,
                format!("Unable to load the key. {}", error.0),
            )
        })?;
        let mut values = PhpArray::new();
        match &key {
            PrivateKey::Rsa(rsa_key) => {
                values.insert("kty", "RSA".into());
                values.insert(
                    "n",
                    b64(&rsa_key.n().as_ref().to_be_bytes_trimmed_vartime()),
                );
                values.insert("e", b64(&rsa_key.e().to_be_bytes_trimmed_vartime()));
                values.insert("d", b64(&rsa_key.d().to_be_bytes_trimmed_vartime()));
                for (name, prime) in ["p", "q"].iter().zip(rsa_key.primes()) {
                    values.insert(*name, b64(&prime.as_ref().to_be_bytes_trimmed_vartime()));
                }
            }
            PrivateKey::P256(secret) => {
                let point = secret.public_key().to_sec1_point(false);
                ec_values(&mut values, "P-256", &secret.to_bytes(), point.as_bytes());
            }
            PrivateKey::P384(secret) => {
                let point = secret.public_key().to_sec1_point(false);
                ec_values(&mut values, "P-384", &secret.to_bytes(), point.as_bytes());
            }
            PrivateKey::P521(secret) => {
                let point = secret.public_key().to_sec1_point(false);
                ec_values(&mut values, "P-521", &secret.to_bytes(), point.as_bytes());
            }
            PrivateKey::Ed25519(signing) => {
                values.insert("kty", "OKP".into());
                values.insert("crv", "Ed25519".into());
                values.insert("d", b64(&signing.to_bytes()));
                values.insert("x", b64(signing.verifying_key().as_bytes()));
            }
        }
        Ok(Jwk { values })
    }
}

fn ec_values(values: &mut PhpArray, curve: &str, d: &[u8], point: &[u8]) {
    let coordinates = point.get(1..).unwrap_or_default();
    let (x, y) = coordinates.split_at(coordinates.len() / 2);
    values.insert("kty", "EC".into());
    values.insert("crv", curve.into());
    values.insert("d", b64(d));
    values.insert("x", b64(x));
    values.insert("y", b64(y));
}

/// A signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// `HS256`, `HS384`, `HS512`.
    Hmac(Hash),
    /// `ES256`, `ES384`, `ES512`.
    Ecdsa(Hash),
    /// `RS256`, `RS384`, `RS512`.
    RsaPkcs1(Hash),
    /// `PS256`, `PS384`, `PS512`.
    RsaPss(Hash),
    /// `EdDSA` (deprecated by web-token 4.3).
    EdDsa,
    /// `Ed25519`.
    Ed25519,
}

impl Algorithm {
    /// The algorithm of a name of `WebTokenFactory::SIGN_ALGORITHMS`.
    pub fn from_name(name: &str) -> Option<Self> {
        let hash = |suffix: &str| match suffix {
            "256" => Some(Hash::Sha256),
            "384" => Some(Hash::Sha384),
            "512" => Some(Hash::Sha512),
            _ => None,
        };
        match name {
            "EdDSA" => Some(Self::EdDsa),
            "Ed25519" => Some(Self::Ed25519),
            _ => {
                let (family, suffix) = name.split_at_checked(2)?;
                let hash = hash(suffix)?;
                match family {
                    "HS" => Some(Self::Hmac(hash)),
                    "ES" => Some(Self::Ecdsa(hash)),
                    "RS" => Some(Self::RsaPkcs1(hash)),
                    "PS" => Some(Self::RsaPss(hash)),
                    _ => None,
                }
            }
        }
    }

    /// `name()`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hmac(Hash::Sha256) => "HS256",
            Self::Hmac(Hash::Sha384) => "HS384",
            Self::Hmac(Hash::Sha512) => "HS512",
            Self::Ecdsa(Hash::Sha256) => "ES256",
            Self::Ecdsa(Hash::Sha384) => "ES384",
            Self::Ecdsa(Hash::Sha512) => "ES512",
            Self::RsaPkcs1(Hash::Sha256) => "RS256",
            Self::RsaPkcs1(Hash::Sha384) => "RS384",
            Self::RsaPkcs1(Hash::Sha512) => "RS512",
            Self::RsaPss(Hash::Sha256) => "PS256",
            Self::RsaPss(Hash::Sha384) => "PS384",
            Self::RsaPss(Hash::Sha512) => "PS512",
            Self::EdDsa => "EdDSA",
            Self::Ed25519 => "Ed25519",
        }
    }

    /// `$algorithm instanceof MacAlgorithm`.
    pub const fn is_mac(self) -> bool {
        matches!(self, Self::Hmac(_))
    }

    /// `allowedKeyTypes()`.
    pub const fn allowed_key_types(self) -> &'static [&'static str] {
        match self {
            Self::Hmac(_) => &["oct"],
            Self::Ecdsa(_) => &["EC"],
            Self::RsaPkcs1(_) | Self::RsaPss(_) => &["RSA"],
            Self::EdDsa | Self::Ed25519 => &["OKP"],
        }
    }

    fn check_key_type(self, key: &Jwk) -> Result<(), Error> {
        let kty = key.get_string("kty").unwrap_or_default();
        if self.allowed_key_types().contains(&kty.as_str()) {
            Ok(())
        } else {
            Err(invalid_key("Wrong key type."))
        }
    }

    /// `hash()` of a MAC algorithm, `sign()` of the others.
    pub fn sign(self, key: &Jwk, input: &[u8]) -> Result<Vec<u8>, Error> {
        self.check_key_type(key)?;
        match self {
            Self::Hmac(hash) => {
                if !key.has("k") {
                    return Err(invalid_key("The key parameter \"k\" is missing."));
                }
                let k = key
                    .get_string("k")
                    .ok_or_else(|| invalid_key("The key parameter \"k\" is invalid."))?;
                let k = unb64(&k).unwrap_or_default();
                let minimum = match hash {
                    Hash::Sha256 => 32,
                    Hash::Sha384 => 48,
                    Hash::Sha512 => 64,
                };
                if k.len() < minimum {
                    return Err(invalid_key("Invalid key length."));
                }
                Ok(hmac_bytes(hash, input, &k))
            }
            Self::RsaPkcs1(hash) | Self::RsaPss(hash) => {
                for parameter in ["n", "e"] {
                    if !key.has(parameter) {
                        return Err(invalid_key(format!(
                            "The key parameter \"{parameter}\" is missing."
                        )));
                    }
                }
                if !key.has("d") {
                    return Err(invalid_key("The key is not a private key."));
                }
                let private = rsa_key(key)?;
                if matches!(self, Self::RsaPss(_)) {
                    rsa_pss_sign(hash, &private, input)
                } else {
                    rsa_sign(hash, &private, input)
                        .map_err(|_| Error::new(RUNTIME, "Unable to sign"))
                }
            }
            Self::Ecdsa(_) => {
                for parameter in ["x", "y", "crv"] {
                    if !key.has(parameter) {
                        return Err(invalid_key(format!(
                            "The key parameter \"{parameter}\" is missing."
                        )));
                    }
                }
                if !key.has("d") {
                    return Err(invalid_key("The EC key is not private"));
                }
                let d = key.decoded("d")?;
                let private = match key.get_string("crv").as_deref() {
                    Some("P-256") => p256::SecretKey::from_slice(&d).map(PrivateKey::P256),
                    Some("P-384") => p384::SecretKey::from_slice(&d).map(PrivateKey::P384),
                    Some("P-521") => p521::SecretKey::from_slice(&d).map(PrivateKey::P521),
                    _ => return Err(Error::new(UNSUPPORTED_CURVE, "Unsupported curve")),
                }
                .map_err(|_| invalid_key("Invalid \"d\" parameter."))?;
                ecdsa_sign(&private, input)
            }
            Self::EdDsa | Self::Ed25519 => {
                if !key.has("crv") {
                    return Err(invalid_key("The key parameter \"crv\" is missing."));
                }
                if key.get_string("crv").as_deref() != Some("Ed25519") {
                    return Err(if self == Self::EdDsa {
                        Error::new(UNSUPPORTED_CURVE, "Unsupported curve.")
                    } else {
                        invalid_key(format!(
                            "The algorithm \"{}\" only accepts keys on the \"Ed25519\" curve.",
                            self.name()
                        ))
                    });
                }
                if !key.has("d") {
                    return Err(invalid_key("The OKP key is not private"));
                }
                if key.get_string("d").is_none_or(|d| d.is_empty()) {
                    return Err(invalid_key("Invalid \"d\" parameter."));
                }
                if self == Self::EdDsa {
                    symfony_deprecation_contracts::trigger_deprecation(
                        b"web-token/jwt-framework",
                        b"4.3.0",
                        b"Signing with the \"EdDSA\" algorithm is deprecated. Use the fully-specified \"Ed25519\" algorithm (Jose\\Component\\Signature\\Algorithm\\Ed25519) instead: the key is unchanged, only the \"alg\" value differs.",
                    );
                }
                let seed: [u8; 32] = key
                    .decoded("d")?
                    .try_into()
                    .map_err(|_| Error::new(RUNTIME, "Unable to sign the input."))?;
                Ok(ed25519_dalek::SigningKey::from_bytes(&seed)
                    .sign(input)
                    .to_bytes()
                    .to_vec())
            }
        }
    }
}

fn big(key: &Jwk, name: &str) -> Result<BoxedUint, Error> {
    Ok(BoxedUint::from_be_slice_vartime(&key.decoded(name)?))
}

fn rsa_key(key: &Jwk) -> Result<rsa::PrivateKey, Error> {
    let mut primes = Vec::new();
    for name in ["p", "q"] {
        if key.has(name) {
            primes.push(big(key, name)?);
        }
    }
    rsa::PrivateKey::from_components(big(key, "n")?, big(key, "e")?, big(key, "d")?, primes)
        .map_err(|error| invalid_key(format!("Invalid RSA key: {error}")))
}

fn rsa_pss_sign(hash: Hash, key: &rsa::PrivateKey, input: &[u8]) -> Result<Vec<u8>, Error> {
    use rsa::signature::{SignatureEncoding as _, Signer as _};
    use sha2::{Sha256, Sha384, Sha512};
    let signature = match hash {
        Hash::Sha256 => pss::SigningKey::<Sha256>::new(key.clone())
            .try_sign(input)
            .map(|signature| signature.to_vec()),
        Hash::Sha384 => pss::SigningKey::<Sha384>::new(key.clone())
            .try_sign(input)
            .map(|signature| signature.to_vec()),
        Hash::Sha512 => pss::SigningKey::<Sha512>::new(key.clone())
            .try_sign(input)
            .map(|signature| signature.to_vec()),
    };
    signature.map_err(|_| Error::new(RUNTIME, "Unable to sign"))
}

/// `AlgorithmManager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmManager {
    algorithms: Vec<Algorithm>,
}

impl AlgorithmManager {
    /// `new AlgorithmManager($algorithms)`.
    pub const fn new(algorithms: Vec<Algorithm>) -> Self {
        Self { algorithms }
    }

    /// `has($algorithm)`.
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// `list()`.
    pub fn list(&self) -> Vec<&'static str> {
        self.algorithms
            .iter()
            .map(|algorithm| algorithm.name())
            .collect()
    }

    /// `get($algorithm)`.
    pub fn get(&self, name: &str) -> Option<Algorithm> {
        // keyed by name: a later algorithm of the same name replaces one
        self.algorithms
            .iter()
            .rev()
            .find(|algorithm| algorithm.name() == name)
            .copied()
    }
}

/// `JWSBuilder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwsBuilder {
    manager: AlgorithmManager,
}

impl JwsBuilder {
    /// `new JWSBuilder($algorithmManager)`.
    pub const fn new(manager: AlgorithmManager) -> Self {
        Self { manager }
    }

    /// `getSignatureAlgorithmManager()`.
    pub const fn signature_algorithm_manager(&self) -> &AlgorithmManager {
        &self.manager
    }

    /// `withPayload($payload)->addSignature($key, $protectedHeader)->build()`,
    /// serialized with `CompactSerializer::serialize($jws, 0)`.
    pub fn build_compact(
        &self,
        payload: &str,
        key: &Jwk,
        protected_header: &PhpArray,
    ) -> Result<String, Error> {
        // KeyChecker::checkKeyUsage($key, 'signature')
        if key.has("use") && key.get_string("use").as_deref() != Some("sig") {
            return Err(invalid_key(
                "Key cannot be used to sign or verify a signature.",
            ));
        }
        if key.has("key_ops") {
            let signs = match key.get("key_ops") {
                Some(Value::Array(ops)) => ops
                    .iter()
                    .any(|(_, op)| matches!(op, Value::String(s) if s.as_bytes() == b"sign")),
                _ => {
                    return Err(invalid_key(
                        "Invalid key parameter \"key_ops\". Should be a list of key operations",
                    ));
                }
            };
            if !signs {
                return Err(invalid_key("Key cannot be used to sign"));
            }
        }
        let alg = match protected_header.get(&Key::from("alg")) {
            Some(alg @ Value::String(_)) => string_of(alg),
            _ => {
                return Err(Error::new(
                    Kind::Foreign {
                        class: "Jose\\Component\\Core\\Exception\\InvalidHeaderParameterException",
                        parents: &["InvalidArgumentException", "LogicException"],
                    },
                    "No \"alg\" parameter set in the header.",
                ));
            }
        };
        if let Some(key_alg) = key.alg()
            && key_alg != alg
        {
            return Err(invalid_key(format!(
                "The algorithm \"{alg}\" is not allowed with this key."
            )));
        }
        let algorithm = self.manager.get(&alg).ok_or_else(|| {
            Error::new(
                INVALID_ARGUMENT,
                format!("The algorithm \"{alg}\" is not supported."),
            )
        })?;
        let header_json = php_json::encode(
            &protected_header.clone().into(),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
            512,
        )
        .ok()
        .and_then(|encoded| encoded.json)
        .ok_or_else(|| Error::new(INVALID_ARGUMENT, "Invalid content."))?;
        let encoded_header = base64_url_encode(header_json.as_bytes());
        let encoded_payload = base64_url_encode(payload.as_bytes());
        let input = format!("{encoded_header}.{encoded_payload}");
        let signature = algorithm.sign(key, input.as_bytes())?;
        Ok(format!("{input}.{}", base64_url_encode(&signature)))
    }
}

/// `JWKSet`.
#[derive(Debug, Clone, PartialEq)]
pub struct JwkSet {
    keys: Vec<Jwk>,
}

impl JwkSet {
    /// `JWKSet::createFromJson($json)`.
    pub fn create_from_json(json: &[u8]) -> Result<Self, Error> {
        let data = php_json::decode_assoc(json, 512, false)
            .map_err(|error| Error::new(JSON_EXCEPTION, error.message()))?;
        let Value::Array(data) = data else {
            return Err(Error::new(INVALID_KEY_SET, "Invalid argument."));
        };
        let Some(Value::Array(keys)) = data.get(&Key::from("keys")) else {
            return Err(Error::new(INVALID_KEY_SET, "Invalid data."));
        };
        let keys = keys
            .iter()
            .map(|(_, key)| match key {
                Value::Array(values) => Jwk::new(values.clone()),
                _ => Err(invalid_key("The parameter \"kty\" is mandatory.")),
            })
            .collect::<Result<Vec<Jwk>, Error>>()?;
        Ok(Self { keys })
    }

    /// `selectKey($type, $algorithm, $restrictions)`: the best key for a
    /// usage (`sig`), an algorithm and parameter values.
    pub fn select_key(
        &self,
        r#type: &str,
        algorithm: Option<Algorithm>,
        restrictions: &[(&str, &str)],
    ) -> Option<Jwk> {
        let mut result: Vec<(&Jwk, i32)> = Vec::new();
        for key in &self.keys {
            let mut ind = 0;
            if let Some(r#use) = key.get_string("use") {
                if r#use != r#type {
                    continue;
                }
                ind += 1;
            }
            if let Some(algorithm) = algorithm {
                let kty = key.get_string("kty").unwrap_or_default();
                if !algorithm.allowed_key_types().contains(&kty.as_str()) {
                    continue;
                }
                match key.alg() {
                    Some(alg) if alg == algorithm.name() => ind += 2,
                    Some(_) => continue,
                    None => ind += 1,
                }
            }
            if restrictions
                .iter()
                .any(|(name, value)| key.get_string(name).as_deref() != Some(*value))
            {
                continue;
            }
            result.push((key, ind));
        }
        // usort() by descending index, stable for equal ones
        result.sort_by_key(|entry| Reverse(entry.1));
        result.first().map(|(key, _)| (*key).clone())
    }
}
