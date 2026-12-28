//! Private keys in PEM, as OpenSSL reads them.
//!
//! This reads keys as `openssl_pkey_get_private()` does for
//! lcobucci/jwt and as web-token/jwt-library's `JWKFactory::fromKey()`
//! reads them: PKCS#8 (also encrypted), PKCS#1 RSA and SEC1 EC keys,
//! with OpenSSL's legacy `Proc-Type: 4,ENCRYPTED` encryption.
//!
//! Upstream: none

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit};
use md5::{Digest, Md5};
use php2rs_compatibility_tools::value::base64;
use pkcs8::{DecodePrivateKey, EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;

/// A private key.
#[derive(Debug, Clone)]
pub enum PrivateKey {
    /// An RSA key.
    Rsa(rsa::PrivateKey),
    /// A P-256 EC key.
    P256(p256::SecretKey),
    /// A P-384 EC key.
    P384(p384::SecretKey),
    /// A P-521 EC key.
    P521(p521::SecretKey),
    /// An Ed25519 key.
    Ed25519(ed25519_dalek::SigningKey),
}

/// OpenSSL's key types (`OPENSSL_KEYTYPE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// `OPENSSL_KEYTYPE_RSA`.
    Rsa,
    /// `OPENSSL_KEYTYPE_EC`.
    Ec,
    /// An Ed25519 key.
    Ed25519,
}

impl PrivateKey {
    /// `openssl_pkey_get_details()['type']`.
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::Rsa(_) => KeyType::Rsa,
            Self::P256(_) | Self::P384(_) | Self::P521(_) => KeyType::Ec,
            Self::Ed25519(_) => KeyType::Ed25519,
        }
    }

    /// `openssl_pkey_get_details()['bits']`.
    pub fn bits(&self) -> u32 {
        match self {
            Self::Rsa(key) => key.n().as_ref().bit_width(),
            Self::P256(_) => 256,
            Self::P384(_) => 384,
            Self::P521(_) => 521,
            Self::Ed25519(_) => 253,
        }
    }
}

/// Why a key could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

/// One PEM block: its label, its RFC 1421 headers and its contents.
struct Pem {
    label: String,
    headers: Vec<(String, String)>,
    der: Vec<u8>,
}

fn parse_pem(text: &str) -> Result<Pem, KeyError> {
    let mut lines = text.lines().map(str::trim);
    let label = lines
        .by_ref()
        .find_map(|line| {
            line.strip_prefix("-----BEGIN ")
                .and_then(|rest| rest.strip_suffix("-----"))
        })
        .ok_or_else(|| KeyError("no PEM start line".to_owned()))?
        .to_owned();
    let mut headers = Vec::new();
    let mut body = String::new();
    let end = format!("-----END {label}-----");
    let mut ended = false;
    for line in lines {
        if line == end {
            ended = true;
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && body.is_empty()
        {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
            continue;
        }
        body.push_str(line);
    }
    if !ended {
        return Err(KeyError("no PEM end line".to_owned()));
    }
    let der = base64::decode_strict(body.as_bytes())
        .ok_or_else(|| KeyError("bad base64 decode".to_owned()))?;
    Ok(Pem {
        label,
        headers,
        der,
    })
}

/// Reads a PEM private key, decrypted with `passphrase` when it is
/// encrypted.
pub fn read_private_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey, KeyError> {
    let pem = parse_pem(pem)?;
    let der = legacy_decrypt(&pem, passphrase)?;
    match pem.label.as_str() {
        "PRIVATE KEY" => from_pkcs8(&der),
        "ENCRYPTED PRIVATE KEY" => {
            let info = EncryptedPrivateKeyInfoRef::try_from(der.as_slice())
                .map_err(|error| KeyError(error.to_string()))?;
            let document = info
                .decrypt(passphrase.unwrap_or_default())
                .map_err(|error| KeyError(error.to_string()))?;
            from_pkcs8(document.as_bytes())
        }
        "RSA PRIVATE KEY" => rsa::PrivateKey::from_pkcs1_der(&der)
            .map(PrivateKey::Rsa)
            .map_err(|error| KeyError(error.to_string())),
        "EC PRIVATE KEY" => from_sec1(&der),
        other => Err(KeyError(format!("unsupported PEM label {other}"))),
    }
}

fn from_pkcs8(der: &[u8]) -> Result<PrivateKey, KeyError> {
    let info = PrivateKeyInfoRef::try_from(der).map_err(|error| KeyError(error.to_string()))?;
    let oid = info.algorithm.oid.to_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => rsa::PrivateKey::try_from(info)
            .map(PrivateKey::Rsa)
            .map_err(|error| KeyError(error.to_string())),
        "1.3.101.112" => ed25519_dalek::SigningKey::from_pkcs8_der(der)
            .map(PrivateKey::Ed25519)
            .map_err(|error| KeyError(error.to_string())),
        "1.2.840.10045.2.1" => p256::SecretKey::from_pkcs8_der(der)
            .map(PrivateKey::P256)
            .or_else(|_| p384::SecretKey::from_pkcs8_der(der).map(PrivateKey::P384))
            .or_else(|_| p521::SecretKey::from_pkcs8_der(der).map(PrivateKey::P521))
            .map_err(|error| KeyError(error.to_string())),
        other => Err(KeyError(format!("unsupported algorithm {other}"))),
    }
}

fn from_sec1(der: &[u8]) -> Result<PrivateKey, KeyError> {
    p256::SecretKey::from_sec1_der(der)
        .map(PrivateKey::P256)
        .or_else(|_| p384::SecretKey::from_sec1_der(der).map(PrivateKey::P384))
        .or_else(|_| p521::SecretKey::from_sec1_der(der).map(PrivateKey::P521))
        .map_err(|error| KeyError(error.to_string()))
}

/// OpenSSL's legacy PEM encryption: `DEK-Info: AES-<bits>-CBC,<iv>`, the
/// key derived with `EVP_BytesToKey()` (MD5, one round, the IV's first 8
/// bytes as salt).
fn legacy_decrypt(pem: &Pem, passphrase: Option<&str>) -> Result<Vec<u8>, KeyError> {
    let encrypted = pem
        .headers
        .iter()
        .any(|(name, value)| name == "Proc-Type" && value.ends_with("ENCRYPTED"));
    if !encrypted {
        return Ok(pem.der.clone());
    }
    let (cipher, iv) = pem
        .headers
        .iter()
        .find(|(name, _)| name == "DEK-Info")
        .and_then(|(_, value)| value.split_once(','))
        .ok_or_else(|| KeyError("no DEK-Info header".to_owned()))?;
    let iv = decode_hex(iv).ok_or_else(|| KeyError("bad iv".to_owned()))?;
    let key_length = match cipher {
        "AES-128-CBC" => 16,
        "AES-192-CBC" => 24,
        "AES-256-CBC" => 32,
        other => return Err(KeyError(format!("unsupported cipher {other}"))),
    };
    let salt = iv.get(..8).ok_or_else(|| KeyError("bad iv".to_owned()))?;
    let key = bytes_to_key(passphrase.unwrap_or_default().as_bytes(), salt, key_length);
    let mut buffer = pem.der.clone();
    let plain = match key_length {
        16 => decrypt::<aes::Aes128>(&key, &iv, &mut buffer),
        24 => decrypt::<aes::Aes192>(&key, &iv, &mut buffer),
        _ => decrypt::<aes::Aes256>(&key, &iv, &mut buffer),
    }?;
    Ok(plain)
}

fn decrypt<C>(key: &[u8], iv: &[u8], buffer: &mut [u8]) -> Result<Vec<u8>, KeyError>
where
    C: BlockCipherDecrypt + KeyInit,
    cbc::Decryptor<C>: KeyIvInit + BlockModeDecrypt,
{
    let decryptor = cbc::Decryptor::<C>::new_from_slices(key, iv)
        .map_err(|_| KeyError("bad decrypt".to_owned()))?;
    decryptor
        .decrypt_padded::<Pkcs7>(buffer)
        .map(<[u8]>::to_vec)
        .map_err(|_| KeyError("bad decrypt".to_owned()))
}

fn bytes_to_key(passphrase: &[u8], salt: &[u8], length: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    while key.len() < length {
        let mut hasher = Md5::new();
        hasher.update(&previous);
        hasher.update(passphrase);
        hasher.update(salt);
        previous = hasher.finalize().to_vec();
        key.extend_from_slice(&previous);
    }
    key.truncate(length);
    key
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}
