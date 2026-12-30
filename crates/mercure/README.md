<a href="https://php2rust.io"><img src="https://raw.githubusercontent.com/php2rust/.github/main/php2rust.svg" alt="php2rust — PHP to Rust" width="360" height="88"></a>

[Website](https://php2rust.io) · [All projects](https://github.com/php2rust)

_php2rust is an independent project. It is not affiliated with, or endorsed by, the authors of the original PHP software._

# php2rs-rustfony-mercure

The crate `php2rs-rustfony-mercure` (library name `mercure`): a port of
[symfony/mercure](https://github.com/symfony/mercure) 0.10.0 (`b6d21860`),
the component that publishes updates to a [Mercure](https://mercure.rocks)
hub and builds the JWTs and cookies that authorize publishers and
subscribers. It runs on php2rust's Symfony (php2rust/symfony--symfony-rs).
This port is MIT; the upstream notices (MIT, Kévin Dunglas; lcobucci/jwt,
BSD-3-Clause; web-token/jwt-library, MIT) are in `LICENSE-UPSTREAM`.
Unofficial, not affiliated with or endorsed by the Symfony project, Kévin
Dunglas, Les-Tilleuls.coop, Luís Cobucci or Spomky-Labs.

Each PHP file ported adds a row here; nothing outside this table is
claimed. The per-test status is in `parity/symfony/mercure.tsv` (105 of
106 ported; `testEd25519RequiresWebToken43` is n/a: upstream skips it with
web-token/jwt-library 4.3).

| Contract | Source | Evidence |
|---|---|---|
| `Update`, `ProtocolVersion`, the exceptions | `src/Update.php`, `src/ProtocolVersion.php`, `src/Exception/*.php` | UpdateTest |
| `MatcherInput`: topic lists and matcher-type maps, grant shorthands | `src/MatcherInput.php` | MatcherInputTest (all) |
| `Grant`, `JwtClaims` (lifetime, RFC 9068 claims, `authorization_details`) | `src/Jwt/Grant.php`, `src/Jwt/JwtClaims.php` | JwtClaimsTest (all) |
| Token providers and factories: `StaticTokenProvider`, `StaticJwtProvider`, `CallableTokenProvider`, `FactoryTokenProvider`, `DefaultClaimsTokenFactory`, `LcobucciFactory` (HMAC, ECDSA, RSA; legacy and 1.0 claims; byte-exact JWTs), `WebTokenFactory` (HMAC, ECDSA, RSA, RSA-PSS, EdDSA, Ed25519; JWK Set from a URI) | `src/Jwt/*.php` | StaticTokenProviderTest, FactoryTokenProviderTest, DefaultClaimsTokenFactoryTest, LcobucciFactoryTest, WebTokenFactoryTest |
| `Hub`, `MockHub`, `FrankenPhpHub`, `HubRegistry`, `Publisher` (deprecated) | `src/Hub.php`, `src/MockHub.php`, `src/FrankenPhpHub.php`, `src/HubRegistry.php`, `src/Publisher.php`, `src/*Interface.php`, `src/Internal/QueryBuilder.php` | HubTest, HubRegistryTest, FrankenPhpHubTest, PublisherTest |
| `Authorization`: the subscriber cookie (domain, name, lifetime, one per hub and request) | `src/Authorization.php` | AuthorizationTest (all) |
| `Discovery`: the `mercure` link in `_links` | `src/Discovery.php` | Ported, no upstream tests |
| `SetCookieSubscriber` | `src/EventSubscriber/SetCookieSubscriber.php` | SetCookieSubscriberTest |
| `MercureExtension` and the `mercure()` Twig function | `src/Twig/MercureExtension.php` | MercureExtensionTest (all) |
| `TraceableHub`, `TraceablePublisher` | `src/Debug/*.php` | TraceablePublisherTest |
| `UpdateHandler` | `src/Messenger/UpdateHandler.php` | UpdateHandlerTest |

The JWT libraries are stand-ins in this crate, for what the factories use
of them: `lcobucci` (lcobucci/jwt 5.7.0: `Configuration`, `InMemory`, the
builder with its default claim formatters, the HMAC, ECDSA and RSA
signers), `jose` (web-token/jwt-library 4.3.1: `JWK`, `JWKSet`,
`JWKFactory`, `AlgorithmManager`, the signature algorithms, `JWSBuilder`
and the compact serializer) and `keys` (private keys in PEM, as OpenSSL
reads them). The signatures come from RustCrypto crates (`hmac`, `sha2`,
`rsa`, `p256`, `p384`, `p521`, `ed25519-dalek`).

Differences from PHP:

- `session.cookie_lifetime` is PHP's default, `0`.
- OpenSSL's error strings are not given: a key that does not load gives
  the stand-in's message with the library's text.
- ECDSA signatures use deterministic nonces (RFC 6979), where OpenSSL
  uses random ones. Both verify the same way.
- `TokenFactoryInterface::create()` takes a typed list of grants: the
  check that each item is a `Grant` runs in `create_from_array()`, for a
  caller with a PHP array.
- A `TypeError` message does not name the caller's file and line.
- `mercure_publish()` (FrankenPHP) is defined per thread with
  `franken_php_hub::define_mercure_publish()`.
- `method_exists($hub, 'getUrl')` and `getProvider` are the
  `HubInterface::url_method()` and `provider_method()` hooks.
