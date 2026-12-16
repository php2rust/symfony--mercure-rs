//! Manages the subscriber authorization cookie.
//!
//! Upstream: symfony/mercure src/Authorization.php

use php_value::datetime::{DateTime, DateTimeImmutable};
use php_value::url::parse_url;
use php_value::{Key, PhpArray, PhpString, Value};
use symfony_deprecation_contracts::trigger_deprecation;
use symfony_http_foundation::cookie::{Cookie, Expire, Options, SameSite};
use symfony_http_foundation::cookie_object::CookieObject;
use symfony_http_foundation::exception::Error as FoundationError;
use symfony_http_foundation::request::Request;

use crate::exception::{Error, Result};
use crate::hub_interface::HubInterface;
use crate::hub_registry::HubRegistry;
use crate::jwt::grant::Grant;
use crate::jwt::jwt_claims::{SESSION_COOKIE_LIFETIME, in_seconds};
use crate::matcher_input;

/// The request attribute that holds the cookies to set, by hub name.
pub const COOKIES_ATTRIBUTE: &str = "_mercure_authorization_cookies";

/// `Authorization`.
#[derive(Debug, Clone)]
pub struct Authorization {
    registry: HubRegistry,
    cookie_lifetime: i64,
    cookie_same_site: Option<String>,
}

impl Authorization {
    /// `Authorization::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Authorization";

    /// `new Authorization($registry)`: the cookie lifetime of
    /// `session.cookie_lifetime`, `SameSite=strict`.
    pub fn new(registry: HubRegistry) -> Self {
        Self::with_options(registry, None, Some(SameSite::Strict.as_str().to_owned()))
    }

    /// `new Authorization($registry, $cookieLifetime, $cookieSameSite)`:
    /// the lifetime in seconds, `0` for the current session, `None` for
    /// `session.cookie_lifetime`.
    pub fn with_options(
        registry: HubRegistry,
        cookie_lifetime: Option<i64>,
        cookie_same_site: Option<String>,
    ) -> Self {
        Self {
            registry,
            cookie_lifetime: cookie_lifetime.unwrap_or(SESSION_COOKIE_LIFETIME),
            cookie_same_site,
        }
    }

    /// `setCookie($request, $grants, $publish, $additionalClaims, $hub)`:
    /// sets the subscriber authorization cookie for the given hub.
    ///
    /// `grants` is a list of `Grant` objects, or a shorthand that
    /// [`matcher_input::normalize_grants`] takes; `null` is deprecated.
    /// `publish` is deprecated: add a publish grant instead.
    pub fn set_cookie(
        &self,
        request: &mut Request,
        grants: &Value,
        publish: Option<&Value>,
        additional_claims: PhpArray,
        hub: Option<&str>,
    ) -> Result<()> {
        let cookie = self.create_cookie(request, grants, publish, additional_claims, hub)?;
        update_cookies(request, hub, cookie)
    }

    /// `clearCookie($request, $hub)`.
    pub fn clear_cookie(&self, request: &mut Request, hub: Option<&str>) -> Result<()> {
        let cookie = self.create_clear_cookie(request, hub)?;
        update_cookies(request, hub, cookie)
    }

    /// `createCookie($request, $grants, $publish, $additionalClaims, $hub)`.
    pub fn create_cookie(
        &self,
        request: &mut Request,
        grants: &Value,
        publish: Option<&Value>,
        mut additional_claims: PhpArray,
        hub: Option<&str>,
    ) -> Result<Cookie> {
        let hub_instance = self.registry.hub(hub)?;
        let Some(token_factory) = hub_instance.factory() else {
            let name = hub
                .filter(|hub| !hub.is_empty() && *hub != "0")
                .map_or_else(|| "default".to_owned(), |hub| format!("\"{hub}\""));
            return Err(Error::invalid_argument(format!(
                "The {name} hub does not contain a token factory."
            )));
        };

        let mut cookie_lifetime = Value::Int(self.cookie_lifetime);
        if let Some(exp) = additional_claims.get(&Key::from("exp")) {
            if !exp.is_null() {
                cookie_lifetime = exp.clone();
            }
        } else {
            let seconds = if self.cookie_lifetime == 0 {
                3600
            } else {
                self.cookie_lifetime
            };
            additional_claims.insert("exp", in_seconds(seconds).object());
        }

        if grants.is_null() {
            trigger_deprecation(
                b"symfony/mercure",
                b"0.8",
                format!(
                    "Passing \"null\" for argument \"$grants\" of \"{}::createCookie()\" is deprecated, pass \"[]\" instead.",
                    Self::CLASS
                )
                .as_bytes(),
            );
        }
        let mut grants = matcher_input::normalize_grants(grants)?;
        if let Some(publish) = publish.filter(|publish| !publish.is_null()) {
            trigger_deprecation(
                b"symfony/mercure",
                b"0.8",
                format!(
                    "Passing a non-null value for argument \"$publish\" of \"{}::createCookie()\" is deprecated, add a Grant with Grant::ACTION_PUBLISH to \"$grants\" instead.",
                    Self::CLASS
                )
                .as_bytes(),
            );
            let topics = match publish {
                Value::Array(topics) => topics.clone(),
                other => PhpArray::list([other.clone()]),
            };
            grants.push(Grant::new(&[Grant::ACTION_PUBLISH], topics, Value::Null));
        }

        let token = token_factory.create(&grants, &additional_claims)?;
        let url = hub_instance.public_url();
        let components = parse_url(url.as_bytes()).unwrap_or_default();

        let expire = expire_of(&cookie_lifetime);
        let path = components
            .path
            .clone()
            .map_or_else(|| PhpString::from("/"), PhpString::from);
        let domain = cookie_domain(request, components.host.as_deref())?;
        let secure = is_secure(components.scheme.as_deref());

        let name = cookie_name(hub_instance.as_ref(), secure)?;
        self.cookie(name, Some(token), expire, path, domain, secure)
    }

    /// `createClearCookie($request, $hub)`.
    pub fn create_clear_cookie(&self, request: &mut Request, hub: Option<&str>) -> Result<Cookie> {
        let hub_instance = self.registry.hub(hub)?;
        let components = parse_url(hub_instance.public_url().as_bytes()).unwrap_or_default();
        let path = components
            .path
            .clone()
            .map_or_else(|| PhpString::from("/"), PhpString::from);
        let domain = cookie_domain(request, components.host.as_deref())?;
        let secure = is_secure(components.scheme.as_deref());

        let name = cookie_name(hub_instance.as_ref(), secure)?;
        self.cookie(name, None, Expire::Timestamp(1), path, domain, secure)
    }

    /// `Cookie::create($name, $value, $expire, $path, $domain, $secure,
    /// true, false, $this->cookieSameSite)`.
    fn cookie(
        &self,
        name: String,
        value: Option<String>,
        expire: Expire,
        path: PhpString,
        domain: Option<String>,
        secure: bool,
    ) -> Result<Cookie> {
        Cookie::create(
            name,
            Options {
                value: value.map(PhpString::from),
                expire,
                path: Some(path),
                domain: domain.map(PhpString::from),
                secure: Some(secure),
                http_only: true,
                raw: false,
                same_site: self.cookie_same_site.clone().map(PhpString::from),
                partitioned: false,
            },
        )
        .map_err(rethrow)
    }
}

/// The cookie's expiry: a date, `0` for the session, or `+$lifetime
/// seconds`.
fn expire_of(cookie_lifetime: &Value) -> Expire {
    match cookie_lifetime {
        Value::Int(0) => Expire::Timestamp(0),
        Value::Int(seconds) => Expire::DateTime(in_seconds(*seconds)),
        other => date_of(other).map_or_else(
            || Expire::Text(PhpString::from(format!("+{} seconds", php_text(other)))),
            Expire::DateTime,
        ),
    }
}

/// `$value instanceof \DateTimeInterface`: the date.
fn date_of(value: &Value) -> Option<DateTimeImmutable> {
    let Value::Object(object) = value else {
        return None;
    };
    object
        .downcast_ref::<DateTimeImmutable>()
        .cloned()
        .or_else(|| object.downcast_ref::<DateTime>().map(DateTime::get))
}

/// `(string) $value`; a value without a string form is empty.
fn php_text(value: &Value) -> String {
    value
        .to_php_string()
        .map_or_default(|text| String::from_utf8_lossy(text.as_bytes()).into_owned())
}

/// `'http' !== strtolower($urlComponents['scheme'] ?? 'https')`.
fn is_secure(scheme: Option<&[u8]>) -> bool {
    !scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"http"))
}

/// `getCookieName()`: a `__Secure-`/`__Host-` prefixed cookie is dropped
/// by browsers when set over plain HTTP; fail early with a hint instead.
fn cookie_name(hub: &dyn HubInterface, secure: bool) -> Result<String> {
    let cookie_name = hub.cookie_name();
    if !secure && (cookie_name.starts_with("__Secure-") || cookie_name.starts_with("__Host-")) {
        return Err(Error::invalid_argument(format!(
            "The \"{cookie_name}\" cookie name requires a hub public URL served over HTTPS; configure a prefix-less cookie name on the hub for plain-HTTP development."
        )));
    }
    Ok(cookie_name)
}

/// `getCookieDomain()`.
fn cookie_domain(request: &mut Request, host: Option<&[u8]>) -> Result<Option<String>> {
    let Some(host) = host else {
        return Ok(None);
    };
    let cookie_domain = String::from_utf8_lossy(host).to_ascii_lowercase();
    let request_host = request.get_host().map_err(rethrow)?;
    let request_host = String::from_utf8_lossy(request_host.as_bytes()).to_ascii_lowercase();
    if cookie_domain == request_host {
        return Ok(None);
    }
    if cookie_domain.ends_with(&format!(".{request_host}")) {
        return Ok(Some(request_host));
    }
    let segments: Vec<&str> = request_host.split('.').collect();
    for i in 0..segments.len().saturating_sub(1) {
        let current_domain = segments[i..].join(".");
        let target = format!(".{current_domain}");
        if current_domain == cookie_domain || cookie_domain.ends_with(&target) {
            return Ok(Some(target));
        }
    }
    Err(Error::runtime(format!(
        "Unable to create authorization cookie for a hub on the different second-level domain \"{cookie_domain}\"."
    )))
}

/// `updateCookies()`: one cookie per hub and request.
fn update_cookies(request: &mut Request, hub: Option<&str>, cookie: Cookie) -> Result<()> {
    let hub = hub.unwrap_or("");
    let mut cookies = match request
        .attributes()
        .get(COOKIES_ATTRIBUTE, Value::Array(PhpArray::new()))
    {
        Value::Array(cookies) => cookies,
        _ => PhpArray::new(),
    };
    let key = Key::from(hub);
    if cookies.contains_key(&key) {
        let name = if hub.is_empty() || hub == "0" {
            "default hub".to_owned()
        } else {
            format!("\"{hub}\" hub")
        };
        return Err(Error::runtime(format!(
            "The subscriber authorization cookie for the \"{name}\" has already been set. You cannot set it two times during the same request."
        )));
    }
    cookies.insert(key, CookieObject::value(cookie));
    request
        .attributes_mut()
        .set(COOKIES_ATTRIBUTE, Value::Array(cookies));
    Ok(())
}

/// An `HttpFoundation` exception, thrown on as it is.
fn rethrow(error: FoundationError) -> Error {
    let message = String::from_utf8_lossy(error.message().as_bytes()).into_owned();
    Error::with_class(
        error.class().name(),
        Vec::new(),
        message,
        Some(Box::new(error)),
    )
}
