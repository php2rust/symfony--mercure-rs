//! Manages the subscriber authorization cookie.
//!
//! Upstream: symfony/mercure src/Authorization.php

#![expect(
    clippy::disallowed_types,
    reason = "clones share the cookies set, as references to one PHP object do"
)]

use std::cmp::Ordering;
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use php2rs_compatibility_tools::value::datetime::{DateTime, DateTimeImmutable};
use php2rs_compatibility_tools::value::url::parse_url;
use php2rs_compatibility_tools::value::{Key, PhpArray, PhpObject, PhpString, Value, ops};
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
    pending_cookies: Arc<Mutex<Vec<PendingCookie>>>,
}

/// An entry of `$pendingCookies`: what a cookie that `setCookie()` set
/// holds. PHP keeps the entries by request; here the cookie object, which
/// is in the attributes of one request only, tells the request.
#[derive(Debug)]
struct PendingCookie {
    /// The hub's address: a hub reached both as the default hub and by its
    /// name gets a single cookie. The registry keeps the hub.
    hub: usize,
    key: String,
    grants: Vec<Grant>,
    additional_claims: PhpArray,
    cookie: Weak<dyn PhpObject>,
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
            pending_cookies: Arc::default(),
        }
    }

    /// `setCookie($request, $grants, $publish, $additionalClaims, $hub)`:
    /// sets the subscriber authorization cookie for the given hub.
    ///
    /// When called several times for the same hub during the same request,
    /// the grants of every call are merged into a single cookie, and so are
    /// their additional claims, as long as no claim but `exp` (the earliest
    /// is kept) is given two different values.
    ///
    /// `grants` is a list of `Grant` objects, or a shorthand that
    /// [`matcher_input::normalize_grants`] takes; `null` is deprecated.
    /// `publish` is deprecated: add a publish grant instead.
    pub fn set_cookie(
        &self,
        request: &mut Request,
        grants: &Value,
        publish: Option<&Value>,
        mut additional_claims: PhpArray,
        hub: Option<&str>,
    ) -> Result<()> {
        let mut grants = normalize_grants(grants, publish)?;
        let hub_address = Arc::as_ptr(&self.registry.hub(hub)?).addr();
        let mut key = hub.unwrap_or("").to_owned();

        let pending = self.pending_cookie(request, hub_address)?;
        let replace = pending.is_some();
        if let Some(pending) = pending {
            grants = merge_grants(pending.grants, grants)?;
            additional_claims =
                merge_additional_claims(pending.additional_claims, &additional_claims, hub)?;
            key = pending.key;
        }

        let cookie = self.create_cookie_of(
            request,
            || Ok(grants.clone()),
            additional_claims.clone(),
            hub,
        )?;
        let cookie = CookieObject::value(cookie);
        update_cookies(request, &key, cookie.clone(), replace)?;

        if let Value::Object(cookie) = &cookie {
            self.pending()?.push(PendingCookie {
                hub: hub_address,
                key,
                grants,
                additional_claims,
                cookie: Arc::downgrade(cookie),
            });
        }
        Ok(())
    }

    fn pending(&self) -> Result<MutexGuard<'_, Vec<PendingCookie>>> {
        self.pending_cookies
            .lock()
            .map_err(|_| Error::runtime("The lock of the authorization cookies is poisoned."))
    }

    /// `$this->pendingCookies[$request][$hubId]`, when the request still
    /// has the cookie of that entry. The entry is removed: a new one
    /// replaces it.
    fn pending_cookie(&self, request: &Request, hub: usize) -> Result<Option<PendingCookie>> {
        let cookies = cookies_of(request);
        let mut pending = self.pending()?;
        pending.retain(|entry| entry.cookie.strong_count() > 0);
        Ok(pending.iter().position(|entry| {
            entry.hub == hub
                && matches!(cookies.get(&Key::from(entry.key.as_str())), Some(Value::Object(cookie))
                    if ptr::addr_eq(Arc::as_ptr(cookie), entry.cookie.as_ptr()))
        })
        .map(|position| pending.remove(position)))
    }

    /// `clearCookie($request, $hub)`.
    pub fn clear_cookie(&self, request: &mut Request, hub: Option<&str>) -> Result<()> {
        let cookie = self.create_clear_cookie(request, hub)?;
        update_cookies(
            request,
            hub.unwrap_or(""),
            CookieObject::value(cookie),
            false,
        )
    }

    /// `createCookie($request, $grants, $publish, $additionalClaims, $hub)`.
    pub fn create_cookie(
        &self,
        request: &mut Request,
        grants: &Value,
        publish: Option<&Value>,
        additional_claims: PhpArray,
        hub: Option<&str>,
    ) -> Result<Cookie> {
        self.create_cookie_of(
            request,
            || normalize_grants(grants, publish),
            additional_claims,
            hub,
        )
    }

    /// `createCookie()`, with the grants of `grants` once the hub is known.
    fn create_cookie_of(
        &self,
        request: &mut Request,
        grants: impl FnOnce() -> Result<Vec<Grant>>,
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

        let grants = grants()?;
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

/// `normalizeGrants($grants, $publish)`.
fn normalize_grants(grants: &Value, publish: Option<&Value>) -> Result<Vec<Grant>> {
    if grants.is_null() {
        trigger_deprecation(
            b"symfony/mercure",
            b"0.8",
            format!(
                "Passing \"null\" for argument \"$grants\" of \"{}::createCookie()\" is deprecated, pass \"[]\" instead.",
                Authorization::CLASS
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
                Authorization::CLASS
            )
            .as_bytes(),
        );
        let topics = match publish {
            Value::Array(topics) => topics.clone(),
            other => PhpArray::list([other.clone()]),
        };
        grants.push(Grant::new(&[Grant::ACTION_PUBLISH], topics, Value::Null));
    }
    Ok(grants)
}

/// `mergeGrants($grants, $newGrants)`: the grants of a single call are never
/// merged together, so the result doesn't depend on the order of the calls.
fn merge_grants(mut grants: Vec<Grant>, new_grants: Vec<Grant>) -> Result<Vec<Grant>> {
    let previous_count = grants.len();
    for new_grant in new_grants {
        let same = grants[..previous_count].iter_mut().find(|grant| {
            grant.actions == new_grant.actions && grant.payload.identical(&new_grant.payload)
        });
        let Some(grant) = same else {
            grants.push(new_grant);
            continue;
        };
        let mut topics = matcher_input::normalize(Some(&grant.topics))?;
        for (matcher_type, patterns) in &matcher_input::normalize(Some(&new_grant.topics))? {
            let known = topics.get(matcher_type).and_then(Value::as_array);
            // `array_values(array_unique([...$known, ...$patterns]))`
            let mut merged: Vec<Value> = Vec::new();
            for pattern in known
                .into_iter()
                .chain(patterns.as_array())
                .flat_map(PhpArray::values)
            {
                let text = matcher_input::string_of(pattern);
                if !merged.iter().any(|p| matcher_input::string_of(p) == text) {
                    merged.push(pattern.clone());
                }
            }
            topics.insert(matcher_type.clone(), PhpArray::list(merged).into());
        }
        grant.topics = topics;
    }
    Ok(grants)
}

/// `mergeAdditionalClaims($additionalClaims, $newAdditionalClaims, $hub)`:
/// independent calls computing a relative `exp` never get the exact same
/// time, so the earliest one is kept.
fn merge_additional_claims(
    mut claims: PhpArray,
    new_claims: &PhpArray,
    hub: Option<&str>,
) -> Result<PhpArray> {
    for (name, value) in new_claims {
        let Some(current) = claims.get(name) else {
            continue;
        };
        if *name == Key::from("exp")
            && let Some(earliest) = earliest_expiration(current, value)
        {
            claims.insert(name.clone(), earliest);
            continue;
        }
        if !current.identical(value) && !same_date(current, value) {
            return Err(Error::runtime(format!(
                "The subscriber authorization cookie for the \"{}\" hub has already been set with a different value for the \"{}\" claim during the same request.",
                hub_name(hub.unwrap_or("")),
                String::from_utf8_lossy(&name.bytes())
            )));
        }
    }
    // `$additionalClaims + $newAdditionalClaims`
    for (name, value) in new_claims {
        if !claims.contains_key(name) {
            claims.insert(name.clone(), value.clone());
        }
    }
    Ok(claims)
}

/// `earliestExpiration($expiration, $newExpiration)`.
fn earliest_expiration(expiration: &Value, new_expiration: &Value) -> Option<Value> {
    let new_is_earlier = match (date_of(expiration), date_of(new_expiration)) {
        (Some(date), Some(new_date)) => {
            (new_date.timestamp(), new_date.microsecond()) < (date.timestamp(), date.microsecond())
        }
        (None, None) if is_number(expiration) && is_number(new_expiration) => {
            ops::compare(new_expiration, expiration) == Ordering::Less
        }
        _ => return None,
    };
    let earliest = if new_is_earlier {
        new_expiration
    } else {
        expiration
    };
    Some(earliest.clone())
}

/// `is_int($value) || is_float($value)`.
const fn is_number(value: &Value) -> bool {
    matches!(value, Value::Int(_) | Value::Float(_))
}

/// Two dates with the same `format('U.u')`.
fn same_date(a: &Value, b: &Value) -> bool {
    date_of(a)
        .zip(date_of(b))
        .is_some_and(|(a, b)| a.format("U.u") == b.format("U.u"))
}

/// `$hub ?: 'default'`.
fn hub_name(hub: &str) -> &str {
    if hub.is_empty() || hub == "0" {
        "default"
    } else {
        hub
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

/// `$request->attributes->get('_mercure_authorization_cookies', [])`.
fn cookies_of(request: &Request) -> PhpArray {
    match request
        .attributes()
        .get(COOKIES_ATTRIBUTE, Value::Array(PhpArray::new()))
    {
        Value::Array(cookies) => cookies,
        _ => PhpArray::new(),
    }
}

/// `updateCookies($request, $hub, $cookie, $replace)`: one cookie per hub
/// and request.
fn update_cookies(request: &mut Request, hub: &str, cookie: Value, replace: bool) -> Result<()> {
    let mut cookies = cookies_of(request);
    let key = Key::from(hub);
    if !replace && cookies.contains_key(&key) {
        return Err(Error::runtime(format!(
            "The subscriber authorization cookie for the \"{}\" hub has already been set. You cannot set it two times during the same request.",
            hub_name(hub)
        )));
    }
    cookies.insert(key, cookie);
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
