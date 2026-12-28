//! The `mercure()` Twig function: the hub's subscription URL, and the
//! authorization cookie when the options ask for one.
//!
//! Upstream: symfony/mercure src/Twig/MercureExtension.php

use std::any::Any;

use php2rs_compatibility_tools::value::url::rawurlencode;
use php2rs_compatibility_tools::value::{Key, PhpArray, PhpString, Value};
use symfony_http_foundation::request_stack::RequestStack;
use twig::TwigCallable;
use twig::extension::Extension;
use twig::runtime::{Call, R};
use twig::util::callable_arguments::Parameter;

use crate::authorization::Authorization;
use crate::exception::{Error, Result};
use crate::hub_registry::HubRegistry;
use crate::jwt::grant::Grant;
use crate::matcher_input::{self, string_of};
use crate::protocol_version::ProtocolVersion;

/// `MercureExtension`.
#[derive(Debug, Clone)]
pub struct MercureExtension {
    hub_registry: HubRegistry,
    authorization: Option<Authorization>,
    request_stack: Option<RequestStack>,
}

impl MercureExtension {
    /// `MercureExtension::class`.
    pub const CLASS: &'static str = "Symfony\\Component\\Mercure\\Twig\\MercureExtension";

    /// `new MercureExtension($hubRegistry, $authorization, $requestStack)`.
    pub const fn new(
        hub_registry: HubRegistry,
        authorization: Option<Authorization>,
        request_stack: Option<RequestStack>,
    ) -> Self {
        Self {
            hub_registry,
            authorization,
            request_stack,
        }
    }

    /// `mercure($topics, $options)`: `topics` is `null`, a string or an
    /// array.
    pub fn mercure(&self, topics: &Value, options: &PhpArray) -> Result<String> {
        let hub = match options.get(&Key::from("hub")) {
            None | Some(Value::Null) => None,
            Some(hub) => Some(string_of(hub)),
        };
        let hub_instance = self.hub_registry.hub(hub.as_deref())?;
        let mut url = hub_instance.public_url();

        if !topics.is_null() {
            append_topics(&mut url, topics, hub_instance.protocol_version())?;
        }

        let last_event_id = match options.get(&Key::from("lastEventId")) {
            None | Some(Value::Null) => String::new(),
            Some(id) => string_of(id),
        };
        if !last_event_id.is_empty() {
            let encoded = encode(&last_event_id);
            // Last-Event-ID is kept for compatibility with older versions of the protocol: https://mercure.rocks/docs/UPGRADE#0-14
            for name in ["&lastEventID=", "&Last-Event-ID="] {
                url.push_str(name);
                url.push_str(&encoded);
            }
        }

        let isset = |name: &str| {
            options
                .get(&Key::from(name))
                .is_some_and(|value| !value.is_null())
        };
        let (Some(authorization), Some(request_stack)) = (&self.authorization, &self.request_stack)
        else {
            return Ok(url);
        };
        if !isset("grants")
            && !isset("subscribe")
            && !isset("publish")
            && !isset("additionalClaims")
            && !isset("payload")
        {
            return Ok(url);
        }
        let Some(request) = request_stack.get_main_request() else {
            return Ok(url);
        };

        let option = |name: &str| {
            options
                .get(&Key::from(name))
                .cloned()
                .unwrap_or(Value::Null)
        };
        let mut grants = Vec::new();
        if isset("subscribe") {
            grants.push(Grant::new(
                &[Grant::ACTION_SUBSCRIBE],
                array_cast(option("subscribe")),
                option("payload"),
            ));
        } else if isset("payload") {
            return Err(Error::invalid_argument(
                "A \"payload\" option requires a non-null \"subscribe\" option.",
            ));
        }
        // translated to a Grant here, not forwarded to setCookie()'s deprecated $publish parameter:
        // "publish" stays a supported option of this function
        if isset("publish") {
            grants.push(Grant::new(
                &[Grant::ACTION_PUBLISH],
                array_cast(option("publish")),
                Value::Null,
            ));
        }
        if isset("grants") {
            grants.extend(matcher_input::normalize_grants(&option("grants"))?);
        }

        let additional_claims = match option("additionalClaims") {
            Value::Array(claims) => claims,
            _ => PhpArray::new(),
        };
        let grants = Value::Array(PhpArray::list(grants.into_iter().map(Value::new_object)));
        request.with_mut(|request| {
            authorization.set_cookie(request, &grants, None, additional_claims, hub.as_deref())
        })?;

        Ok(url)
    }
}

/// The topics' query parameters: `match`/`match_<type>` for the protocol
/// 1.0, `topic` for the legacy one.
fn append_topics(
    url: &mut String,
    topics: &Value,
    protocol_version: ProtocolVersion,
) -> Result<()> {
    // We cannot use http_build_query() because this method doesn't support generating multiple query parameters with the same name without the [] suffix
    let topics = match topics {
        Value::Array(topics) => topics.clone(),
        other => PhpArray::list([other.clone()]),
    };
    let mut separator = '?';
    if protocol_version == ProtocolVersion::V1 {
        let normalized = matcher_input::normalize(Some(&topics))?;
        for (matcher_type, patterns) in normalized.iter() {
            let matcher_type = String::from_utf8_lossy(&matcher_type.bytes()).into_owned();
            let param_name = if matcher_type == "exact" {
                "match".to_owned()
            } else {
                format!("match_{}", encode(&matcher_type))
            };
            let Value::Array(patterns) = patterns else {
                continue;
            };
            for (_, pattern) in patterns.iter() {
                url.push(separator);
                url.push_str(&param_name);
                url.push('=');
                url.push_str(&encode(&string_of(pattern)));
                separator = '&';
            }
        }
    } else {
        for topic in matcher_input::flatten_to_exact_or_fail(Some(&topics))? {
            url.push(separator);
            url.push_str("topic=");
            url.push_str(&encode(&string_of(&topic)));
            separator = '&';
        }
    }
    Ok(())
}

/// `(array) $value`.
fn array_cast(value: Value) -> PhpArray {
    match value {
        Value::Array(array) => array,
        Value::Null => PhpArray::new(),
        other => PhpArray::list([other]),
    }
}

/// `rawurlencode()`.
fn encode(text: &str) -> String {
    String::from_utf8_lossy(&rawurlencode(text.as_bytes())).into_owned()
}

impl Extension for MercureExtension {
    fn name(&self) -> &'static str {
        Self::CLASS
    }

    fn functions(&self) -> Vec<TwigCallable> {
        vec![
            TwigCallable::function("mercure", Some("[MercureExtension, mercure]")).rust(
                "::mercure::twig::mercure_extension::mercure_function",
                vec![
                    Parameter::optional_null("topics"),
                    Parameter::array_default("options"),
                ],
            ),
        ]
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// The `mercure()` function, on the environment's `MercureExtension`.
pub fn mercure_function(call: &Call<'_>, arguments: Vec<Value>) -> R {
    let extension = call.env.extension(MercureExtension::CLASS)?;
    let Some(extension) = extension
        .as_any()
        .and_then(|any| any.downcast_ref::<MercureExtension>())
    else {
        return Err(twig::Error::exception(
            "Error",
            format!(
                "The \"{}\" extension is not a MercureExtension.",
                MercureExtension::CLASS
            ),
        ));
    };
    let mut arguments = arguments.into_iter();
    let topics = arguments.next().unwrap_or(Value::Null);
    let options = match arguments.next() {
        Some(Value::Array(options)) => options,
        _ => PhpArray::new(),
    };
    extension
        .mercure(&topics, &options)
        .map(|url| Value::String(PhpString::from(url)))
        .map_err(|error| twig::Error::exception(error.class(), error.message()))
}
