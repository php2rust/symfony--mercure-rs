//! The component's exceptions, with the PHP classes a caller can catch.
//!
//! Upstream: symfony/mercure src/Exception/ExceptionInterface.php
//! Upstream: symfony/mercure src/Exception/InvalidArgumentException.php
//! Upstream: symfony/mercure src/Exception/RuntimeException.php

use std::error::Error as StdError;
use std::{fmt, result};

/// The PHP class of an [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `Symfony\Component\Mercure\Exception\InvalidArgumentException`.
    InvalidArgument,
    /// `Symfony\Component\Mercure\Exception\RuntimeException`.
    Runtime,
    /// PHP's `\LogicException`.
    Logic,
    /// PHP's `\RuntimeException` (the traceable hub's missing methods).
    PhpRuntime,
    /// An exception of a library the component calls, such as
    /// `Lcobucci\JWT\Signer\InvalidKeyProvided`: its class and the classes
    /// and interfaces it is an instance of.
    Foreign {
        /// The class.
        class: &'static str,
        /// Its parents and interfaces.
        parents: &'static [&'static str],
    },
    /// An exception of another library whose class is known at run time
    /// only (see [`Error::with_class`]).
    Dynamic,
}

/// An exception thrown by the component or by a library it calls.
#[derive(Debug)]
pub struct Error(Box<Inner>);

#[derive(Debug)]
struct Inner {
    kind: Kind,
    message: String,
    previous: Option<Box<dyn StdError + Send + Sync>>,
    dynamic_class: Option<(String, Vec<String>)>,
}

/// The component's result type.
pub type Result<T> = result::Result<T, Error>;

const INVALID_ARGUMENT: &str = "Symfony\\Component\\Mercure\\Exception\\InvalidArgumentException";
const RUNTIME: &str = "Symfony\\Component\\Mercure\\Exception\\RuntimeException";
const INTERFACE: &str = "Symfony\\Component\\Mercure\\Exception\\ExceptionInterface";

impl Error {
    /// `new InvalidArgumentException($message)`.
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(Kind::InvalidArgument, message)
    }

    /// `InvalidArgumentException::forInvalidAlgorithm()`.
    pub fn for_invalid_algorithm<S: AsRef<str>>(algorithm: &str, supported: &[S]) -> Self {
        let list: Vec<&str> = supported.iter().map(AsRef::as_ref).collect();
        Self::invalid_argument(format!(
            "Unsupported algorithm \"{algorithm}\", expected one of \"{}\".",
            list.join("\", \"")
        ))
    }

    /// `new RuntimeException($message)`.
    pub fn runtime(message: impl Into<String>) -> Self {
        Self::new(Kind::Runtime, message)
    }

    /// `new RuntimeException($message, 0, $previous)`.
    pub fn runtime_with_previous(
        message: impl Into<String>,
        previous: impl StdError + Send + Sync + 'static,
    ) -> Self {
        Self(Box::new(Inner {
            kind: Kind::Runtime,
            message: message.into(),
            previous: Some(Box::new(previous)),
            dynamic_class: None,
        }))
    }

    /// `new \LogicException($message)`.
    pub fn logic(message: impl Into<String>) -> Self {
        Self::new(Kind::Logic, message)
    }

    /// An exception of another class.
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self(Box::new(Inner {
            kind,
            message: message.into(),
            previous: None,
            dynamic_class: None,
        }))
    }

    /// An exception of a class known at run time, with the classes and
    /// interfaces it is an instance of, rethrown as it is.
    pub fn with_class(
        class: impl Into<String>,
        parents: Vec<String>,
        message: impl Into<String>,
        previous: Option<Box<dyn StdError + Send + Sync>>,
    ) -> Self {
        Self(Box::new(Inner {
            kind: Kind::Dynamic,
            message: message.into(),
            previous,
            dynamic_class: Some((class.into(), parents)),
        }))
    }

    /// The exception's class.
    pub const fn kind(&self) -> Kind {
        self.0.kind
    }

    /// `getMessage()`.
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// `getPrevious()`.
    pub fn previous(&self) -> Option<&(dyn StdError + Send + Sync + 'static)> {
        self.0.previous.as_deref()
    }

    /// `get_class()`.
    pub fn class(&self) -> &str {
        if let Some((class, _)) = &self.0.dynamic_class {
            return class;
        }
        match self.0.kind {
            Kind::InvalidArgument => INVALID_ARGUMENT,
            Kind::Runtime => RUNTIME,
            Kind::Logic => "LogicException",
            Kind::PhpRuntime => "RuntimeException",
            Kind::Foreign { class, .. } => class,
            Kind::Dynamic => "Exception",
        }
    }

    /// `$exception instanceof $class` (a leading `\` is ignored).
    pub fn is_instance_of(&self, class: &str) -> bool {
        let class = class.trim_start_matches('\\');
        let parents: &[&str] = match self.0.kind {
            Kind::InvalidArgument => &[INTERFACE, "InvalidArgumentException", "LogicException"],
            Kind::Runtime | Kind::PhpRuntime => &[INTERFACE, "RuntimeException"],
            Kind::Logic | Kind::Dynamic => &[],
            Kind::Foreign { parents, .. } => parents,
        };
        if let Some((_, dynamic)) = &self.0.dynamic_class
            && dynamic
                .iter()
                .any(|parent| parent.eq_ignore_ascii_case(class))
        {
            return true;
        }
        let parents = if matches!(self.0.kind, Kind::PhpRuntime) {
            &parents[1..]
        } else {
            parents
        };
        self.class().eq_ignore_ascii_case(class)
            || parents
                .iter()
                .any(|parent| parent.eq_ignore_ascii_case(class))
            || class.eq_ignore_ascii_case("Exception")
            || class.eq_ignore_ascii_case("Throwable")
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.class(), self.0.message)
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.0
            .previous
            .as_deref()
            .map(|previous| previous as &(dyn StdError + 'static))
    }
}
