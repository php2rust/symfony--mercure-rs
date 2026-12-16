//! The profiler's tracing hub and publisher.
//!
//! Upstream: none

pub mod traceable_hub;
pub mod traceable_publisher;

use std::sync::{Mutex, MutexGuard};

use symfony_stopwatch::{Number, Stopwatch};

use crate::exception::{Error, Kind, Result};
use crate::update::Update;

/// One traced publication: `['object' => $update, 'duration' => ...,
/// 'memory' => ...]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// The update.
    pub object: Update,
    /// The stopwatch event's duration, in milliseconds.
    pub duration: Number,
    /// The stopwatch event's memory, in bytes.
    pub memory: i64,
}

/// The traced publications, shared by the traceable hub and publisher.
#[derive(Debug, Default)]
pub(crate) struct Messages(Mutex<Vec<Message>>);

impl Messages {
    fn lock(&self) -> MutexGuard<'_, Vec<Message>> {
        // a panic while tracing leaves the list as it was
        match self.0.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                self.0.clear_poison();
                drop(poisoned);
                self.0
                    .lock()
                    .unwrap_or_else(|_| unreachable!("the poison was cleared"))
            }
        }
    }

    /// Times `publish` under the class's stopwatch event and records it.
    pub(crate) fn trace(
        &self,
        stopwatch: &Stopwatch,
        class: &str,
        update: &Update,
        publish: impl FnOnce() -> Result<String>,
    ) -> Result<String> {
        stopwatch.start(class, None);
        let content = publish()?;
        let event = stopwatch
            .stop(class)
            .map_err(|error| Error::new(Kind::Logic, error.to_string()))?;
        self.lock().push(Message {
            object: update.clone(),
            duration: event.get_duration(),
            memory: event.get_memory(),
        });
        Ok(content)
    }

    pub(crate) fn reset(&self) {
        self.lock().clear();
    }

    pub(crate) fn count(&self) -> usize {
        self.lock().len()
    }

    pub(crate) fn all(&self) -> Vec<Message> {
        self.lock().clone()
    }

    pub(crate) fn duration(&self) -> f64 {
        self.lock()
            .iter()
            .map(|message| message.duration.as_f64())
            .sum()
    }

    pub(crate) fn memory(&self) -> i64 {
        self.lock().iter().map(|message| message.memory).sum()
    }
}
