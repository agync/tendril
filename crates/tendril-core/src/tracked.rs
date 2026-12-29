//! A value that takes a new number each time it is borrowed for a change.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Serialize, Serializer};

/// The last number given out in this process. `0` stands for an untouched default.
static LAST: AtomicU64 = AtomicU64::new(0);

/// `value` and the number of its last mutable borrow. The numbers are unique in the process and
/// only rise, so two values with one number are equal. A clone keeps the number, and it is never
/// stored.
#[derive(Debug, Clone, Default)]
pub(crate) struct Tracked<T> {
    value: T,
    revision: u64,
}

impl<T> Tracked<T> {
    pub(crate) const fn revision(&self) -> u64 {
        self.revision
    }

    /// Takes the number of `previous`, for a caller that found both values equal in all that a
    /// reader of the number asks for.
    pub(crate) const fn adopt_revision(&mut self, previous: &Self) {
        self.revision = previous.revision;
    }
}

impl<T> From<T> for Tracked<T> {
    fn from(value: T) -> Self {
        Self {
            value,
            revision: next(),
        }
    }
}

impl<T> Deref for Tracked<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Tracked<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.revision = next();
        &mut self.value
    }
}

impl<T: Serialize> Serialize for Tracked<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.serialize(serializer)
    }
}

/// The last number that any value of this process took.
pub(crate) fn last() -> u64 {
    LAST.load(Ordering::Relaxed)
}

fn next() -> u64 {
    LAST.fetch_add(1, Ordering::Relaxed) + 1
}
