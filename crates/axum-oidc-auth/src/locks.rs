//! One async lock for each key, so that concurrent requests do a piece of work only once.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError, Weak},
};

use tokio::sync::Mutex as AsyncMutex;

/// The locks that are in use. A lock that nobody holds any more is dropped from the map.
#[derive(Default)]
pub(crate) struct KeyedLocks(Mutex<HashMap<String, Weak<AsyncMutex<()>>>>);

impl KeyedLocks {
    /// The lock of `key`. Everyone who asks while it is in use gets the same one.
    pub(crate) fn lock_for(&self, key: &str) -> Arc<AsyncMutex<()>> {
        // The map stays consistent when a holder of the mutex panics.
        let mut locks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return lock;
        }
        locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::new(AsyncMutex::new(()));
        locks.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_is_shared_while_in_use_and_dropped_afterwards() {
        let locks = KeyedLocks::default();
        let first = locks.lock_for("k");
        assert!(Arc::ptr_eq(&first, &locks.lock_for("k")));
        assert!(!Arc::ptr_eq(&first, &locks.lock_for("other")));
        drop(first);
        let _third = locks.lock_for("third");
        assert_eq!(locks.0.lock().unwrap().len(), 1);
    }
}
