//! Thread-safe handle pool over a compiled [`RulesDatabase`].

use std::cell::Cell;
use std::sync::Arc;

use anyhow::{Result, bail};
use kingfisher_rules::RulesDatabase;

thread_local! {
    static ACTIVE_POOL: Cell<usize> = const { Cell::new(0) };
}

struct ReentrancyGuard(usize);

impl Drop for ReentrancyGuard {
    fn drop(&mut self) {
        ACTIVE_POOL.with(|active| active.set(self.0));
    }
}

/// A thread-safe handle pool wrapping a compiled [`RulesDatabase`].
///
/// The pure-Rust SIMD gate and lazy `regex-automata` matchers manage their own
/// thread-local scratch buffers internally, so this type is a lightweight `Arc`
/// wrapper preserved for API compatibility.
#[derive(Clone)]
pub struct ScannerPool {
    rules_db: Arc<RulesDatabase>,
}

impl ScannerPool {
    /// Creates a new scanner pool from a compiled rules database.
    pub fn new(rules_db: Arc<RulesDatabase>) -> Self {
        Self { rules_db }
    }

    /// Returns the underlying compiled rules database.
    pub fn rules_db(&self) -> &Arc<RulesDatabase> {
        &self.rules_db
    }

    /// Executes a callback with the shared rules database.
    ///
    /// # Panics
    ///
    /// Panics on reentrant access to the same pool on the same thread. Prefer [`Self::try_with`].
    pub fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&RulesDatabase) -> R,
    {
        self.try_with(f).expect("reentrant ScannerPool access on the same thread")
    }

    /// Executes a callback with the shared rules database, returning an error on
    /// reentrant access on the same thread. A panic releases the borrow.
    ///
    /// # Errors
    ///
    /// Returns an error if a callback reenters this pool on the same thread.
    pub fn try_with<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&RulesDatabase) -> R,
    {
        let id = Arc::as_ptr(&self.rules_db) as usize;
        let prev = ACTIVE_POOL.with(|active| {
            let current = active.get();
            if current == id {
                return Err(());
            }
            active.set(id);
            Ok(current)
        });
        let Ok(prev) = prev else {
            bail!("reentrant ScannerPool::try_with call on the same thread");
        };
        let _guard = ReentrancyGuard(prev);
        Ok(f(&self.rules_db))
    }
}
