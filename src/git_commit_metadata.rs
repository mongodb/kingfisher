//! Git commit metadata types.
//!
//! This module re-exports from [`kingfisher_core::git_commit_metadata`] and
//! owns the process-wide pool for Git identity strings gathered during scans.

use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicUsize, Ordering},
};

use kingfisher_core::fx_hash::FxHashSet;
use parking_lot::RwLock;

pub use kingfisher_core::git_commit_metadata::CommitMetadata;

const MAX_INTERNED_IDENTITIES: usize = 65_536;
const MAX_INTERNED_IDENTITY_BYTES: usize = 8 * 1024 * 1024;
const MAX_INTERNED_IDENTITY_LEN: usize = 1024;

struct IdentityPool {
    identities: RwLock<FxHashSet<Arc<str>>>,
    bytes: AtomicUsize,
    max_entries: usize,
    max_bytes: usize,
    max_len: usize,
}

impl IdentityPool {
    fn new(capacity: usize, max_entries: usize, max_bytes: usize, max_len: usize) -> Self {
        Self {
            identities: RwLock::new(FxHashSet::with_capacity_and_hasher(
                capacity,
                Default::default(),
            )),
            bytes: AtomicUsize::new(0),
            max_entries,
            max_bytes,
            max_len,
        }
    }

    fn intern(&self, value: &str) -> Arc<str> {
        {
            let guard = self.identities.read();
            if let Some(existing) = guard.get(value) {
                return Arc::clone(existing);
            }
            if value.len() > self.max_len || guard.len() >= self.max_entries {
                return Arc::from(value);
            }
        }

        let len = value.len();
        if self
            .bytes
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                cur.checked_add(len).filter(|&next| next <= self.max_bytes)
            })
            .is_err()
        {
            return Arc::from(value);
        }

        let mut guard = self.identities.write();
        if let Some(existing) = guard.get(value) {
            self.bytes.fetch_sub(len, Ordering::Release);
            return Arc::clone(existing);
        }
        if guard.len() >= self.max_entries {
            self.bytes.fetch_sub(len, Ordering::Release);
            return Arc::from(value);
        }
        let interned: Arc<str> = Arc::from(value);
        guard.insert(Arc::clone(&interned));
        interned
    }
}

/// Interns a Git committer name or email address for the lifetime of the process,
/// falling back to an un-interned `Arc<str>` once the process-wide pool budget is reached.
pub(crate) fn intern_git_identity(value: &str) -> Arc<str> {
    static POOL: LazyLock<IdentityPool> = LazyLock::new(|| {
        IdentityPool::new(
            512,
            MAX_INTERNED_IDENTITIES,
            MAX_INTERNED_IDENTITY_BYTES,
            MAX_INTERNED_IDENTITY_LEN,
        )
    });
    POOL.intern(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_identities_are_interned() {
        let first = intern_git_identity("committer@example.com");
        let second = intern_git_identity("committer@example.com");

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn identity_pool_enforces_entry_byte_and_length_bounds() {
        let pool = IdentityPool::new(4, 2, 16, 8);

        let a1 = pool.intern("alice");
        let a2 = pool.intern("alice");
        assert!(Arc::ptr_eq(&a1, &a2));

        // Over max_len bypasses the pool without retaining.
        let long1 = pool.intern("0123456789");
        let long2 = pool.intern("0123456789");
        assert!(!Arc::ptr_eq(&long1, &long2));
        assert_eq!(pool.identities.read().len(), 1);

        // Second entry fits (5 + 5 <= 16, entries 2 <= 2).
        let b1 = pool.intern("bob42");
        let b2 = pool.intern("bob42");
        assert!(Arc::ptr_eq(&b1, &b2));
        assert_eq!(pool.identities.read().len(), 2);

        // Third distinct entry hits max_entries and falls back without growing the pool.
        let c1 = pool.intern("carol");
        let c2 = pool.intern("carol");
        assert!(!Arc::ptr_eq(&c1, &c2));
        assert_eq!(pool.identities.read().len(), 2);
        assert_eq!(pool.bytes.load(Ordering::Relaxed), 10);

        // Byte cap stops retaining even when entry cap still allows more entries.
        let byte_pool = IdentityPool::new(4, 16, 8, 8);
        let x1 = byte_pool.intern("12345");
        let x2 = byte_pool.intern("12345");
        assert!(Arc::ptr_eq(&x1, &x2));
        let y1 = byte_pool.intern("67890");
        let y2 = byte_pool.intern("67890");
        assert!(!Arc::ptr_eq(&y1, &y2));
        assert_eq!(byte_pool.identities.read().len(), 1);
    }
}
