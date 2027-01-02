#![doc = include_str!("../README.md")]

pub mod blob;
pub mod bstring_escape;
pub mod content_type;
mod encoding;
pub mod entropy;
pub mod error;
pub mod fx_hash;
pub mod gate;
pub mod git_commit_metadata;
pub mod hex;
#[doc(hidden)]
pub mod json_de;
pub mod location;
pub mod origin;
pub mod time_fmt;
pub mod url;
pub mod validation;
pub mod xml;

pub use blob::{
    Blob, BlobAppearance, BlobAppearanceSet, BlobData, BlobId, BlobIdMap, BlobMetadata,
};
pub use bstring_escape::{
    Escaped, is_unsafe_terminal_format_char, sanitize_terminal_line, sanitize_terminal_multiline,
};
pub use content_type::{ContentInspector, ContentType};
pub use entropy::calculate_shannon_entropy;
pub use error::{Error, Result};
pub use git_commit_metadata::CommitMetadata;
pub use location::{Location, LocationMapping, OffsetSpan, SourcePoint, SourceSpan};
pub use origin::{CommitOrigin, ExtendedOrigin, FileOrigin, GitRepoOrigin, Origin, OriginSet};
pub use validation::ValidationOutcome;

/// Non-generic stable index sort shared across workspace crates so cold call sites
/// share one `slice::sort_by` monomorphization instead of instantiating driftsort per type.
#[inline(never)]
fn sort_indices_stable(
    len: usize,
    cmp: &mut dyn FnMut(usize, usize) -> std::cmp::Ordering,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).collect();
    order.sort_by(|&a, &b| cmp(a, b));
    order
}

/// Stably sorts `items` in place using a shared non-generic index sort and O(n) cycle swaps.
#[doc(hidden)]
pub fn sort_stable_by<T>(items: &mut [T], mut cmp: impl FnMut(&T, &T) -> std::cmp::Ordering) {
    let len = items.len();
    if len < 2 {
        return;
    }
    let mut order = sort_indices_stable(len, &mut |a, b| cmp(&items[a], &items[b]));
    for i in 0..len {
        if order[i] == i {
            continue;
        }
        let mut cur = i;
        while order[cur] != i {
            let next = order[cur];
            items.swap(cur, next);
            order[cur] = cur;
            cur = next;
        }
        order[cur] = cur;
    }
}

/// Stably sorts `items` in ascending `Ord` order via the shared non-generic index sort.
#[doc(hidden)]
#[inline]
pub fn sort_stable<T: Ord>(items: &mut [T]) {
    sort_stable_by(items, Ord::cmp);
}

/// Stably sorts `items` by a key extracted with `key` via the shared non-generic index sort.
#[doc(hidden)]
#[inline]
pub fn sort_stable_by_key<T, K: Ord>(items: &mut [T], mut key: impl FnMut(&T) -> K) {
    sort_stable_by(items, |a, b| key(a).cmp(&key(b)));
}

/// Sorts `items` in ascending order via the shared non-generic index sort and removes duplicates.
#[doc(hidden)]
#[inline]
pub fn sort_dedup<T: Ord>(items: &mut Vec<T>) {
    sort_stable(items);
    items.dedup();
}

/// Collects key-value pairs into a `BTreeMap` via `insert`, avoiding per-iterator
/// `BTreeMap::from_iter` -> `slice::sort` monomorphizations.
#[doc(hidden)]
#[inline]
pub fn collect_btree_map<K: Ord, V>(
    iter: impl IntoIterator<Item = (K, V)>,
) -> std::collections::BTreeMap<K, V> {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in iter {
        map.insert(k, v);
    }
    map
}

/// Fallible counterpart to [`collect_btree_map`].
#[doc(hidden)]
#[inline]
pub fn try_collect_btree_map<K: Ord, V, E>(
    iter: impl IntoIterator<Item = std::result::Result<(K, V), E>>,
) -> std::result::Result<std::collections::BTreeMap<K, V>, E> {
    let mut map = std::collections::BTreeMap::new();
    for item in iter {
        let (k, v) = item?;
        map.insert(k, v);
    }
    Ok(map)
}

/// Collects items into a `BTreeSet` via `insert`, avoiding per-iterator
/// `BTreeSet::from_iter` -> `slice::sort` monomorphizations.
#[doc(hidden)]
#[inline]
pub fn collect_btree_set<T: Ord>(
    iter: impl IntoIterator<Item = T>,
) -> std::collections::BTreeSet<T> {
    let mut set = std::collections::BTreeSet::new();
    for item in iter {
        set.insert(item);
    }
    set
}
