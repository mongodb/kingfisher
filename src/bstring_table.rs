use std::{
    collections::{HashMap, hash_map::Entry},
    ops::Range,
};

use bstr::{BStr, BString};

/// A symbolic range pointing into a `BStringTable` buffer.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Symbol<T> {
    i: T,
    j: T,
}

/// Convert between `Symbol` and `Range<usize>`.
pub trait SymbolType: Copy + Eq + std::hash::Hash {
    fn to_range(self) -> Range<usize>;
    fn from_range(range: Range<usize>) -> Self;
    fn try_from_range(range: Range<usize>) -> Option<Self> {
        Some(Self::from_range(range))
    }
}

impl SymbolType for Symbol<usize> {
    #[inline]
    fn to_range(self) -> Range<usize> {
        self.i..self.j
    }

    #[inline]
    fn from_range(range: Range<usize>) -> Self {
        Symbol { i: range.start, j: range.end }
    }
}

impl SymbolType for Symbol<u32> {
    #[inline]
    fn to_range(self) -> Range<usize> {
        (self.i as usize)..(self.j as usize)
    }

    #[inline]
    fn from_range(range: Range<usize>) -> Self {
        Self::try_from_range(range).expect("range fits in u32")
    }

    #[inline]
    fn try_from_range(range: Range<usize>) -> Option<Self> {
        Some(Symbol { i: u32::try_from(range.start).ok()?, j: u32::try_from(range.end).ok()? })
    }
}

/// Interns `BString` values in one contiguous byte buffer.
#[derive(Default)]
pub struct BStringTable<S = Symbol<u32>> {
    storage: Vec<u8>,
    mapping: HashMap<BString, S>,
}

impl<S: SymbolType> BStringTable<S> {
    /// Default: ~32 KB symbols, ~1 MB bytes.
    #[inline]
    pub fn new() -> Self {
        Self::with_capacity(32 * 1024, 1024 * 1024)
    }

    /// Reserve space for `num_symbols` entries and `total_bytes` of storage.
    pub fn with_capacity(num_symbols: usize, total_bytes: usize) -> Self {
        BStringTable {
            storage: Vec::with_capacity(total_bytes),
            mapping: HashMap::with_capacity(num_symbols),
        }
    }

    /// Fallibly interns `s`, returning `None` without mutating storage if the
    /// resulting range would overflow `S`.
    #[inline]
    pub fn try_get_or_intern(&mut self, s: BString) -> Option<S> {
        match self.mapping.entry(s) {
            Entry::Occupied(e) => Some(*e.get()),
            Entry::Vacant(e) => {
                let key = e.key();
                let start = self.storage.len();
                let end = start.checked_add(key.len())?;
                let sym = S::try_from_range(start..end)?;
                self.storage.extend_from_slice(key.as_slice());
                Some(*e.insert(sym))
            }
        }
    }

    /// Interns `s`, returning an existing or new symbol.
    #[inline]
    #[must_use]
    pub fn get_or_intern(&mut self, s: BString) -> S {
        self.try_get_or_intern(s).expect("BStringTable storage range overflow")
    }

    /// Look up the `BStr` slice for `symbol`.
    #[inline]
    #[must_use]
    pub fn resolve(&self, symbol: S) -> &BStr {
        let range = symbol.to_range();
        BStr::new(&self.storage[range])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_roundtrip() {
        let mut table: BStringTable = BStringTable::new();
        let a = BStr::new("foo");
        let b = BStr::new("bar");

        let s1 = table.get_or_intern(a.into());
        let s1a = table.get_or_intern(a.into());
        assert_eq!(s1, s1a);

        let s2 = table.get_or_intern(b.into());
        assert_ne!(s1, s2);
        assert_eq!(a, table.resolve(s1));
        assert_eq!(b, table.resolve(s2));
    }

    #[test]
    fn symbol_u32_try_from_range_rejects_overflow_without_panicking() {
        let max = u32::MAX as usize;
        assert!(Symbol::<u32>::try_from_range(0..max).is_some());
        assert!(Symbol::<u32>::try_from_range(0..(max + 1)).is_none());
        assert!(Symbol::<u32>::try_from_range((max + 1)..(max + 2)).is_none());
    }
}
