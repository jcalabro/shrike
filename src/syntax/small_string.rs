//! Private owned storage for short identifiers. No interning or borrowed
//! lifetimes: every value remains independent, with a heap fallback at any size.

use std::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    ops::Deref,
};

/// Default inline capacity of 38 bytes fills the exact 40-byte `enum` layout
/// (`1 tag + 38 bytes + 1 len == 40`, matching `8-byte aligned String` variant)
/// with zero wasted padding. `SmallString<30>` and `SmallString<22>` occupy 32 bytes.
const DEFAULT_INLINE: usize = 38;

#[derive(Clone)]
pub(super) struct SmallString<const INLINE: usize = DEFAULT_INLINE>(Storage<INLINE>);

#[derive(Clone)]
enum Storage<const INLINE: usize> {
    Inline { bytes: [u8; INLINE], len: u8 },
    Heap(String),
}

/// Copy `src` (`src.len() <= INLINE`) into `dst` using fixed-size overlapping
/// register loads/stores for common ATProto sizes (`0..=38`) so short identifier
/// construction never emits a dynamic `call memcpy@PLT` or byte loop.
#[inline(always)]
fn copy_short_bytes<const INLINE: usize>(dst: &mut [u8; INLINE], src: &[u8]) {
    let len = src.len();
    if len >= 16 {
        if len <= 32 && INLINE >= 32 {
            dst[..16].copy_from_slice(&src[..16]);
            dst[len - 16..len].copy_from_slice(&src[len - 16..len]);
            return;
        }
        if len <= 38 && INLINE >= 38 {
            dst[..32].copy_from_slice(&src[..32]);
            dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
            return;
        }
    } else if len >= 8 && INLINE >= 16 {
        dst[..8].copy_from_slice(&src[..8]);
        dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
        return;
    } else if len >= 4 && INLINE >= 8 {
        dst[..4].copy_from_slice(&src[..4]);
        dst[len - 4..len].copy_from_slice(&src[len - 4..len]);
        return;
    } else if len > 0 {
        dst[0] = src[0];
        if len > 1 {
            dst[1] = src[1];
            dst[len - 1] = src[len - 1];
        }
        return;
    }
    dst[..len].copy_from_slice(src);
}

impl<const INLINE: usize> From<&str> for SmallString<INLINE> {
    #[inline]
    fn from(value: &str) -> Self {
        if value.len() <= INLINE {
            let mut bytes = [0; INLINE];
            copy_short_bytes(&mut bytes, value.as_bytes());
            Self(Storage::Inline {
                bytes,
                len: value.len() as u8,
            })
        } else {
            Self(Storage::Heap(value.to_owned()))
        }
    }
}

impl<const INLINE: usize> SmallString<INLINE> {
    #[inline]
    pub(super) fn from_ascii_lowercase(value: &str) -> Self {
        if value.len() <= INLINE {
            let mut bytes = [0; INLINE];
            copy_short_bytes(&mut bytes, value.as_bytes());
            bytes[..value.len()].make_ascii_lowercase();
            Self(Storage::Inline {
                bytes,
                len: value.len() as u8,
            })
        } else {
            Self(Storage::Heap(value.to_ascii_lowercase()))
        }
    }

    #[inline]
    pub(super) fn from_prefix_lowercased(value: &str, prefix_end: usize) -> Self {
        let mut s = Self::from(value);
        s.lowercase_prefix(prefix_end);
        s
    }

    #[inline(always)]
    pub(super) fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Storage::Inline { bytes, len } => &bytes[..usize::from(*len)],
            Storage::Heap(value) => value.as_bytes(),
        }
    }

    #[inline]
    pub(super) fn as_str(&self) -> &str {
        match &self.0 {
            Storage::Inline { bytes, len } => {
                // Construction copies a complete str; the only mutation is
                // ASCII case conversion, which preserves UTF-8 and byte length.
                std::str::from_utf8(&bytes[..usize::from(*len)]).unwrap_or_default()
            }
            Storage::Heap(value) => value,
        }
    }

    #[inline]
    pub(super) fn lowercase_prefix(&mut self, end: usize) {
        match &mut self.0 {
            Storage::Inline { bytes, .. } => bytes[..end].make_ascii_lowercase(),
            Storage::Heap(value) => value[..end].make_ascii_lowercase(),
        }
    }
}

impl<const INLINE: usize> Default for SmallString<INLINE> {
    #[inline]
    fn default() -> Self {
        Self(Storage::Inline {
            bytes: [0; INLINE],
            len: 0,
        })
    }
}
impl<const INLINE: usize> Deref for SmallString<INLINE> {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}
impl<const INLINE: usize> fmt::Debug for SmallString<INLINE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}
impl<const INLINE: usize> PartialEq for SmallString<INLINE> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl<const INLINE: usize> Eq for SmallString<INLINE> {}
impl<const INLINE: usize> PartialOrd for SmallString<INLINE> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<const INLINE: usize> Ord for SmallString<INLINE> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}
impl<const INLINE: usize> Hash for SmallString<INLINE> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Matches `impl Hash for str` without UTF-8 validation.
        state.write(self.as_bytes());
        state.write_u8(0xff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    fn hash(value: impl Hash) -> u64 {
        let mut state = DefaultHasher::new();
        value.hash(&mut state);
        state.finish()
    }

    proptest::proptest! {
        #[test]
        fn matches_string_contract(a in ".{0,100}", b in ".{0,100}") {
            let small: SmallString = SmallString::from(a.as_str());
            let other: SmallString = SmallString::from(b.as_str());
            proptest::prop_assert_eq!(small.as_str(), a.as_str());
            let cloned = small.clone();
            proptest::prop_assert_eq!(cloned.as_str(), a.as_str());
            proptest::prop_assert_eq!(hash(&small), hash(a.as_str()));
            proptest::prop_assert_eq!(small.cmp(&other), a.cmp(&b));
            proptest::prop_assert_eq!(format!("{small:?}"), format!("{a:?}"));
            for end in a.char_indices().map(|(i, _)| i).chain([a.len()]) {
                let mut normalized = small.clone();
                let mut expected = a.clone();
                normalized.lowercase_prefix(end);
                expected[..end].make_ascii_lowercase();
                proptest::prop_assert_eq!(normalized.as_str(), expected.as_str());
            }
        }
    }

    #[test]
    fn inline_boundary_and_heap_retention() {
        for size in [
            0,
            1,
            DEFAULT_INLINE - 1,
            DEFAULT_INLINE,
            DEFAULT_INLINE + 1,
            317,
            2048,
        ] {
            let source = "A".repeat(size);
            let value: SmallString = SmallString::from(source.as_str());
            assert_eq!(
                matches!(&value.0, Storage::Inline { .. }),
                size <= DEFAULT_INLINE
            );
            let retained = value.clone();
            drop(source);
            drop(value);
            assert_eq!(retained.as_str(), "A".repeat(size));
        }
        assert_eq!(std::mem::size_of::<SmallString<38>>(), 40);
        assert_eq!(std::mem::size_of::<SmallString<30>>(), 32);
        assert_eq!(std::mem::size_of::<SmallString<22>>(), 32);
    }
}
