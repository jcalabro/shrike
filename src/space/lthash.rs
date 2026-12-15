//! LtHash homomorphic set-hash digest over `Z_65536^1024` using BLAKE3 XOF.
//!
//! State is 2048 bytes (1024 little-endian `u16` lanes). Updating an element
//! expands it to 2048 bytes via BLAKE3 XOF and adds/subtracts each lane modulo
//! 65536 using zero-`unsafe` 64-bit SWAR arithmetic.

use std::fmt;

use crate::cbor::Cid;
use crate::space::SpaceError;
use crate::syntax::{Nsid, RecordKey};

/// Size of an LtHash state buffer in bytes (1024 × `u16` LE lanes).
pub const LTHASH_STATE_SIZE: usize = 2048;

/// Homomorphic set-hash accumulator for ATProto Space repositories.
///
/// Stored behind `Box<[u8; 2048]>` so moving an `LtHash` by value never copies
/// 2 KiB on the stack.
#[derive(Clone, PartialEq, Eq)]
pub struct LtHash {
    state: Box<[u8; LTHASH_STATE_SIZE]>,
}

impl Default for LtHash {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for LtHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = self.digest();
        f.debug_struct("LtHash")
            .field("digest", &data_encoding::HEXLOWER.encode(&digest))
            .finish()
    }
}

impl LtHash {
    /// Create an empty `LtHash` (all 2048 state bytes zero).
    pub fn new() -> Self {
        Self {
            state: Box::new([0u8; LTHASH_STATE_SIZE]),
        }
    }

    /// Resume an `LtHash` from a persisted 2048-byte state slice.
    pub fn from_state(bytes: &[u8]) -> Result<Self, SpaceError> {
        if bytes.len() != LTHASH_STATE_SIZE {
            return Err(SpaceError::InvalidLtHashState(bytes.len()));
        }
        let mut state = Box::new([0u8; LTHASH_STATE_SIZE]);
        state.copy_from_slice(bytes);
        Ok(Self { state })
    }

    /// Returns `true` if all 2048 bytes of the state are zero.
    pub fn is_empty(&self) -> bool {
        self.state.iter().all(|&b| b == 0)
    }

    /// Add a record `(collection, rkey, cid)` to the set hash.
    ///
    /// Formats `"{collection}/{rkey}/{cid}"` on the stack with zero heap
    /// allocations for typical lengths (≤ 1024 bytes).
    pub fn add(&mut self, collection: &Nsid, rkey: &RecordKey, cid: &Cid) {
        self.mix_record(collection, rkey, cid, true);
    }

    /// Remove a record `(collection, rkey, cid)` from the set hash.
    pub fn remove(&mut self, collection: &Nsid, rkey: &RecordKey, cid: &Cid) {
        self.mix_record(collection, rkey, cid, false);
    }

    /// Add raw element bytes to the set hash.
    pub fn add_bytes(&mut self, input: &[u8]) {
        let mut expanded = [0u8; LTHASH_STATE_SIZE];
        blake3::Hasher::new()
            .update(input)
            .finalize_xof()
            .fill(&mut expanded);
        mix_lanes::<true>(&mut self.state, &expanded);
    }

    /// Remove raw element bytes from the set hash.
    pub fn remove_bytes(&mut self, input: &[u8]) {
        let mut expanded = [0u8; LTHASH_STATE_SIZE];
        blake3::Hasher::new()
            .update(input)
            .finalize_xof()
            .fill(&mut expanded);
        mix_lanes::<false>(&mut self.state, &expanded);
    }

    /// Compute the 32-byte commit digest: `SHA-256(state)`.
    pub fn digest(&self) -> [u8; 32] {
        crate::cbor::cid::sha256(&*self.state)
    }

    /// Borrow the raw 2048-byte internal state.
    pub fn state(&self) -> &[u8; LTHASH_STATE_SIZE] {
        &self.state
    }

    fn mix_record(&mut self, collection: &Nsid, rkey: &RecordKey, cid: &Cid, add: bool) {
        let coll = collection.as_str().as_bytes();
        let rk = rkey.as_str().as_bytes();
        let cid_b = cid.to_multibase();
        let total = coll.len() + 1 + rk.len() + 1 + cid_b.len();

        let mut expanded = [0u8; LTHASH_STATE_SIZE];
        if total <= 128 {
            let mut stack_buf = [0u8; 128];
            let mut pos = 0;
            stack_buf[pos..pos + coll.len()].copy_from_slice(coll);
            pos += coll.len();
            stack_buf[pos] = b'/';
            pos += 1;
            stack_buf[pos..pos + rk.len()].copy_from_slice(rk);
            pos += rk.len();
            stack_buf[pos] = b'/';
            pos += 1;
            stack_buf[pos..pos + cid_b.len()].copy_from_slice(&cid_b);
            blake3::Hasher::new()
                .update(&stack_buf[..total])
                .finalize_xof()
                .fill(&mut expanded);
        } else {
            let mut hasher = blake3::Hasher::new();
            hasher.update(coll);
            hasher.update(b"/");
            hasher.update(rk);
            hasher.update(b"/");
            hasher.update(&cid_b);
            hasher.finalize_xof().fill(&mut expanded);
        }
        if add {
            mix_lanes::<true>(&mut self.state, &expanded);
        } else {
            mix_lanes::<false>(&mut self.state, &expanded);
        }
    }
}

/// Elementwise `u16` little-endian wrapping addition/subtraction over 1024 lanes.
/// Written over `as_chunks_mut::<2>()` so LLVM auto-vectorizes into SIMD `vpaddw` / `vpsubw`
/// (16–32 lanes per instruction) with zero `unsafe`.
#[inline]
fn mix_lanes<const ADD: bool>(state: &mut [u8; LTHASH_STATE_SIZE], buf: &[u8; LTHASH_STATE_SIZE]) {
    let (dst_lanes, _) = state.as_chunks_mut::<2>();
    let (src_lanes, _) = buf.as_chunks::<2>();
    for (dst, src) in dst_lanes.iter_mut().zip(src_lanes) {
        let a = u16::from_le_bytes(*dst);
        let b = u16::from_le_bytes(*src);
        let res = if ADD {
            a.wrapping_add(b)
        } else {
            a.wrapping_sub(b)
        };
        *dst = res.to_le_bytes();
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const EMPTY_DIGEST: &str = "e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad";
    const ONE_TWO_DIGEST: &str = "ae05cb6d224379d9710c290c8529945c5b0e0fde9ead30b9699057ce701c63e7";

    #[test]
    fn empty_state_and_digest() {
        let h = LtHash::new();
        assert!(h.is_empty());
        assert_eq!(h.state(), &[0u8; LTHASH_STATE_SIZE]);
        assert_eq!(data_encoding::HEXLOWER.encode(&h.digest()), EMPTY_DIGEST);
    }

    #[test]
    fn golden_one_two_vector() {
        let mut h = LtHash::new();
        h.add_bytes(b"one");
        h.add_bytes(b"two");
        assert_eq!(data_encoding::HEXLOWER.encode(&h.digest()), ONE_TWO_DIGEST);
    }

    #[test]
    fn commutativity_involution_and_multiset() {
        let mut a = LtHash::new();
        a.add_bytes(b"a");
        assert!(!a.is_empty());
        a.remove_bytes(b"a");
        assert!(a.is_empty());

        let mut ab = LtHash::new();
        ab.add_bytes(b"a");
        ab.add_bytes(b"b");
        let mut ba = LtHash::new();
        ba.add_bytes(b"b");
        ba.add_bytes(b"a");
        assert_eq!(ab, ba);
        assert_eq!(ab.digest(), ba.digest());

        let mut x = LtHash::new();
        x.add_bytes(b"a");
        let mut y = LtHash::new();
        y.add_bytes(b"b");
        assert_ne!(x, y);

        // Multiset: adding twice does not cancel out.
        let mut mm = LtHash::new();
        mm.add_bytes(b"a");
        mm.add_bytes(b"a");
        assert!(!mm.is_empty());
        mm.remove_bytes(b"a");
        assert_eq!(mm, x);
    }

    #[test]
    fn from_state_and_clone_isolation() {
        let mut h = LtHash::new();
        h.add_bytes(b"one");
        h.add_bytes(b"two");
        let resumed = LtHash::from_state(h.state()).unwrap();
        assert_eq!(h, resumed);

        let mut cloned = h.clone();
        cloned.add_bytes(b"three");
        assert_ne!(h, cloned);

        assert!(matches!(
            LtHash::from_state(&[0u8; 32]),
            Err(SpaceError::InvalidLtHashState(32))
        ));
    }

    #[test]
    fn record_add_remove_matches_formatted_bytes() {
        let coll: Nsid = "app.bsky.feed.post".parse().unwrap();
        let rkey: RecordKey = "3jui7kd54zh2y".parse().unwrap();
        let cid = Cid::compute(crate::cbor::Codec::Drisl, b"\xa0");

        let mut a = LtHash::new();
        a.add(&coll, &rkey, &cid);
        let mut b = LtHash::new();
        b.add_bytes(format!("{coll}/{rkey}/{cid}").as_bytes());
        assert_eq!(a, b);
        a.remove(&coll, &rkey, &cid);
        assert!(a.is_empty());
    }

    fn mix_scalar(state: &mut [u8; LTHASH_STATE_SIZE], buf: &[u8; LTHASH_STATE_SIZE], add: bool) {
        for (dst, src) in state.chunks_exact_mut(2).zip(buf.chunks_exact(2)) {
            let a = u16::from_le_bytes([dst[0], dst[1]]);
            let b = u16::from_le_bytes([src[0], src[1]]);
            let r = if add {
                a.wrapping_add(b)
            } else {
                a.wrapping_sub(b)
            };
            dst.copy_from_slice(&r.to_le_bytes());
        }
    }

    fn fill_from_seed(mut seed: u64) -> [u8; LTHASH_STATE_SIZE] {
        let mut out = [0u8; LTHASH_STATE_SIZE];
        for chunk in out.chunks_exact_mut(8) {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes());
        }
        out
    }

    #[test]
    fn swar_matches_scalar_exhaustive_lane_boundaries() {
        const BOUNDARY: &[u16] = &[
            0x0000, 0x0001, 0x00ff, 0x0100, 0x7fff, 0x8000, 0xfeff, 0xff00, 0xfffe, 0xffff,
        ];
        // Pack every pair of boundary u16 values across all four lanes of each
        // u64 word to exercise every carry/borrow boundary in one pass.
        let mut s_swar = [0u8; LTHASH_STATE_SIZE];
        let mut b = [0u8; LTHASH_STATE_SIZE];
        let mut lane = 0usize;
        for &x in BOUNDARY {
            for &y in BOUNDARY {
                for shift in 0..4 {
                    let idx = ((lane + shift) % (LTHASH_STATE_SIZE / 2)) * 2;
                    s_swar[idx..idx + 2].copy_from_slice(&x.to_le_bytes());
                    b[idx..idx + 2].copy_from_slice(&y.to_le_bytes());
                }
                lane += 1;
            }
        }
        for add in [true, false] {
            let mut got = s_swar;
            let mut want = s_swar;
            if add {
                mix_lanes::<true>(&mut got, &b);
            } else {
                mix_lanes::<false>(&mut got, &b);
            }
            mix_scalar(&mut want, &b, add);
            assert_eq!(got, want, "add={add}");
        }
    }

    fn boundary_u16() -> impl Strategy<Value = u16> {
        prop_oneof![
            Just(0x0000u16),
            Just(0x0001u16),
            Just(0x00ffu16),
            Just(0x0100u16),
            Just(0x7fffu16),
            Just(0x8000u16),
            Just(0xfffeu16),
            Just(0xffffu16),
            any::<u16>(),
        ]
    }

    proptest! {
        #[test]
        fn swar_matches_scalar_across_lane_boundaries(
            init_seed in any::<u64>(),
            delta_seed in any::<u64>(),
            overrides in prop::collection::vec((0..(LTHASH_STATE_SIZE / 2), boundary_u16(), boundary_u16()), 0..16),
            add in any::<bool>(),
        ) {
            let mut s_swar = fill_from_seed(init_seed);
            let mut b = fill_from_seed(delta_seed);
            for (lane, x, y) in overrides {
                let off = lane * 2;
                s_swar[off..off + 2].copy_from_slice(&x.to_le_bytes());
                b[off..off + 2].copy_from_slice(&y.to_le_bytes());
            }
            let mut s_scalar = s_swar;

            if add {
                mix_lanes::<true>(&mut s_swar, &b);
            } else {
                mix_lanes::<false>(&mut s_swar, &b);
            }
            mix_scalar(&mut s_scalar, &b, add);
            prop_assert_eq!(s_swar, s_scalar);
        }
    }
}
