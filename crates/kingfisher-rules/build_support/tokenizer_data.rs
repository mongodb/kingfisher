// Shared by the maintainer vocabulary generator and the runtime loader.
//
// Format `KFBPE\x02`:
//   - MAGIC (6 bytes)
//   - MERGEABLE_RANKS (u32 LE)
//   - BASE_RANKS single-byte tokens in rank order (256 bytes)
//   - Tiered-encoded left ranks for merges BASE_RANKS..MERGEABLE_RANKS
//   - Tiered-encoded right ranks for merges BASE_RANKS..MERGEABLE_RANKS
//
// Each tiered stream of `n` values in 0..131072 stores:
//   - `tiers`: `(n + 3) / 4` bytes, 2 bits per value (LSB first):
//       0 => `< 256` (lo byte only)
//       1 => `256..4096` (lo byte + 4-bit high nibble)
//       2 => `4096..65536` (lo byte + 8-bit high byte)
//       3 => `65536..131072` (lo byte + 8-bit `((v - 65536) >> 8)`)
//   - `lo`: `n` bytes (`v & 0xff`)
//   - `t1_hi`: `(count_t1 + 1) / 2` packed nibbles (low nibble first)
//   - `t2_hi`: `count_t2` bytes
//   - `t3_hi`: `count_t3` bytes
pub const MAGIC: &[u8] = b"KFBPE\x02";
pub const BASE_RANKS: u32 = 256;
pub const MERGEABLE_RANKS: u32 = 100_256;
