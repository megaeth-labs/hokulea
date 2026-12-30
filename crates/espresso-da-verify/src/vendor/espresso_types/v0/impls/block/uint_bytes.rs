// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/block/uint_bytes.rs`.
//
// Kept: the `[<$T _from_bytes>]` half of `uint_bytes_impl`, for `usize` and `u32`.
// Removed: `[<$T _to_bytes>]`, `[<$T _max_from_byte_len>]`, `[<$T _fits>]`,
// `bytes_serde_impl` (verification only decodes) and the tests.

use std::mem::size_of;

use paste::paste;

macro_rules! uint_bytes_impl {
        ($T:ty) => {
            paste! {
                /// Deserialize `bytes` in little-endian form into a `$T`, padding with 0
                /// as needed.
                ///
                /// # Panics
                /// If `bytes.len()` is too large to fit into a `$T`.
                pub fn [<$T _from_bytes>]<const BYTE_LEN: usize>(bytes: &[u8]) -> $T {
                    assert!(bytes.len() <= BYTE_LEN, "bytes len {} exceeds BYTE_LEN {BYTE_LEN}", bytes.len());
                    assert!(
                        BYTE_LEN <= size_of::<$T>(),
                        "BYTE_LEN {BYTE_LEN} cannot fit into {}",
                        stringify!($T)
                    );
                    let mut [<$T _bytes>] = [0; size_of::<$T>()];
                    [<$T _bytes>][..bytes.len()].copy_from_slice(bytes);
                    $T::from_le_bytes([<$T _bytes>])
                }
            }
        };
    }

uint_bytes_impl!(usize);
uint_bytes_impl!(u32);
