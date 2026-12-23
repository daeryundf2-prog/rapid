//! rapid-memscan: the residue-memory scan of Rapid's KakaoTalk memory analyses in Rust.
//!
//! Mirrors the Python reference in `rapidtriage/core/kakaotalk_residue_memory.py` and the
//! pattern searches of `rapidtriage/core/kakaotalk.py`:
//!
//! * [`residue`]: bounded, overlapping segments of hiberfil.sys (Windows 8+ compression sets,
//!   decompressed on several threads) and of raw page files, with the page map of each segment;
//! * [`xpress_huffman`] / [`xpress_lz77`]: the [MS-XCA] decompressors, same output and errors;
//! * [`scan`]: every pattern the residue analyses search for, plus SQLCipher key literals, found
//!   in one Aho-Corasick pass over a segment.
//!
//! The PyO3 layer (`--features python`, module `rapid_memscan_native`) releases the GIL for every
//! read, decompression and scan. The Python analyses run on the segments and offsets it returns,
//! so both engines produce the same rows (tests/test_memscan_rust_parity.py).

pub mod residue;
pub mod scan;
pub mod strings;
pub mod xpress_huffman;
pub mod xpress_lz77;

#[cfg(feature = "python")]
mod py;
#[cfg(feature = "python")]
#[path = "../../rapid-collect/src/pypath.rs"]
mod pypath;

/// Bumped whenever the Python-facing API changes; must equal `MEMSCAN_NATIVE_ABI_VERSION` in
/// `rapidtriage/core/memscan.py`.
// 2: ResidueReader.failed_read (a build without it must not load).
// 3 was used independently for string extraction and short-read reporting.
// 4 requires both interfaces.
pub const ABI_VERSION: u32 = 4;
