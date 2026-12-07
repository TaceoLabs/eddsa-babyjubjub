//! Poseidon permutation methods for the scalar field of `bn254`, based on the original publication [eprint.iacr.org/2019/458](https://eprint.iacr.org/2019/458).
//!
//! This module provides pure-Rust, minimal APIs to compute the Poseidon permutation (not hash) on all supported state sizes (`t2`, `t3`, `t4`, `t8`, `t12`, `t16`).
//!
//! The S-box for `bn254` is defined as:
//! $$ x^5 $$
//!
//! Round numbers, round constants and MDS matrices are the output of the official Poseidon [parameter generation script](https://extgit.isec.tugraz.at/krypto/hadeshash/-/blob/master/code/generate_params_poseidon.sage):
//!
//! ```text
//! sage generate_params_poseidon.sage 1 0 254 <t> 5 128 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
//! ```
//!
//! # Compatibility
//!
//! `circomlib` uses older round numbers, where the number of partial rounds is rounded up to a multiple of `t`, which also changes all round constants and the MDS matrix.
//! Only `t2` and `t4` have the same round numbers and are identical to `circomlib`. **All other state sizes are not compatible with `circomlib`.**
//!
//! # Optimized permutation
//!
//! `permutation` and `permutation_in_place` use the optimized partial rounds from Appendix B of the publication: each partial round adds a single round constant and multiplies with a sparse matrix instead of the dense MDS matrix.
//! The tables for this (`OPT_*`) are derived from the MDS matrix and the round constants and are stored next to them.
//! `permutation_plain` and `permutation_plain_in_place` evaluate the permutation exactly as specified, using only the script output, and return the same result.
//!
//! # Examples
//!
//! ```ignore
//! let mut state = [...];
//! poseidon::bn254::t4::permutation(&state);
//! poseidon::bn254::t4::permutation_in_place(&mut state);
//! ```
//! All permutations are feature-gated, so enable only the once you need.

#[cfg(feature = "t12")]
pub mod t12;
#[cfg(feature = "t16")]
pub mod t16;
#[cfg(feature = "t2")]
pub mod t2;
#[cfg(feature = "t3")]
pub mod t3;
#[cfg(feature = "t4")]
pub mod t4;
#[cfg(feature = "t8")]
pub mod t8;
