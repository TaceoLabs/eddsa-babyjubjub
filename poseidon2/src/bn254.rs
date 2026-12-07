//! Poseidon2 permutation methods for the `bn254` field, based on [eprint.iacr.org/2023/323](https://eprint.iacr.org/2023/323).
//!
//! This module provides efficient, pure-Rust, minimal APIs to compute the Poseidon2 permutation (not hash) on all supported state sizes (`t2`, `t3`, `t4`, `t8`, `t12`, `t16`).
//!
//! As specified in the paper, the S-box for `bn254` is defined as:
//! $$ x^5 $$
//!
//! Parameters are compatible with the original Poseidon2 [parameter generation script](https://github.com/HorizenLabs/poseidon2/blob/main/poseidon2_rust_params.sage).
//!
//! # Examples
//!
//! ```ignore
//! let mut state = [...];
//! poseidon2::bn254::t4::permutation(&state);
//! poseidon2::bn254::t4::permutation_in_place(&mut state);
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
