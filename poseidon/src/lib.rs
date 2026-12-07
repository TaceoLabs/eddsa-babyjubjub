//! Poseidon permutation methods, based on the original publication [eprint.iacr.org/2019/458](https://eprint.iacr.org/2019/458).
//!
//! This crate provides pure-Rust, minimal APIs to compute the Poseidon permutation (not hash) on all supported state sizes (`t2`, `t3`, `t4`, `t8`, `t12`, `t16`).
//!
//! Supported fields are the scalar fields of `bn254` and `bls12_381`, each behind a feature of the same name (`bn254`, `bls12-381`).
//!
//! Round numbers, round constants and MDS matrices are the output of the official Poseidon [parameter generation script](https://extgit.isec.tugraz.at/krypto/hadeshash/-/blob/master/code/generate_params_poseidon.sage).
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
//!
//! This crate is suitable for cryptographic circuits, SNARKs, and low-level integrations requiring only the permutation (not hashing).

#[cfg(feature = "bls12-381")]
pub mod bls12_381;
#[cfg(feature = "bn254")]
pub mod bn254;
mod perm;
#[cfg(all(
    test,
    any(feature = "bn254", feature = "bls12-381"),
    any(
        feature = "t2",
        feature = "t3",
        feature = "t4",
        feature = "t8",
        feature = "t12",
        feature = "t16"
    )
))]
mod test_utils;
