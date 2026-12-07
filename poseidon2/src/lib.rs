//! Poseidon2 permutation methods, based on [eprint.iacr.org/2023/323](https://eprint.iacr.org/2023/323).
//!
//! This crate provides efficient, pure-Rust, minimal APIs to compute the Poseidon2 permutation (not hash) on all supported state sizes (`t2`, `t3`, `t4`, `t8`, `t12`, `t16`).
//!
//! Supported fields are the scalar fields of `bn254` and `bls12_381`, each behind a feature of the same name (`bn254`, `bls12-381`).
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
