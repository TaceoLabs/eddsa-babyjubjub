//! Tests for the `EdDSA` scheme.
//!
//! `suite.rs` holds the curve-independent tests. It is written against the names `Config`,
//! `Curve`, `Affine`, `BaseField` and `ScalarField` from `super::curve` and is mounted once per
//! enabled curve, inside a wrapper module that defines those aliases. Known-answer tests with
//! literal values live in one file per curve.

// `#[path = "."]` keeps nested `#[path]` lookups in `tests/` instead of `tests/babyjubjub/`.
#[cfg(feature = "babyjubjub")]
#[path = "."]
mod babyjubjub {
    mod curve {
        #![allow(
            dead_code,
            reason = "not every curve alias is used by the shared suite"
        )]
        pub(super) type Config = ark_babyjubjub::EdwardsConfig;
        pub(super) type Curve = ark_babyjubjub::EdwardsProjective;
        pub(super) type Affine = ark_babyjubjub::EdwardsAffine;
        pub(super) type BaseField = ark_babyjubjub::Fq;
        pub(super) type ScalarField = ark_babyjubjub::Fr;
    }

    #[path = "suite.rs"]
    pub(super) mod suite;
}

#[cfg(feature = "babyjubjub")]
mod babyjubjub_kat;
