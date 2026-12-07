//! Curve aliases for the test suites.
//!
//! Every test file is written against the names `Config`, `Curve`, `Affine`, `BaseField` and
//! `ScalarField` brought in by `use super::curve::*;` and is mounted once per enabled curve, inside
//! a wrapper module that points `curve` at one of the modules below.

#![allow(
    dead_code,
    reason = "not every curve alias is used by the shared suites"
)]

/// Baby Jubjub.
#[cfg(feature = "babyjubjub")]
pub(crate) mod babyjubjub {
    pub(crate) type Config = ark_babyjubjub::EdwardsConfig;
    pub(crate) type Curve = ark_ec::twisted_edwards::Projective<Config>;
    pub(crate) type Affine = ark_ec::twisted_edwards::Affine<Config>;
    pub(crate) type BaseField = ark_babyjubjub::Fq;
    pub(crate) type ScalarField = ark_babyjubjub::Fr;
}

/// Jubjub.
#[cfg(feature = "jubjub")]
pub(crate) mod jubjub {
    pub(crate) type Config = ark_ed_on_bls12_381::JubjubConfig;
    pub(crate) type Curve = ark_ec::twisted_edwards::Projective<Config>;
    pub(crate) type Affine = ark_ec::twisted_edwards::Affine<Config>;
    pub(crate) type BaseField = ark_ed_on_bls12_381::Fq;
    pub(crate) type ScalarField = ark_ed_on_bls12_381::Fr;
}
