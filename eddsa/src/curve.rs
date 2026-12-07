//! The [`EdDSACurve`] trait, which selects the twisted Edwards curve an `EdDSA` key or signature
//! lives on, and its implementations.

use ark_ec::{
    PrimeGroup,
    twisted_edwards::{Projective, TECurveConfig},
};
use ark_ff::PrimeField;

/// A twisted Edwards curve that `EdDSA` signatures can be computed over.
///
/// The curve also fixes the hash used for the Fiat-Shamir challenge: a Poseidon2 permutation of
/// width 8 over the curve's base field.
pub trait EdDSACurve: TECurveConfig<BaseField: PrimeField> {
    /// Poseidon2 permutation of width 8 over the curve's base field.
    fn poseidon2_t8(state: [Self::BaseField; 8]) -> [Self::BaseField; 8];

    /// Multiplies a point by the curve's cofactor.
    ///
    /// The default is correct for any curve. An implementation may override it with a faster
    /// equivalent, but the override must return exactly `p * COFACTOR` for every point,
    /// including points outside the prime-order subgroup.
    fn mul_by_cofactor(p: Projective<Self>) -> Projective<Self> {
        p.mul_bigint(Self::COFACTOR)
    }
}

#[cfg(feature = "babyjubjub")]
impl EdDSACurve for ark_babyjubjub::EdwardsConfig {
    fn poseidon2_t8(state: [Self::BaseField; 8]) -> [Self::BaseField; 8] {
        poseidon2::bn254::t8::permutation(&state)
    }

    fn mul_by_cofactor(mut p: Projective<Self>) -> Projective<Self> {
        // the cofactor of this curve is 8, so three doublings
        ark_ff::AdditiveGroup::double_in_place(&mut p);
        ark_ff::AdditiveGroup::double_in_place(&mut p);
        ark_ff::AdditiveGroup::double_in_place(&mut p);
        p
    }
}

/// Jubjub, the twisted Edwards curve over the BLS12-381 scalar field.
///
/// Scalar multiplication on Jubjub is variable time: `ark-ed-on-bls12-381` uses the arkworks
/// default implementation, so the running time of signing and key derivation depends on the
/// secret scalars.
#[cfg(feature = "jubjub")]
impl EdDSACurve for ark_ed_on_bls12_381::JubjubConfig {
    fn poseidon2_t8(state: [Self::BaseField; 8]) -> [Self::BaseField; 8] {
        poseidon2::bls12_381::t8::permutation(&state)
    }

    fn mul_by_cofactor(mut p: Projective<Self>) -> Projective<Self> {
        // the cofactor of this curve is 8, so three doublings
        ark_ff::AdditiveGroup::double_in_place(&mut p);
        ark_ff::AdditiveGroup::double_in_place(&mut p);
        ark_ff::AdditiveGroup::double_in_place(&mut p);
        p
    }
}
