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
///
/// # Requirements
///
/// An implementation must meet the following, which the type system does not check:
///
/// - Compressed points and scalars serialize to exactly 32 bytes each. The byte encodings
///   (`to_compressed_bytes` / `from_compressed_bytes`) are fixed at 32 bytes for a public key and
///   64 bytes for a signature and return an error otherwise.
/// - `GENERATOR` generates the prime-order subgroup.
/// - The addition law is complete. The nonce point `R` of a signature only has to lie on the
///   curve, not in the prime-order subgroup, so verification adds points outside the subgroup.
/// - The base field is large enough for the bias bound documented on
///   [`convert_base_to_scalar`](crate::convert_base_to_scalar) to be negligible.
/// - An override of [`mul_by_cofactor`](EdDSACurve::mul_by_cofactor) returns exactly
///   `p * COFACTOR` for every point.
///
/// Key derivation takes 32 bytes of hash output, fixes five of their bits (251 bits remain free)
/// and reduces the result modulo the subgroup order, so a secret key carries at most about 251
/// bits of entropy whatever the size of the scalar field.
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

/// Baby Jubjub, the twisted Edwards curve over the BN254 scalar field.
///
/// Scalar multiplication uses the hardened Montgomery ladder of `taceo-ark-babyjubjub`, which
/// performs the same sequence of group operations for every scalar. This is a best-effort
/// mitigation against timing side channels, not a constant-time guarantee.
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
