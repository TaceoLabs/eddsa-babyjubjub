//! `EdDSA` signatures over twisted Edwards curves, using Poseidon2 as the internal hash function for the Fiat-Shamir transform.
//!
//! The curve is selected by a type parameter implementing [`EdDSACurve`]. Enable the
//! `babyjubjub` feature for Baby Jubjub (see the `babyjubjub` module) and the `jubjub` feature
//! for Jubjub (see the `jubjub` module). Both are on by default.
//!
//! Side channels: Baby Jubjub scalar multiplication uses the Montgomery ladder of
//! `taceo-ark-babyjubjub`, a best-effort mitigation rather than a constant-time guarantee. Jubjub
//! uses the variable-time default of `ark-ed-on-bls12-381`.

mod curve;
pub mod point_serde;

pub use curve::EdDSACurve;

use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

use ark_ec::{AffineRepr, CurveGroup, twisted_edwards::Affine};
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `EdDSA` over the Baby Jubjub curve.
#[cfg(feature = "babyjubjub")]
pub mod babyjubjub {
    /// The Baby Jubjub curve configuration.
    pub type Config = ark_babyjubjub::EdwardsConfig;
    /// The base field of Baby Jubjub (the BN254 scalar field), the type of a message.
    pub type BaseField = ark_babyjubjub::Fq;
    /// The scalar field of Baby Jubjub, the field of the prime-order subgroup.
    pub type ScalarField = ark_babyjubjub::Fr;
    /// A Baby Jubjub point in affine coordinates.
    pub type Affine = ark_babyjubjub::EdwardsAffine;
    /// A Baby Jubjub `EdDSA` private key.
    pub type PrivateKey = crate::EdDSAPrivateKey<Config>;
    /// A Baby Jubjub `EdDSA` public key.
    pub type PublicKey = crate::EdDSAPublicKey<Config>;
    /// A Baby Jubjub `EdDSA` signature.
    pub type Signature = crate::EdDSASignature<Config>;
}

/// `EdDSA` over the Jubjub curve.
///
/// Scalar multiplication on Jubjub is variable time, see the [`EdDSACurve`] implementation for
/// [`ark_ed_on_bls12_381::JubjubConfig`].
#[cfg(feature = "jubjub")]
pub mod jubjub {
    /// The Jubjub curve configuration.
    pub type Config = ark_ed_on_bls12_381::JubjubConfig;
    /// The base field of Jubjub (the BLS12-381 scalar field), the type of a message.
    pub type BaseField = ark_ed_on_bls12_381::Fq;
    /// The scalar field of Jubjub, the field of the prime-order subgroup.
    pub type ScalarField = ark_ed_on_bls12_381::Fr;
    /// A Jubjub point in affine coordinates.
    pub type Affine = ark_ed_on_bls12_381::EdwardsAffine;
    /// A Jubjub `EdDSA` private key.
    pub type PrivateKey = crate::EdDSAPrivateKey<Config>;
    /// A Jubjub `EdDSA` public key.
    pub type PublicKey = crate::EdDSAPublicKey<Config>;
    /// A Jubjub `EdDSA` signature.
    pub type Signature = crate::EdDSASignature<Config>;
}

/// A private key for the `EdDSA` signature scheme.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EdDSAPrivateKey<C: EdDSACurve>([u8; 32], PhantomData<fn() -> C>);

impl<C: EdDSACurve> Clone for EdDSAPrivateKey<C> {
    fn clone(&self) -> Self {
        Self(self.0, PhantomData)
    }
}

impl<C: EdDSACurve> EdDSAPrivateKey<C> {
    /// Create a private key from a 32-byte array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes, PhantomData)
    }

    /// Expose the private key as a byte array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Generate a random private key using the given RNG.
    pub fn random<R: Rng + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes, PhantomData)
    }

    /// Hash the private key using Blake3 to derive the actual signing key.
    /// Low 32 bytes are used to derive the scalar signing key.
    /// High 32 bytes are used to derive the nonce.
    fn hash_blake(&self) -> Zeroizing<[u8; 64]> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.0);
        let mut r = hasher.finalize_xof();
        let mut output = Zeroizing::new([0u8; 64]); // 512 bits to get no bias when doing mod reduction
        r.fill(output.as_mut_slice());
        output
    }

    /// Panics if input is less than 32 bytes.
    ///
    /// The pruning below keeps the exact bytes of the original `BabyJubJub` implementation, because
    /// changing them would change every existing key. The clearing of the low three bits is an
    /// Ed25519-style convention inherited from cofactor 8 and has no security role here on any
    /// curve: the scalar is reduced modulo the prime subgroup order and only ever multiplies the
    /// prime-order generator, so no small-subgroup component can arise.
    fn derive_sk(input: &[u8]) -> Zeroizing<C::ScalarField> {
        let sk_buf = {
            let mut buf = Zeroizing::new([0u8; 32]);
            buf.copy_from_slice(&input[0..32]);
            // prune buffer (the result is reduced modulo the subgroup order below)
            // clear the three lowest bits
            buf[0] &= 0xF8;
            // clear bit 255
            buf[31] &= 0x7F;
            // set bit 254
            buf[31] |= 0x40;
            buf
        };
        Zeroizing::new(C::ScalarField::from_le_bytes_mod_order(sk_buf.as_slice()))
    }

    /// Derive the public key corresponding to this private key.
    #[must_use]
    pub fn public(&self) -> EdDSAPublicKey<C> {
        let out = self.hash_blake();
        let sk = Self::derive_sk(out.as_slice());
        let pk = (Affine::<C>::generator() * *sk).into_affine();
        EdDSAPublicKey { pk }
    }

    /// This function produces a nonce deterministically from the message and the secret key.
    ///
    /// This is a standard technique to avoid nonce reuse and to make the signature deterministic.
    fn deterministic_nonce(
        message: C::BaseField,
        sk: &C::ScalarField,
    ) -> Zeroizing<C::ScalarField> {
        // We hash the private key and the message to produce the nonce r
        let mut hasher = blake3::Hasher::new();
        hasher.update(&Zeroizing::new(sk.into_bigint().to_bytes_le()));
        hasher.update(&message.into_bigint().to_bytes_le());
        let mut r = hasher.finalize_xof();
        let mut output = Zeroizing::new([0u8; 64]); // 512 bits to get no bias when doing mod reduction
        r.fill(output.as_mut_slice());
        Zeroizing::new(C::ScalarField::from_le_bytes_mod_order(output.as_slice()))
    }

    /// Sign a message (a `BaseField` element) with the given secret key (a `ScalarField` element).
    ///
    /// The message should be hashed to a `BaseField` element if it is not encodable as one before signing.
    #[must_use]
    pub fn sign(&self, message: C::BaseField) -> EdDSASignature<C> {
        let out = self.hash_blake();
        let sk = Self::derive_sk(out.as_slice());
        let nonce_secret = Zeroizing::new(C::ScalarField::from_le_bytes_mod_order(&out[32..64]));

        let r = Self::deterministic_nonce(message, &nonce_secret);
        let nonce_r = Affine::<C>::generator() * *r;

        let pk = Affine::<C>::generator() * *sk;
        let challenge = challenge_hash::<C>(message, nonce_r.into_affine(), pk.into_affine());
        let c = convert_base_to_scalar::<C>(challenge);
        // s = r + c * sk, computed in place so that no secret intermediate is left behind
        let mut s = *sk;
        s *= c;
        s += *r;

        EdDSASignature {
            r: nonce_r.into_affine(),
            s,
        }
    }
}

/// A public key for the `EdDSA` signature scheme over the curve `C`.
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
#[allow(
    clippy::exhaustive_structs,
    reason = "Only wraps the inner Affine point - not planned to add something"
)]
pub struct EdDSAPublicKey<C: EdDSACurve> {
    /// The public key point on the curve.
    #[serde(with = "point_serde::affine")]
    pub pk: Affine<C>,
}

impl<C: EdDSACurve> fmt::Debug for EdDSAPublicKey<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdDSAPublicKey")
            .field("pk", &self.pk)
            .finish()
    }
}

impl<C: EdDSACurve> Clone for EdDSAPublicKey<C> {
    fn clone(&self) -> Self {
        Self { pk: self.pk }
    }
}

impl<C: EdDSACurve> PartialEq for EdDSAPublicKey<C> {
    fn eq(&self, other: &Self) -> bool {
        self.pk == other.pk
    }
}

impl<C: EdDSACurve> Eq for EdDSAPublicKey<C> {}

impl<C: EdDSACurve> Hash for EdDSAPublicKey<C> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.pk.hash(state);
    }
}

impl<C: EdDSACurve> EdDSAPublicKey<C> {
    /// Verify the signature against the given message and public key.
    ///
    /// This verification function follows <https://eprint.iacr.org/2020/1244.pdf> to avoid common pitfalls.
    /// In particular, this uses a so-called "cofactored" verification, such that batched signature verification is possible.
    ///
    /// The only assumption is that both the public key and the nonce point R are canonical, i.e., their encoding is using valid field elements, which must be checked during deserialization.
    #[must_use]
    pub fn verify(&self, message: C::BaseField, signature: &EdDSASignature<C>) -> bool {
        // 1. Reject the signature if s not in [0, L-1]
        // This check is required to prevent malleability of the signature by using a different s, such as s + L, if s is given as a BaseField element.
        // This is the case in circom, where the check must be performed explicitly.
        // In Rust, however, signature.s is a ScalarField element, so the type system already guarantees that s is canonical, i.e., in [0, L-1], and no explicit check is needed.
        // All deserialization routines need to ensure that only canonical field elements are accepted.

        // 2. Reject the signature if the public key A is a small order point.
        // The following checks are sufficient for this: they reject the identity and every point outside the prime-order subgroup.
        // The check for R is not strictly necessary for security.
        if self.pk.is_zero()
            || !self.pk.is_on_curve()
            || !self.pk.is_in_correct_subgroup_assuming_on_curve()
            || !signature.r.is_on_curve()
        {
            return false;
        }
        // 3. Reject the signature if A or R are non-canonical. We do not do this directly here, instead leaving this to the rust type system which ensure that the field elements are canonical.
        // All deserialization routines need to ensure that only canonical field elements are accepted.

        // 4. Compute the hash and reduce it mod the scalar field order L
        let challenge = challenge_hash::<C>(message, signature.r, self.pk);
        let c = convert_base_to_scalar::<C>(challenge);
        // 5. Accept if h*(s*G) = h*R + h*(c*Pk), where h is the cofactor
        // Implemented by checking that h*(s*G - R - c*Pk) = 0, according to Section 4 of the above paper.
        let v = (Affine::<C>::generator() * signature.s) - signature.r - (self.pk * c);
        // multiply by the cofactor
        C::mul_by_cofactor(v).is_zero()
    }

    /// Serialize the public key to a compressed byte array.
    ///
    /// # Errors
    /// Returns an error if the public key point fails to serialize or its compressed encoding is
    /// not exactly 32 bytes long.
    pub fn to_compressed_bytes(&self) -> eyre::Result<[u8; 32]> {
        let mut buf = Vec::new();
        self.pk.serialize_compressed(&mut buf)?;
        eyre::ensure!(
            buf.len() == 32,
            "compressed public key is {} bytes long, expected 32",
            buf.len()
        );
        let mut bytes = [0u8; 32];
        bytes[0..32].copy_from_slice(&buf[0..32]);
        Ok(bytes)
    }

    /// Parse the public key from a byte array with the point in compressed format.
    ///
    /// # Errors
    /// Returns an error if `bytes` does not encode a valid compressed curve point.
    pub fn from_compressed_bytes(bytes: [u8; 32]) -> eyre::Result<Self> {
        let pk = Affine::<C>::deserialize_compressed(&bytes[0..32])?;
        Ok(Self { pk })
    }
}

/// An `EdDSA` signature on the curve `C`, using Poseidon2 as the internal hash function for the Fiat-Shamir transform.
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
#[allow(
    clippy::exhaustive_structs,
    reason = "Only wraps the inner Affine point and ScalarField - not planned to add something"
)]
pub struct EdDSASignature<C: EdDSACurve> {
    /// The nonce point of the signature.
    ///
    /// Only required to be on the curve, not in the prime-order subgroup.
    #[serde(with = "point_serde::affine_on_curve")]
    pub r: Affine<C>,
    /// The scalar part of the signature.
    #[serde(with = "ark_serde_compat::field")]
    pub s: C::ScalarField,
}

impl<C: EdDSACurve> fmt::Debug for EdDSASignature<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdDSASignature")
            .field("r", &self.r)
            .field("s", &self.s)
            .finish()
    }
}

impl<C: EdDSACurve> Clone for EdDSASignature<C> {
    fn clone(&self) -> Self {
        Self {
            r: self.r,
            s: self.s,
        }
    }
}

impl<C: EdDSACurve> PartialEq for EdDSASignature<C> {
    fn eq(&self, other: &Self) -> bool {
        self.r == other.r && self.s == other.s
    }
}

impl<C: EdDSACurve> Eq for EdDSASignature<C> {}

impl<C: EdDSACurve> Hash for EdDSASignature<C> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.r.hash(state);
        self.s.hash(state);
    }
}

impl<C: EdDSACurve> EdDSASignature<C> {
    const CHALL_DS: &[u8] = b"EdDSA Signature";

    // Returns the domain separator for the challenge hash as a field element
    fn get_chall_ds() -> C::BaseField {
        C::BaseField::from_be_bytes_mod_order(Self::CHALL_DS)
    }

    /// Expose the signature as a byte array.
    ///
    /// # Errors
    /// Returns an error if `r` or `s` fail to serialize or their compressed encodings are not
    /// exactly 32 bytes long each.
    pub fn to_compressed_bytes(&self) -> eyre::Result<[u8; 64]> {
        let mut buf = Vec::new();
        self.r.serialize_compressed(&mut buf)?;
        eyre::ensure!(
            buf.len() == 32,
            "compressed nonce point is {} bytes long, expected 32",
            buf.len()
        );
        self.s.serialize_compressed(&mut buf)?;
        eyre::ensure!(
            buf.len() == 64,
            "compressed signature is {} bytes long, expected 64",
            buf.len()
        );
        let mut bytes = [0u8; 64];
        bytes[0..64].copy_from_slice(&buf[0..64]);
        Ok(bytes)
    }

    /// Parse the signature from a byte array.
    ///
    /// The nonce point `R` must decode from a canonical field element and lie on the curve, but
    /// it is not required to lie in the prime-order subgroup: the cofactored verification
    /// equation accepts such signatures.
    ///
    /// # Errors
    /// Returns an error if `bytes` is not the canonical encoding of an on-curve point and a scalar.
    pub fn from_compressed_bytes(bytes: [u8; 64]) -> eyre::Result<Self> {
        // The split at byte 32 relies on 32-byte point and scalar encodings, which the
        // canonicity check below enforces through `to_compressed_bytes`.
        let r = Affine::<C>::deserialize_with_mode(&bytes[0..32], Compress::Yes, Validate::No)?;
        eyre::ensure!(r.is_on_curve(), "signature nonce point is not on the curve");
        let s = C::ScalarField::deserialize_compressed(&bytes[32..64])?;
        let signature = Self { r, s };
        // Points with x = 0 decode under either sign flag; accept only the canonical one.
        eyre::ensure!(
            signature.to_compressed_bytes()? == bytes,
            "signature encoding is not canonical"
        );
        Ok(signature)
    }
}

/// The challenge hash for the `EdDSA` signature scheme, using Poseidon2 as the internal hash function for the Fiat-Shamir transform.
#[must_use]
pub fn challenge_hash<C: EdDSACurve>(
    message: C::BaseField,
    nonce_r: Affine<C>,
    pk: Affine<C>,
) -> C::BaseField {
    C::poseidon2_t8([
        EdDSASignature::<C>::get_chall_ds(), // Domain separator in capacity element
        nonce_r.x,
        nonce_r.y,
        pk.x,
        pk.y,
        message,
        C::BaseField::zero(),
        C::BaseField::zero(),
    ])[1]
}

/// Reduces a base field element modulo the scalar field order.
///
/// This is used only to turn the Fiat-Shamir challenge into a scalar, never for nonces or
/// secret keys. Its input is a Poseidon2 output, modelled as uniform in the base field, and the
/// reduction keeps the result statistically close to uniform in the scalar field, as shown below.
///
/// Let `q` be the base field modulus and `r` the prime subgroup order (the scalar field
/// modulus), and write `q = k * r + d` with `0 <= d < r`. Reducing a uniform element of
/// `[0, q)` modulo `r` hits the `d` smallest residues `k + 1` times and all others `k` times,
/// so the statistical distance to the uniform distribution on `[0, r)` is
/// `d * (r - d) / (q * r) <= min(d, r - d) / q`.
///
/// By Hasse's theorem the group order `h * r` satisfies `|h * r - (q + 1)| <= 2 * sqrt(q)` for
/// any cofactor `h`, so `q` is within `2 * sqrt(q) + 1` of a multiple of `r`. Hence
/// `min(d, r - d) <= 2 * sqrt(q) + 1` and the distance is at most `(2 * sqrt(q) + 1) / q`,
/// about `2 / sqrt(q)`. This holds for every curve and cofactor; for a base field of about
/// 254 bits it is below `2^-125`. The only requirement this function puts on an [`EdDSACurve`]
/// implementation is therefore a large enough base field.
///
/// Worked examples for the supported curves, both with cofactor `h = 8` and computed from the
/// actual moduli:
///
/// - Baby Jubjub: `q` is the BN254 scalar field order (254 bits), `r` has 251 bits, `k = 7`
///   and `r - d = 8r - q = 66147376852503729903521101011770488711` (126 bits), giving a
///   distance of about `2^-127.96`.
/// - Jubjub: `q` is the BLS12-381 scalar field order (255 bits), `r` has 252 bits, so
///   `q ≈ 8r`: `k = 8` and `d = q mod r = 43182373549099571680785400801115150921` (126 bits),
///   giving a distance of about `2^-129.8`.
#[must_use]
pub fn convert_base_to_scalar<C: EdDSACurve>(f: C::BaseField) -> C::ScalarField {
    let bytes = f.into_bigint().to_bytes_le();
    C::ScalarField::from_le_bytes_mod_order(&bytes)
}

#[cfg(test)]
mod tests;
