//! Two-Nonce Combination for Threshold `EdDSA`
//!
//! This module derives the full signing randomness `r = d + e*b` from the aggregated two-nonce
//! commitments, where the binding factor `b` is a hash over the caller-supplied context, the
//! contributing parties, the public key, both nonce commitments, and the message.
//!
//! Binding the randomness to all of these inputs is what makes concurrent signing sessions safe,
//! as required by Frost3. Frost3's security does not rely on the context: the fresh nonce
//! commitments already make the preimage unique per session. The context is an agreement check —
//! participants that disagree on it derive different binding factors, so the session aborts
//! instead of producing a signature.

use ark_ec::{CurveGroup, twisted_edwards::Affine};
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use eddsa::{EdDSACurve, EdDSAPublicKey};
use std::num::NonZeroU16;

pub(crate) const FROST_3_NONCE_COMBINER_LABEL: &[u8] = b"FROST_3_NONCE_COMBINER";

pub(crate) struct CombineTwoNonceRandomnessArgs<'a, C: EdDSACurve> {
    pub(crate) context: &'a [u8],
    pub(crate) message: C::BaseField,
    pub(crate) public_key: EdDSAPublicKey<C>,
    pub(crate) d: Affine<C>,
    pub(crate) e: Affine<C>,
    pub(crate) parties: &'a [NonZeroU16],
}

/// Combines the two-nonce randomness shares into the full randomness used in the challenge.
/// Returns (r, b) where r = d + e*b
#[allow(
    clippy::needless_pass_by_value,
    reason = "This method should consume the args"
)]
pub(crate) fn combine_two_nonce_randomness<C: EdDSACurve>(
    args: CombineTwoNonceRandomnessArgs<'_, C>,
) -> (Affine<C>, C::ScalarField) {
    let CombineTwoNonceRandomnessArgs {
        context,
        message,
        public_key,
        d,
        e,
        parties,
    } = args;
    let mut hasher = blake3::Hasher::new();
    hasher.update(FROST_3_NONCE_COMBINER_LABEL);
    // The context and the signer set are the variable-length fields in the preimage, so each is
    // length-prefixed: without the prefixes, injectivity would rely on every following field
    // staying fixed-width.
    hasher.update(
        &u64::try_from(context.len())
            .expect("context length fits into u64")
            .to_be_bytes(),
    );
    hasher.update(context);
    hasher.update(
        &u64::try_from(parties.len())
            .expect("signer set length fits into u64")
            .to_be_bytes(),
    );
    for party in parties {
        hasher.update(&party.get().to_be_bytes());
    }
    // serialize the Affine points and the message in canonical compressed form, writing
    // directly into the hasher
    public_key
        .pk
        .serialize_compressed(&mut hasher)
        .expect("can serialize point into the hasher");
    d.serialize_compressed(&mut hasher)
        .expect("can serialize point into the hasher");
    e.serialize_compressed(&mut hasher)
        .expect("can serialize point into the hasher");
    message
        .serialize_compressed(&mut hasher)
        .expect("can serialize field into the hasher");

    let mut hash_output = hasher.finalize_xof();

    // We use 64 bytes to have enough statistical security against modulo bias
    let mut unreduced_b = [0u8; 64];
    hash_output.fill(&mut unreduced_b);

    let b = C::ScalarField::from_le_bytes_mod_order(&unreduced_b);
    let r = d + e * b;
    (r.into_affine(), b)
}

#[cfg(all(test, feature = "babyjubjub"))]
mod tests {
    use super::*;
    use crate::test_curves::babyjubjub::{Affine, BaseField, ScalarField};
    use ark_ec::AffineRepr;
    use ark_ff::MontFp;

    #[test]
    fn binding_transcript_is_stable() {
        let g = Affine::generator();
        let parties = [
            NonZeroU16::new(1).expect("non-zero"),
            NonZeroU16::new(2).expect("non-zero"),
        ];
        let (r, b) = combine_two_nonce_randomness(CombineTwoNonceRandomnessArgs {
            context: b"ctx",
            message: BaseField::from(42u64),
            public_key: EdDSAPublicKey { pk: g },
            d: (g * ScalarField::from(2u64)).into_affine(),
            e: (g * ScalarField::from(3u64)).into_affine(),
            parties: &parties,
        });
        let expected_r = Affine::new(
            MontFp!(
                "14385737250822514423224954936137760739328713262034816982358894746263989160643"
            ),
            MontFp!(
                "17131451650304905605784970756209749255278386629307089961074765903928338913467"
            ),
        );
        let expected_b: ScalarField =
            MontFp!("386587552328518736354747659993309056997776297328417208901381905974472922566");
        assert_eq!(r, expected_r, "the combined nonce must not change");
        assert_eq!(b, expected_b, "the binding factor must not change");
    }
}
