//! The Aggregator Side of Threshold `EdDSA`
//!
//! This module defines the `EdDSACommitments` struct, which sums the per-party commitment shares
//! of the `d + 1` contributing parties and is used both as the challenge hash input and to combine
//! the received signature shares into the final `EdDSA` signature. It also offers an aggregation
//! with identifiable abort, which pinpoints the parties that contributed a malformed share.

use crate::{
    error::{IdentifiableAbortError, MaliciousPartiesError},
    internal::binding::CombineTwoNonceRandomnessArgs,
    signer::{EdDSASigShare, PartialEdDSACommitments},
};
use ark_ec::{
    AffineRepr, CurveGroup,
    twisted_edwards::{Affine, Projective},
};
use ark_ff::Zero;
use ark_serialize::Valid;
use eddsa::{EdDSACurve, EdDSAPublicKey, EdDSASignature};
use itertools::izip;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::{collections::BTreeMap, fmt, num::NonZeroU16};

/// Aggregated commitments for the distributed `EdDSA` protocol.
///
/// This struct groups the aggregate commitments, to be used as the challenge hash input, together
/// with the participating party identifiers whose shares are recombined via Shamir Lagrange
/// interpolation.
#[derive(Serialize)]
#[serde(bound = "")]
pub struct EdDSACommitments<C: EdDSACurve> {
    #[serde(with = "eddsa::point_serde::affine")]
    /// The aggregated G*d.
    pub(crate) d: Affine<C>,
    #[serde(with = "eddsa::point_serde::affine")]
    /// The aggregated G*e.
    pub(crate) e: Affine<C>,
    /// The parties that contributed to this commitment.
    pub(crate) contributing_parties: Vec<NonZeroU16>,
}

impl<C: EdDSACurve> fmt::Debug for EdDSACommitments<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdDSACommitments")
            .field("d", &self.d)
            .field("e", &self.e)
            .field("contributing_parties", &self.contributing_parties)
            .finish()
    }
}

impl<C: EdDSACurve> Clone for EdDSACommitments<C> {
    fn clone(&self) -> Self {
        Self {
            d: self.d,
            e: self.e,
            contributing_parties: self.contributing_parties.clone(),
        }
    }
}

impl<C: EdDSACurve> EdDSACommitments<C> {
    /// Create an aggregated commitment object from component affine points and party IDs.
    ///
    /// # Errors
    /// Returns an error if a commitment is invalid, or if party IDs are empty, duplicated, or not
    /// canonically ordered.
    pub fn new(d: Affine<C>, e: Affine<C>, parties: Vec<NonZeroU16>) -> eyre::Result<Self> {
        if d.check().is_err() || e.check().is_err() {
            eyre::bail!("commitments must be valid subgroup points");
        }
        Self::validate_party_ids(&parties)?;
        Ok(Self {
            d,
            e,
            contributing_parties: parties,
        })
    }

    /// Returns the parties that contributed to this commitment.
    #[must_use]
    pub fn get_contributing_parties(&self) -> &[NonZeroU16] {
        &self.contributing_parties
    }

    /// Combine all parties' signature shares into a single `EdDSA` signature object.
    ///
    /// Signature shares are matched to the contributing set by their embedded party IDs. The
    /// opaque `context` must be byte-identical to the one every signer passed to
    /// [`crate::EdDSASession::sign_round`]; see there for what it does and does not bind.
    ///
    /// # Errors
    /// Returns an error unless exactly one signature share is supplied for each contributing
    /// party.
    pub fn sign_agg(
        self,
        context: &[u8],
        shares: &[EdDSASigShare<C>],
        message: C::BaseField,
        public_key: EdDSAPublicKey<C>,
    ) -> eyre::Result<EdDSASignature<C>> {
        let shares = self.ordered_shares(shares)?;
        let mut s = C::ScalarField::zero();
        for share in shares {
            s += share.1;
        }
        let (r, _) =
            crate::internal::binding::combine_two_nonce_randomness(CombineTwoNonceRandomnessArgs {
                context,
                message,
                public_key,
                d: self.d,
                e: self.e,
                parties: &self.contributing_parties,
            });

        Ok(EdDSASignature { r, s })
    }

    /// Combine all parties' signature shares into a single `EdDSA` signature object, verifying
    /// each party's contribution individually so that malformed shares can be attributed.
    ///
    /// Signature shares and nonce commitments carry party IDs. Public-key shares are keyed by ID.
    /// Lagrange coefficients are derived internally. The opaque `context` must be byte-identical
    /// to the one every signer passed to [`crate::EdDSASession::sign_round`]; a signer that used a
    /// different context produces an invalid share and is blamed here.
    ///
    /// # Errors
    /// Returns [`IdentifiableAbortError::MaliciousParties`] with the IDs of all parties whose
    /// signature share does not verify against their commitment and their Lagrange-weighted share of
    /// the public key. Returns [`IdentifiableAbortError::InvalidInput`] when the supplied shares,
    /// commitments, or public-key shares do not match the contributing party set, when a public-key
    /// share is not a non-zero point in the prime-order subgroup, or when the inputs do not sum to
    /// the stored aggregate or do not reconstruct the public key — in these cases no share was
    /// validated and no participant may be accused.
    pub fn sign_agg_with_identifiable_abort(
        self,
        context: &[u8],
        shares: &[EdDSASigShare<C>],
        message: C::BaseField,
        public_key: &EdDSAPublicKey<C>,
        x_share_commitments: &BTreeMap<NonZeroU16, Affine<C>>,
        commitments: &[PartialEdDSACommitments<C>],
    ) -> Result<EdDSASignature<C>, IdentifiableAbortError> {
        Self::validate_party_ids(&self.contributing_parties)?;
        let shares = self.ordered_shares(shares)?;
        let commitment_by_party = commitments
            .iter()
            .map(|commitment| (commitment.party_id(), commitment))
            .collect::<BTreeMap<_, _>>();
        if commitment_by_party.len() != commitments.len()
            || commitment_by_party.keys().copied().collect::<Vec<_>>() != self.contributing_parties
        {
            return Err(
                eyre::eyre!("nonce commitments do not match the contributing party set").into(),
            );
        }
        if x_share_commitments.keys().copied().collect::<Vec<_>>() != self.contributing_parties {
            return Err(
                eyre::eyre!("public-key shares do not match the contributing party set").into(),
            );
        }
        // Validate the caller-supplied public-key shares before any share is checked: a zero or
        // out-of-subgroup share would fail the per-share verification and be misattributed as
        // cheating, and torsion components can cancel out of the reconstruction check below.
        if x_share_commitments
            .values()
            .any(|point| point.is_zero() || point.check().is_err())
        {
            return Err(eyre::eyre!(
                "public-key shares must be non-zero points in the prime-order subgroup"
            )
            .into());
        }
        let lagrange_coefficients = self
            .contributing_parties
            .iter()
            .map(|party| {
                crate::internal::lagrange::single_lagrange_from_coeff::<C::ScalarField, _>(
                    party.get(),
                    self.contributing_parties.iter().map(|party| party.get()),
                )
            })
            .collect::<Vec<_>>();
        let (individual_d, individual_e) = commitment_by_party.values().fold(
            (Projective::<C>::zero(), Projective::<C>::zero()),
            |(d, e), commitment| (d + commitment.d, e + commitment.e),
        );
        if individual_d.into_affine() != self.d || individual_e.into_affine() != self.e {
            return Err(eyre::eyre!("individual and aggregate nonce commitments differ").into());
        }
        let reconstructed_pk = x_share_commitments
            .values()
            .zip(&lagrange_coefficients)
            .fold(Projective::<C>::zero(), |acc, (point, lambda)| {
                acc + *point * lambda
            });
        if reconstructed_pk.into_affine() != public_key.pk {
            return Err(eyre::eyre!("public-key shares do not reconstruct the public key").into());
        }

        let (r, b) =
            crate::internal::binding::combine_two_nonce_randomness(CombineTwoNonceRandomnessArgs {
                context,
                message,
                public_key: public_key.to_owned(),
                d: self.d,
                e: self.e,
                parties: &self.contributing_parties,
            });

        // Recompute the challenge hash to ensure the challenge is well-formed.
        let c = eddsa::challenge_hash(message, r, public_key.pk);

        // The following modular reduction in convert_base_to_scalar is required in rust to perform the scalar multiplications. Using all bits of the base field element in a double/add ladder would apply this reduction implicitly. We show in the docs of convert_base_to_scalar why this does not introduce a bias when applied to a uniform element of the base field.
        let c_ = eddsa::convert_base_to_scalar::<C>(c);

        // For identifiable abort, we check the contribution of all parties
        let mut cheating_parties = Vec::new();
        for (id, (share, x_share_commitment, commitment, lagrange)) in izip!(
            &shares,
            x_share_commitments.values(),
            commitment_by_party.values(),
            &lagrange_coefficients
        )
        .enumerate()
        {
            let s = share.1;
            let r = commitment.d + commitment.e * b;
            if !verify_for_identifiable_abort(x_share_commitment, r.into_affine(), s, c_ * lagrange)
            {
                cheating_parties.push(self.contributing_parties[id]);
            }
        }

        if !cheating_parties.is_empty() {
            return Err(MaliciousPartiesError(cheating_parties).into());
        }

        // Finally assemble the signature
        let mut s = C::ScalarField::zero();
        for share in shares {
            s += share.1;
        }

        let sig = EdDSASignature { r, s };
        Ok(sig)
    }

    /// The accumulating party combines a threshold-sized set of identity-bound commitments.
    ///
    /// Duplicate party IDs are rejected, but two distinct IDs presenting the same `(d, e)` pair are
    /// not. This follows Frost3, which drops the duplicate-presignature abort of Frost2-CKM on the
    /// grounds that authenticated, confidential signer-to-aggregator channels rule out copying.
    /// Unforgeability is unaffected — a copied commitment cannot yield a share that passes
    /// `sign_agg_with_identifiable_abort` — but a copy shows up as a failed share rather than as a
    /// duplicate.
    ///
    /// # Errors
    /// Returns an error for an empty set or duplicate/invalid party IDs.
    pub fn pre_agg(commitments: &[PartialEdDSACommitments<C>]) -> eyre::Result<Self> {
        let input_len = commitments.len();
        let commitments = commitments
            .iter()
            .map(|commitment| (commitment.party_id(), commitment))
            .collect::<BTreeMap<_, _>>();
        let contributing_parties = commitments.keys().copied().collect::<Vec<_>>();
        if commitments.len() != input_len {
            eyre::bail!("duplicate nonce commitment party ID");
        }
        Self::validate_party_ids(&contributing_parties)?;

        let mut d = Projective::<C>::zero();
        let mut e = Projective::<C>::zero();

        for comm in commitments.values() {
            d += comm.d;
            e += comm.e;
        }

        let d = d.into_affine();
        let e = e.into_affine();

        Ok(Self {
            d,
            e,
            contributing_parties,
        })
    }

    fn ordered_shares<'a>(
        &self,
        shares: &'a [EdDSASigShare<C>],
    ) -> eyre::Result<Vec<&'a EdDSASigShare<C>>> {
        let input_len = shares.len();
        let shares = shares
            .iter()
            .map(|share| (share.party_id(), share))
            .collect::<BTreeMap<_, _>>();
        if shares.len() != input_len {
            eyre::bail!("duplicate signature share party ID");
        }
        if shares.keys().copied().collect::<Vec<_>>() != self.contributing_parties {
            eyre::bail!("signature shares do not match the contributing party set");
        }
        Ok(shares.into_values().collect())
    }

    pub(crate) fn validate_party_ids(parties: &[NonZeroU16]) -> eyre::Result<()> {
        if parties.is_empty() {
            eyre::bail!("at least one contributing party is required");
        }
        if parties.windows(2).any(|ids| ids[0] >= ids[1]) {
            eyre::bail!("party IDs must be unique and canonically ordered");
        }
        Ok(())
    }
}

impl<'de, C: EdDSACurve> Deserialize<'de> for EdDSACommitments<C> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound = "")]
        struct Repr<C: EdDSACurve> {
            #[serde(with = "eddsa::point_serde::affine")]
            d: Affine<C>,
            #[serde(with = "eddsa::point_serde::affine")]
            e: Affine<C>,
            #[serde(deserialize_with = "crate::internal::serde::deserialize_protocol_vec")]
            contributing_parties: Vec<NonZeroU16>,
        }

        let repr = Repr::<C>::deserialize(deserializer)?;
        Self::validate_party_ids(&repr.contributing_parties).map_err(D::Error::custom)?;
        Ok(Self {
            d: repr.d,
            e: repr.e,
            contributing_parties: repr.contributing_parties,
        })
    }
}

// This is modelled after the `verify` function in `eddsa/src/lib.rs`, but it takes the
// challenge as input. The range check on `s` from that function is omitted: `s` is a
// `ScalarField` element here, so it is canonical by construction, and there is no circom
// counterpart to mirror.
pub(crate) fn verify_for_identifiable_abort<C: EdDSACurve>(
    pk: &Affine<C>,
    r: Affine<C>,
    s: C::ScalarField,
    c: C::ScalarField,
) -> bool {
    if pk.is_zero()
        || !pk.is_on_curve()
        || !pk.is_in_correct_subgroup_assuming_on_curve()
        || !r.is_on_curve()
    {
        return false;
    }

    let v = (Affine::<C>::generator() * s) - r - (*pk * c);
    // multiply by the cofactor
    C::mul_by_cofactor(v).is_zero()
}
