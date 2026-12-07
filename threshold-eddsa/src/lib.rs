//! Threshold `EdDSA` signatures over twisted Edwards curves based on Frost3, using Poseidon2 as the internal hash function for the Fiat-Shamir transform.
//!
//! The signing types are generic over the curve, selected by a type parameter implementing
//! [`eddsa::EdDSACurve`]. Enable the `babyjubjub` feature (on by default) for Baby Jubjub; the
//! `babyjubjub` module holds aliases for its types. The `jubjub` feature (also on by default) does the
//! same for Jubjub.
//!
//! This crate implements the `t`-out-of-`n` variant of the protocol, where the signing key is
//! shared via a Shamir polynomial of degree `d`, so any `d + 1` parties can jointly produce a
//! signature by weighting their shares with the matching Lagrange coefficients.
//!
//! The protocol involves two roles, mirrored by the module layout:
//!
//! - Each **signer** ([`signer`]) holds a [`DLogShareShamir`] key share and runs
//!   [`EdDSASession::pre_round`] to produce a [`PartialEdDSACommitments`] message, then
//!   [`EdDSASession::sign_round`] to produce an [`EdDSASigShare`].
//! - The **aggregator** ([`aggregator`]) combines the partial commitments via
//!   [`EdDSACommitments::pre_agg`] into the challenge input sent back to the signers, and combines
//!   their signature shares into the final signature via [`EdDSACommitments::sign_agg`] or
//!   [`EdDSACommitments::sign_agg_with_identifiable_abort`].

pub mod aggregator;
pub mod error;
mod internal;
pub mod key_share;
pub mod keygen;
pub mod reshare;
pub mod signer;
#[cfg(test)]
mod test_curves;
#[cfg(all(test, feature = "babyjubjub"))]
mod wire_format_babyjubjub;
#[cfg(all(test, feature = "jubjub"))]
mod wire_format_jubjub;

pub use aggregator::EdDSACommitments;
pub use error::{IdentifiableAbortError, MaliciousPartiesError};
pub use key_share::DLogShareShamir;
pub use signer::{EdDSASession, EdDSASigShare, PartialEdDSACommitments};

/// Threshold `EdDSA` over the Baby Jubjub curve.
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
    /// A Baby Jubjub point in projective coordinates, the curve type to pass to
    /// [`crate::keygen`] and [`crate::reshare`].
    pub type Curve = ark_babyjubjub::EdwardsProjective;
    /// A Baby Jubjub signing session, see [`crate::EdDSASession`].
    pub type Session = crate::EdDSASession<Config>;
    /// A Baby Jubjub signature share, see [`crate::EdDSASigShare`].
    pub type SigShare = crate::EdDSASigShare<Config>;
    /// A Baby Jubjub per-party commitment, see [`crate::PartialEdDSACommitments`].
    pub type PartialCommitments = crate::PartialEdDSACommitments<Config>;
    /// Baby Jubjub aggregated commitments, see [`crate::EdDSACommitments`].
    pub type Commitments = crate::EdDSACommitments<Config>;
    /// A Baby Jubjub Shamir key share, see [`crate::DLogShareShamir`].
    pub type KeyShare = crate::DLogShareShamir<Config>;
}

/// Threshold `EdDSA` over the Jubjub curve.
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
    /// A Jubjub point in projective coordinates, the curve type to pass to
    /// [`crate::keygen`] and [`crate::reshare`].
    pub type Curve = ark_ed_on_bls12_381::EdwardsProjective;
    /// A Jubjub signing session, see [`crate::EdDSASession`].
    pub type Session = crate::EdDSASession<Config>;
    /// A Jubjub signature share, see [`crate::EdDSASigShare`].
    pub type SigShare = crate::EdDSASigShare<Config>;
    /// A Jubjub per-party commitment, see [`crate::PartialEdDSACommitments`].
    pub type PartialCommitments = crate::PartialEdDSACommitments<Config>;
    /// Jubjub aggregated commitments, see [`crate::EdDSACommitments`].
    pub type Commitments = crate::EdDSACommitments<Config>;
    /// A Jubjub Shamir key share, see [`crate::DLogShareShamir`].
    pub type KeyShare = crate::DLogShareShamir<Config>;
}

#[cfg(test)]
#[path = "."]
#[allow(
    unused_attributes,
    reason = "`path` is unused when no curve feature mounts a suite"
)]
mod tests {
    //! End-to-end signing tests, mounted once per enabled curve (see `test_curves`).

    #[cfg(feature = "babyjubjub")]
    #[path = "."]
    pub(crate) mod babyjubjub {
        use crate::test_curves::babyjubjub as curve;

        #[path = "tests.rs"]
        #[allow(
            clippy::duplicate_mod,
            reason = "the shared suite is mounted once per enabled curve"
        )]
        pub(crate) mod suite;
    }

    #[cfg(feature = "jubjub")]
    #[path = "."]
    pub(crate) mod jubjub {
        use crate::test_curves::jubjub as curve;

        #[path = "tests.rs"]
        #[allow(
            clippy::duplicate_mod,
            reason = "the shared suite is mounted once per enabled curve"
        )]
        pub(crate) mod suite;
    }
}
