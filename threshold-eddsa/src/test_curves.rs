//! Curve aliases for the test suites.
//!
//! Every test file is written against the names `Config`, `Curve`, `Affine`, `BaseField` and
//! `ScalarField` brought in by `use super::curve::*;` and is mounted once per enabled curve, inside
//! a wrapper module that points `curve` at one of the modules below.
//!
//! It also holds the curve-independent parts of the wire-format tests, whose pinned literals live
//! in one file per curve.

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

use crate::{
    DLogShareShamir, EdDSACommitments, EdDSASession, EdDSASigShare, PartialEdDSACommitments,
};
use ark_ec::{AffineRepr, CurveGroup, twisted_edwards::Affine as TEAffine};
use eddsa::{EdDSACurve, EdDSAPublicKey};
use std::{num::NonZeroU16, str::FromStr};

/// Asserts that `json` and the hex-encoded CBOR `cbor_hex` both deserialize to a value with the
/// same `fields` as `value`, and that `value` serializes to exactly these literals.
///
/// The protocol types do not implement `PartialEq`, so `fields` projects a value to its
/// comparable contents.
pub(crate) fn assert_wire_format<T, K>(
    value: &T,
    json: &str,
    cbor_hex: &str,
    fields: impl Fn(&T) -> K,
) where
    T: serde::Serialize + serde::de::DeserializeOwned,
    K: PartialEq + std::fmt::Debug,
{
    let from_json: T = serde_json::from_str(json).expect("JSON literal deserializes");
    assert_eq!(
        fields(&from_json),
        fields(value),
        "JSON literal should decode to the value"
    );
    assert_eq!(
        serde_json::to_string(value).expect("value serializes to JSON"),
        json,
        "value should encode to the JSON literal"
    );

    let cbor = (0..cbor_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cbor_hex[i..i + 2], 16).expect("CBOR literal is hex"))
        .collect::<Vec<u8>>();
    let from_cbor: T = ciborium::from_reader(cbor.as_slice()).expect("CBOR literal deserializes");
    assert_eq!(
        fields(&from_cbor),
        fields(value),
        "CBOR literal should decode to the value"
    );
    let mut encoded = Vec::new();
    ciborium::into_writer(value, &mut encoded).expect("value serializes to CBOR");
    assert_eq!(encoded, cbor, "value should encode to the CBOR literal");
}

/// The messages of party 1 in a 2-out-of-3 signing run over the curve `C`, computed from fixed
/// inputs.
pub(crate) struct WireFormatTranscript<C: EdDSACurve> {
    /// Party 1's key share.
    pub(crate) key_share: DLogShareShamir<C>,
    /// Party 1's pre-round commitment.
    pub(crate) partial_commitments: PartialEdDSACommitments<C>,
    /// The aggregate of the commitments of parties 1 and 2.
    pub(crate) commitments: EdDSACommitments<C>,
    /// Party 1's signature share.
    pub(crate) sig_share: EdDSASigShare<C>,
}

/// Runs the signing protocol for parties 1 and 2 of a 2-out-of-3 sharing of the polynomial with
/// coefficients `coefficients`, with the given pre-round nonces `(d, e)` per party, the context
/// `ctx-diff` and the message `message`. All numbers are decimal strings.
pub(crate) fn wire_format_transcript<C: EdDSACurve>(
    coefficients: [&str; 2],
    nonces: [(&str, &str); 2],
    message: &str,
) -> WireFormatTranscript<C> {
    let scalar = |s: &str| C::ScalarField::from_str(s).ok().expect("Is in ScalarField");
    let id = |i: u16| NonZeroU16::new(i).expect("non-zero");
    let generator = TEAffine::<C>::generator();
    let [secret, slope] = coefficients.map(scalar);
    let message = C::BaseField::from_str(message)
        .ok()
        .expect("Is in BaseField");

    let public_key = EdDSAPublicKey {
        pk: (generator * secret).into_affine(),
    };
    let share = |i: u16| {
        DLogShareShamir::new(
            secret + slope * C::ScalarField::from(i),
            &public_key,
            id(i),
            id(3),
            id(2),
        )
        .expect("valid key share")
    };

    let sessions = [1u16, 2].map(|i| {
        let (d, e) = nonces[usize::from(i - 1)];
        EdDSASession::<C> {
            party_id: id(i),
            d: scalar(d),
            e: scalar(e),
        }
    });
    let partial = sessions.each_ref().map(|session| PartialEdDSACommitments {
        party_id: session.party_id,
        d: (generator * session.d).into_affine(),
        e: (generator * session.e).into_affine(),
    });
    let commitments = EdDSACommitments::pre_agg(&partial).expect("commitments aggregate");

    let key_shares = [share(1), share(2)];
    let sig_shares = sessions
        .into_iter()
        .zip(&key_shares)
        .map(|(session, key_share)| {
            session
                .sign_round(b"ctx-diff", key_share, message, commitments.clone())
                .expect("signature share")
        })
        .collect::<Vec<_>>();
    let signature = commitments
        .clone()
        .sign_agg(b"ctx-diff", &sig_shares, message, public_key.clone())
        .expect("signature aggregates");
    assert!(
        public_key.verify(message, &signature),
        "the threshold signature should verify"
    );

    let [key_share, _] = key_shares;
    let [partial_commitments, _] = partial;
    WireFormatTranscript {
        key_share,
        partial_commitments,
        commitments,
        sig_share: sig_shares.into_iter().next().expect("two shares"),
    }
}
