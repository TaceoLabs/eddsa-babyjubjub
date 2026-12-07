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
    #[allow(
        clippy::duplicate_mod,
        reason = "the shared suite is mounted once per enabled curve"
    )]
    pub(super) mod suite;
}

#[cfg(feature = "babyjubjub")]
mod babyjubjub_kat;

#[cfg(feature = "jubjub")]
#[path = "."]
mod jubjub {
    mod curve {
        #![allow(
            dead_code,
            reason = "not every curve alias is used by the shared suite"
        )]
        pub(super) type Config = ark_ed_on_bls12_381::JubjubConfig;
        pub(super) type Curve = ark_ed_on_bls12_381::EdwardsProjective;
        pub(super) type Affine = ark_ed_on_bls12_381::EdwardsAffine;
        pub(super) type BaseField = ark_ed_on_bls12_381::Fq;
        pub(super) type ScalarField = ark_ed_on_bls12_381::Fr;
    }

    #[path = "suite.rs"]
    #[allow(
        clippy::duplicate_mod,
        reason = "the shared suite is mounted once per enabled curve"
    )]
    pub(super) mod suite;
}

#[cfg(feature = "jubjub")]
mod jubjub_kat;

/// Asserts that `json` and the hex-encoded CBOR `cbor_hex` both deserialize to `value` and that
/// `value` serializes to exactly these literals.
#[cfg(any(feature = "babyjubjub", feature = "jubjub"))]
fn assert_wire_format<T>(value: &T, json: &str, cbor_hex: &str)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let from_json: T = serde_json::from_str(json).expect("JSON literal deserializes");
    assert_eq!(&from_json, value, "JSON literal should decode to the value");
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
    assert_eq!(&from_cbor, value, "CBOR literal should decode to the value");
    let mut encoded = Vec::new();
    ciborium::into_writer(value, &mut encoded).expect("value serializes to CBOR");
    assert_eq!(encoded, cbor, "value should encode to the CBOR literal");
}

/// Bytes produced on one curve must never verify on the other: parsing either fails or the
/// parsed signature does not verify.
#[cfg(all(feature = "babyjubjub", feature = "jubjub"))]
#[test]
fn cross_curve_bytes_do_not_verify() {
    use crate::{babyjubjub, jubjub};

    for i in 0..50u8 {
        let seed = [i; 32];

        // Baby Jubjub -> Jubjub
        let sk = babyjubjub::PrivateKey::from_bytes(seed);
        let signature = sk
            .sign(ark_babyjubjub::Fq::from(42u64))
            .to_compressed_bytes()
            .expect("signature serializes");
        let pk = sk
            .public()
            .to_compressed_bytes()
            .expect("public key serializes");
        if let (Ok(signature), Ok(pk)) = (
            jubjub::Signature::from_compressed_bytes(signature),
            jubjub::PublicKey::from_compressed_bytes(pk),
        ) {
            assert!(
                !pk.verify(ark_ed_on_bls12_381::Fq::from(42u64), &signature),
                "Baby Jubjub signature bytes must not verify on Jubjub (seed {i})"
            );
        }

        // Jubjub -> Baby Jubjub
        let sk = jubjub::PrivateKey::from_bytes(seed);
        let signature = sk
            .sign(ark_ed_on_bls12_381::Fq::from(42u64))
            .to_compressed_bytes()
            .expect("signature serializes");
        let pk = sk
            .public()
            .to_compressed_bytes()
            .expect("public key serializes");
        if let (Ok(signature), Ok(pk)) = (
            babyjubjub::Signature::from_compressed_bytes(signature),
            babyjubjub::PublicKey::from_compressed_bytes(pk),
        ) {
            assert!(
                !pk.verify(ark_babyjubjub::Fq::from(42u64), &signature),
                "Jubjub signature bytes must not verify on Baby Jubjub (seed {i})"
            );
        }
    }
}
