//! Serde support for twisted Edwards curve points in affine form.
//!
//! The human-readable encoding is a sequence of two decimal strings `[x, y]`; non-human-readable
//! formats use the arkworks compressed encoding as a byte string. For `BabyJubJub` the output is
//! byte-identical to the former `taceo-ark-serde-compat` helper.
//!
//! Use [`affine`] to also check the prime-order subgroup, and [`affine_on_curve`] to only check
//! that the point lies on the curve.

use std::fmt;
use std::marker::PhantomData;

use ark_ec::{
    AffineRepr,
    twisted_edwards::{Affine, TECurveConfig},
};
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use serde::{
    Deserialize, Deserializer, Serializer,
    de::{self, SeqAccess, Visitor},
    ser::{Error as _, SerializeSeq},
};

/// A coordinate, deserialized as a canonical unsigned decimal string.
struct Coordinate<F>(F);

impl<'de, F: PrimeField> Deserialize<'de> for Coordinate<F> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        ark_serde_compat::deserialize_f(de).map(Self)
    }
}

/// Serializes an affine point as `[x, y]` decimal strings (human-readable formats) or as
/// compressed bytes (all other formats).
///
/// # Errors
/// Returns an error if the serializer fails or the point cannot be encoded.
pub fn serialize_affine<P, S>(p: &Affine<P>, ser: S) -> Result<S::Ok, S::Error>
where
    P: TECurveConfig,
    P::BaseField: PrimeField,
    S: Serializer,
{
    if ser.is_human_readable() {
        let mut seq = ser.serialize_seq(Some(2))?;
        seq.serialize_element(&p.x.to_string())?;
        seq.serialize_element(&p.y.to_string())?;
        seq.end()
    } else {
        let mut bytes = Vec::with_capacity(p.serialized_size(Compress::Yes));
        p.serialize_compressed(&mut bytes)
            .map_err(|_| S::Error::custom("cannot canonical serialize element"))?;
        ser.serialize_bytes(&bytes)
    }
}

/// Deserializes an affine point and checks that it is on the curve and in the prime-order
/// subgroup.
///
/// # Errors
/// Returns an error if the input is malformed, not canonical, not on the curve or not in the
/// prime-order subgroup.
pub fn deserialize_affine<'de, P, D>(de: D) -> Result<Affine<P>, D::Error>
where
    P: TECurveConfig,
    P::BaseField: PrimeField,
    D: Deserializer<'de>,
{
    deserialize::<P, D, true>(de)
}

/// Deserializes an affine point and only checks that it is on the curve, not that it lies in
/// the prime-order subgroup.
///
/// # Errors
/// Returns an error if the input is malformed, not canonical or not on the curve.
pub fn deserialize_affine_on_curve<'de, P, D>(de: D) -> Result<Affine<P>, D::Error>
where
    P: TECurveConfig,
    P::BaseField: PrimeField,
    D: Deserializer<'de>,
{
    deserialize::<P, D, false>(de)
}

fn deserialize<'de, P, D, const SUBGROUP: bool>(de: D) -> Result<Affine<P>, D::Error>
where
    P: TECurveConfig,
    P::BaseField: PrimeField,
    D: Deserializer<'de>,
{
    let visitor = AffineVisitor::<P, SUBGROUP>(PhantomData);
    if de.is_human_readable() {
        de.deserialize_seq(visitor)
    } else {
        de.deserialize_bytes(visitor)
    }
}

struct AffineVisitor<P, const SUBGROUP: bool>(PhantomData<P>);

impl<'de, P, const SUBGROUP: bool> Visitor<'de> for AffineVisitor<P, SUBGROUP>
where
    P: TECurveConfig,
    P::BaseField: PrimeField,
{
    type Value = Affine<P>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a sequence of 2 strings, representing an affine twisted Edwards point")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        let validate = if SUBGROUP {
            Validate::Yes
        } else {
            Validate::No
        };
        let p = Affine::<P>::deserialize_with_mode(v, Compress::Yes, validate)
            .map_err(|err| E::custom(err.to_string()))?;
        if !SUBGROUP && !p.is_on_curve() {
            return Err(E::custom("not on curve"));
        }
        Ok(p)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let x = seq
            .next_element::<Coordinate<P::BaseField>>()?
            .ok_or_else(|| de::Error::custom("expected affine coordinates but x is missing"))?;
        let y = seq
            .next_element::<Coordinate<P::BaseField>>()?
            .ok_or_else(|| de::Error::custom("expected affine coordinates but y is missing"))?;
        if seq.next_element::<Coordinate<P::BaseField>>()?.is_some() {
            return Err(de::Error::invalid_length(3, &self));
        }
        let p = Affine::<P>::new_unchecked(x.0, y.0);
        if p.is_zero() {
            return Ok(p);
        }
        if !p.is_on_curve() {
            return Err(de::Error::custom("not on curve"));
        }
        if SUBGROUP && !p.is_in_correct_subgroup_assuming_on_curve() {
            return Err(de::Error::custom("not in the prime-order subgroup"));
        }
        Ok(p)
    }
}

/// `#[serde(with = "...")]` module checking curve membership and the prime-order subgroup.
pub mod affine {
    use super::{Affine, Deserializer, PrimeField, Serializer, TECurveConfig};

    /// Serializes an affine point, see [`serialize_affine`](super::serialize_affine).
    ///
    /// # Errors
    /// Returns an error if the serializer fails or the point cannot be encoded.
    pub fn serialize<P, S>(p: &Affine<P>, ser: S) -> Result<S::Ok, S::Error>
    where
        P: TECurveConfig,
        P::BaseField: PrimeField,
        S: Serializer,
    {
        super::serialize_affine(p, ser)
    }

    /// Deserializes an affine point, see [`deserialize_affine`](super::deserialize_affine).
    ///
    /// # Errors
    /// Returns an error if the input is invalid, not on the curve or not in the subgroup.
    pub fn deserialize<'de, P, D>(de: D) -> Result<Affine<P>, D::Error>
    where
        P: TECurveConfig,
        P::BaseField: PrimeField,
        D: Deserializer<'de>,
    {
        super::deserialize_affine(de)
    }
}

/// `#[serde(with = "...")]` module checking only curve membership.
pub mod affine_on_curve {
    use super::{Affine, Deserializer, PrimeField, Serializer, TECurveConfig};

    /// Serializes an affine point, see [`serialize_affine`](super::serialize_affine).
    ///
    /// # Errors
    /// Returns an error if the serializer fails or the point cannot be encoded.
    pub fn serialize<P, S>(p: &Affine<P>, ser: S) -> Result<S::Ok, S::Error>
    where
        P: TECurveConfig,
        P::BaseField: PrimeField,
        S: Serializer,
    {
        super::serialize_affine(p, ser)
    }

    /// Deserializes an affine point, see
    /// [`deserialize_affine_on_curve`](super::deserialize_affine_on_curve).
    ///
    /// # Errors
    /// Returns an error if the input is invalid or not on the curve.
    pub fn deserialize<'de, P, D>(de: D) -> Result<Affine<P>, D::Error>
    where
        P: TECurveConfig,
        P::BaseField: PrimeField,
        D: Deserializer<'de>,
    {
        super::deserialize_affine_on_curve(de)
    }
}

#[cfg(all(test, feature = "babyjubjub"))]
mod tests {
    use ark_babyjubjub::{EdwardsAffine, Fq, Fr};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{PrimeField, UniformRand};
    use serde::{Deserialize, Serialize};
    use std::fmt::Write as _;

    #[derive(Serialize)]
    struct New(#[serde(serialize_with = "super::serialize_affine")] EdwardsAffine);

    #[derive(Deserialize, Debug)]
    struct Checked(#[serde(with = "super::affine")] EdwardsAffine);

    #[derive(Deserialize, Debug)]
    struct OnCurve(#[serde(with = "super::affine_on_curve")] EdwardsAffine);

    // Captured from `taceo-ark-serde-compat` 0.6.3 `babyjubjub::serialize_affine`, which these
    // encodings were verified to match byte for byte on the generator, the identity and 20
    // random subgroup points before that dependency was dropped.
    const GENERATOR_JSON: &str = r#"["5299619240641551281634865583518297030282874472190772894086521144482721001553","16950150798460657717958625567821834550301663161624707787222815936182638968203"]"#;
    const GENERATOR_CBOR: &str =
        "58208b7d2d877a253c4b7733e1b91f05e0fcedf96bd11c2e572549b2a0f703727925";
    const SEVEN_G_JSON: &str = r#"["20092560661213339045022877747484245238324772779820628739268223482659246842641","12112450042127193446189577552007703839818242727902437791835414514847797088033"]"#;
    const SEVEN_G_CBOR: &str =
        "5820210f9eb1f917b8d07a49ba0f326ad4a058663b2b9ac7d1126e5f26f65d67c79a";

    fn json<T: Serialize>(t: &T) -> String {
        serde_json::to_string(t).expect("json serialization")
    }

    fn cbor<T: Serialize>(t: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(t, &mut out).expect("cbor serialization");
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").expect("write to string");
            s
        })
    }

    fn seven_g() -> EdwardsAffine {
        (EdwardsAffine::generator() * Fr::from(7u64)).into_affine()
    }

    #[test]
    fn json_matches_pinned_literal() {
        assert_eq!(
            json(&New(EdwardsAffine::generator())),
            GENERATOR_JSON,
            "generator JSON changed"
        );
        assert_eq!(json(&New(seven_g())), SEVEN_G_JSON, "7G JSON changed");
    }

    #[test]
    fn binary_matches_pinned_literal() {
        assert_eq!(
            hex(&cbor(&New(EdwardsAffine::generator()))),
            GENERATOR_CBOR,
            "generator CBOR changed"
        );
        assert_eq!(hex(&cbor(&New(seven_g()))), SEVEN_G_CBOR, "7G CBOR changed");
    }

    #[test]
    fn roundtrips_json_and_binary() {
        let mut rng = rand::thread_rng();
        for _ in 0..10 {
            let p = (EdwardsAffine::generator() * Fr::rand(&mut rng)).into_affine();
            let c: Checked = serde_json::from_str(&json(&New(p))).expect("json roundtrip");
            assert_eq!(c.0, p, "json roundtrip");
            let c: Checked = ciborium::from_reader(cbor(&New(p)).as_slice()).expect("cbor");
            assert_eq!(c.0, p, "cbor roundtrip");
            let c: OnCurve = ciborium::from_reader(cbor(&New(p)).as_slice()).expect("cbor");
            assert_eq!(c.0, p, "cbor on-curve roundtrip");
        }
    }

    #[test]
    fn identity_roundtrips() {
        let s = r#"["0","1"]"#;
        let c: Checked = serde_json::from_str(s).expect("identity deserializes");
        assert!(c.0.is_zero(), "must be the identity");
        assert_eq!(json(&New(c.0)), s, "identity must re-serialize identically");
        let c: Checked = ciborium::from_reader(cbor(&New(c.0)).as_slice()).expect("cbor");
        assert!(c.0.is_zero(), "binary identity roundtrip");
    }

    #[test]
    fn rejects_off_curve() {
        let s = r#"["1","1"]"#;
        assert!(
            serde_json::from_str::<Checked>(s).is_err(),
            "checked accepted off-curve"
        );
        assert!(
            serde_json::from_str::<OnCurve>(s).is_err(),
            "on-curve accepted off-curve"
        );
    }

    #[test]
    fn rejects_non_subgroup_in_checked_variant() {
        let low_order = EdwardsAffine::new_unchecked(Fq::from(0u64), -Fq::from(1u64));
        let p = (EdwardsAffine::generator() + low_order).into_affine();
        assert!(p.is_on_curve(), "test point must be on the curve");
        assert!(
            !p.is_in_correct_subgroup_assuming_on_curve(),
            "must be outside the subgroup"
        );
        let s = json(&New(p));
        assert!(
            serde_json::from_str::<Checked>(&s).is_err(),
            "checked accepted non-subgroup"
        );
        let c: OnCurve = serde_json::from_str(&s).expect("on-curve variant accepts it");
        assert_eq!(c.0, p, "on-curve variant must return the point");
    }

    #[test]
    fn binary_rejects_non_subgroup_in_checked_variant() {
        let low_order = EdwardsAffine::new_unchecked(Fq::from(0u64), -Fq::from(1u64));
        let p = (EdwardsAffine::generator() + low_order).into_affine();
        assert!(p.is_on_curve(), "test point must be on the curve");
        assert!(
            !p.is_in_correct_subgroup_assuming_on_curve(),
            "must be outside the subgroup"
        );
        let bytes = cbor(&New(p));
        assert!(
            ciborium::from_reader::<Checked, _>(bytes.as_slice()).is_err(),
            "checked accepted non-subgroup"
        );
        let c: OnCurve =
            ciborium::from_reader(bytes.as_slice()).expect("on-curve variant accepts it");
        assert_eq!(c.0, p, "on-curve variant must return the point");
    }

    #[test]
    fn rejects_non_canonical_coordinate() {
        let s = format!(r#"["{}","1"]"#, Fq::MODULUS);
        assert!(
            serde_json::from_str::<Checked>(&s).is_err(),
            "modulus accepted"
        );
        assert!(
            serde_json::from_str::<OnCurve>(&s).is_err(),
            "modulus accepted"
        );
        for s in [r#"["+0","1"]"#, r#"["-0","1"]"#, r#"["","1"]"#] {
            assert!(serde_json::from_str::<OnCurve>(s).is_err(), "accepted {s}");
        }
    }

    #[test]
    fn rejects_wrong_length() {
        for s in [r#"["1"]"#, r#"["1","1","1"]"#] {
            assert!(
                serde_json::from_str::<Checked>(s).is_err(),
                "checked accepted {s}"
            );
            assert!(
                serde_json::from_str::<OnCurve>(s).is_err(),
                "on-curve accepted {s}"
            );
        }
    }
}
