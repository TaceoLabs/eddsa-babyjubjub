//! Curve-independent `EdDSA` tests, mounted once per enabled curve by `tests/mod.rs`.

use super::curve::*;
use crate::EdDSACurve;
use crate::{
    EdDSAPrivateKey, EdDSAPublicKey, EdDSASignature, challenge_hash, convert_base_to_scalar,
};
use ark_ec::{
    AffineRepr, CurveConfig, CurveGroup, PrimeGroup, twisted_edwards::Projective as TEProjective,
};
use ark_ff::{One, UniformRand, Zero};
use ark_serialize::CanonicalSerialize;
use rand::Rng;
use std::str::FromStr;

type PrivateKey = EdDSAPrivateKey<Config>;
type PublicKey = EdDSAPublicKey<Config>;
type Signature = EdDSASignature<Config>;
type Projective = TEProjective<Config>;

/// Signs `message` with `sk`, checks that the signature verifies, that it fails for another
/// message and another key, and that it roundtrips through compressed bytes.
pub(in crate::tests) fn test(sk: [u8; 32], message: BaseField, rng: &mut impl rand::Rng) {
    let sk = PrivateKey::from_bytes(sk);
    let pk = sk.public();

    let signature = sk.sign(message);
    assert!(
        pk.verify(message, &signature),
        "valid signature should verify"
    );

    let message_ = BaseField::rand(rng);
    assert!(
        !pk.verify(message_, &signature),
        "invalid signature should not verify"
    );
    let sk_ = ScalarField::rand(rng);
    let pk_ = (Affine::generator() * sk_).into_affine();
    let pk_ = PublicKey { pk: pk_ };
    assert!(
        !pk_.verify(message, &signature),
        "invalid signature should not verify"
    );

    let bytes = signature
        .to_compressed_bytes()
        .expect("signature serializes");
    let signature_deserialized =
        Signature::from_compressed_bytes(bytes).expect("bytes deserialize");
    assert_eq!(
        signature, signature_deserialized,
        "signature should roundtrip through compressed bytes"
    );
}

#[test]
fn test_eddsa_rng() {
    let mut rng = rand::thread_rng();
    for _ in 0..100 {
        let sk = rng.r#gen();
        let message = BaseField::rand(&mut rng);
        test(sk, message, &mut rng);
    }
}

#[test]
fn test_encoding_roundtrip() {
    let sk = b"1cc01b8ddd6851915a42e0cfc6b7088c";
    let message = BaseField::from_str(
        "2915128568691568051790179173058040565240368703618887264694651479943038317157",
    )
    .expect("Is in BaseField");
    let signature = PrivateKey::from_bytes(*sk).sign(message);
    let pk = PrivateKey::from_bytes(*sk).public();
    let bytes = signature
        .to_compressed_bytes()
        .expect("signature serializes");
    let signature_prime = Signature::from_compressed_bytes(bytes).expect("bytes deserialize");
    assert_eq!(
        signature, signature_prime,
        "signature should roundtrip through compressed bytes"
    );

    let pk_bytes = pk.to_compressed_bytes().expect("public key serializes");
    let pk_prime = PublicKey::from_compressed_bytes(pk_bytes).expect("bytes deserialize");
    assert_eq!(
        pk, pk_prime,
        "public key should roundtrip through compressed bytes"
    );

    assert!(
        pk_prime.verify(message, &signature_prime),
        "roundtripped signature should still verify"
    );
}

/// Builds the verification-only vector: `pk = G`, `R = G + (0, -1)`,
/// message `42`. `R` is on the curve but not in the prime-order subgroup.
///
/// With `e` the challenge, `s = 1 + e` satisfies `8(sG - R - eG) = 8(-(0, -1)) = 0`.
fn non_subgroup_r_vector() -> (PublicKey, BaseField, Signature) {
    let g = Affine::generator();
    let torsion = Affine::new_unchecked(BaseField::zero(), -BaseField::one());
    let r = (g + torsion).into_affine();
    assert!(r.is_on_curve());
    assert!(!r.is_in_correct_subgroup_assuming_on_curve());
    let message = BaseField::from(42u64);
    let e = convert_base_to_scalar::<Config>(challenge_hash::<Config>(message, r, g));
    let s = ScalarField::one() + e;
    (PublicKey { pk: g }, message, Signature { r, s })
}

#[test]
fn test_non_subgroup_r_verifies() {
    let (pk, message, signature) = non_subgroup_r_vector();
    assert!(
        pk.verify(message, &signature),
        "cofactored verification must accept R outside the prime-order subgroup"
    );
    assert!(
        !pk.verify(BaseField::from(43u64), &signature),
        "signature must not verify for a different message"
    );
}

#[test]
fn test_non_subgroup_r_from_compressed_bytes() {
    let (pk, message, signature) = non_subgroup_r_vector();
    let bytes = signature
        .to_compressed_bytes()
        .expect("signature serializes");
    let parsed = Signature::from_compressed_bytes(bytes)
        .expect("R outside the prime-order subgroup must be accepted when parsing");
    assert_eq!(parsed, signature);
    assert!(pk.verify(message, &parsed));
}

#[test]
fn test_from_compressed_bytes_rejects_non_canonical_r() {
    for r in [
        Affine::zero(),
        Affine::new_unchecked(BaseField::zero(), -BaseField::one()),
    ] {
        let signature = Signature {
            r,
            s: ScalarField::one(),
        };
        let mut bytes = signature
            .to_compressed_bytes()
            .expect("signature serializes");
        Signature::from_compressed_bytes(bytes).expect("canonical encoding is accepted");
        // flip the x sign flag, which is meaningless for x = 0
        bytes[31] ^= 0x80;
        assert!(
            Signature::from_compressed_bytes(bytes).is_err(),
            "non-canonical encoding of R must be rejected"
        );
    }
}

#[test]
fn test_non_subgroup_r_serde() {
    let (pk, message, signature) = non_subgroup_r_vector();
    let json = serde_json::to_string(&signature).expect("signature serializes");
    let parsed: Signature = serde_json::from_str(&json)
        .expect("R outside the prime-order subgroup must be accepted when deserializing");
    assert_eq!(parsed, signature);
    assert!(pk.verify(message, &parsed));
}

#[test]
fn test_serde_rejects_off_curve_r() {
    let json = r#"{"r":["1","1"],"s":"1"}"#;
    let parsed: Result<Signature, _> = serde_json::from_str(json);
    assert!(parsed.is_err(), "R not on the curve must be rejected");
}

#[test]
fn identity_public_key_does_not_verify() {
    let mut rng = rand::thread_rng();
    let message = BaseField::rand(&mut rng);
    // With `pk = O` the equation `8(sG - R - c * pk) = 0` reduces to `8(sG - R) = 0`, so
    // `R = tG, s = t` would verify for any message if the identity were not rejected.
    let t = ScalarField::rand(&mut rng);
    let signature = Signature {
        r: (Affine::generator() * t).into_affine(),
        s: t,
    };
    let identity = PublicKey { pk: Affine::zero() };
    assert!(
        !identity.verify(message, &signature),
        "the identity must be rejected as a public key"
    );
}

#[test]
fn binary_serde_roundtrip() {
    let mut rng = rand::thread_rng();
    let sk = PrivateKey::random(&mut rng);
    let pk = sk.public();
    let signature = sk.sign(BaseField::rand(&mut rng));

    let mut buf = Vec::new();
    ciborium::into_writer(&pk, &mut buf).expect("public key serializes");
    let pk_prime: PublicKey = ciborium::from_reader(buf.as_slice()).expect("bytes deserialize");
    assert_eq!(pk, pk_prime, "public key should roundtrip through CBOR");

    let mut buf = Vec::new();
    ciborium::into_writer(&signature, &mut buf).expect("signature serializes");
    let signature_prime: Signature =
        ciborium::from_reader(buf.as_slice()).expect("bytes deserialize");
    assert_eq!(
        signature, signature_prime,
        "signature should roundtrip through CBOR"
    );
}

#[test]
fn compressed_sizes() {
    let mut rng = rand::thread_rng();
    let sk = PrivateKey::random(&mut rng);
    let pk = sk.public();
    let signature = sk.sign(BaseField::rand(&mut rng));

    assert_eq!(
        pk.pk.compressed_size(),
        32,
        "a compressed point must take 32 bytes"
    );
    assert_eq!(
        signature.r.compressed_size() + signature.s.compressed_size(),
        64,
        "a compressed signature must take 64 bytes"
    );
    pk.to_compressed_bytes().expect("public key serializes");
    signature
        .to_compressed_bytes()
        .expect("signature serializes");
}

/// The order-2 point `(0, -1)` and `G * t + T` for random `t`.
fn torsion_and_mixed_point(rng: &mut impl Rng) -> (Projective, Projective) {
    let torsion = Affine::new_unchecked(BaseField::zero(), -BaseField::one());
    assert!(
        torsion.is_on_curve(),
        "the torsion point must be on the curve"
    );
    let p = Affine::generator() * ScalarField::rand(rng) + torsion;
    (torsion.into_group(), p)
}

#[test]
fn mul_by_cofactor_matches_default() {
    let mut rng = rand::thread_rng();
    let (torsion, p) = torsion_and_mixed_point(&mut rng);
    let mut points = vec![p, torsion, Projective::zero()];
    points.extend((0..20).map(|_| torsion_and_mixed_point(&mut rng).1));
    for point in points {
        assert_eq!(
            Config::mul_by_cofactor(point),
            point.mul_bigint(Config::COFACTOR),
            "mul_by_cofactor must equal multiplication by the cofactor"
        );
    }
}

#[test]
fn mul_by_cofactor_clears_torsion() {
    let mut rng = rand::thread_rng();
    let (torsion, p) = torsion_and_mixed_point(&mut rng);
    assert!(
        Config::mul_by_cofactor(torsion).is_zero(),
        "the order-2 point must be cleared"
    );
    let cleared = Config::mul_by_cofactor(p);
    assert!(!cleared.is_zero(), "the prime-order part must survive");
    assert!(
        cleared
            .into_affine()
            .is_in_correct_subgroup_assuming_on_curve(),
        "the result must lie in the prime-order subgroup"
    );
}
