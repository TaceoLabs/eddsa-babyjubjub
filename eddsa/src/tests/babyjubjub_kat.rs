//! Known-answer tests for `EdDSA` over Baby Jubjub.

use crate::babyjubjub::{Config, PrivateKey};
use crate::{challenge_hash, convert_base_to_scalar};
use ark_babyjubjub::{EdwardsAffine as Affine, Fq as BaseField, Fr as ScalarField};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, Zero};
use std::str::FromStr;

#[test]
fn test_eddsa_kat0() {
    let mut rng = rand::thread_rng();
    let sk = b"11e822de29de9aef648b12049368633f";
    let message = BaseField::from_str(
        "3126080974277891902445700130528654565374341115115698716199527644337840721369",
    )
    .expect("Is in BaseField");
    super::babyjubjub::suite::test(*sk, message, &mut rng);
}

#[test]
fn test_eddsa_kat1() {
    let mut rng = rand::thread_rng();
    let sk = b"1cc01b8ddd6851915a42e0cfc6b7088c";
    let message = BaseField::from_str(
        "2915128568691568051790179173058040565240368703618887264694651479943038317157",
    )
    .expect("Is in BaseField");
    super::babyjubjub::suite::test(*sk, message, &mut rng);
}

/// KAT generated with taceo-eddsa-babyjubjub v0.5.5. Ensures the same seed
/// derives the same secret/public key across crate versions.
#[test]
fn test_secret_key_kat() {
    let seed = *b"a4a7d3b1e2f60b9c8d5e1f2a3b4c5d6e";
    let sk = PrivateKey::from_bytes(seed);
    assert_eq!(sk.to_bytes(), seed, "secret key should roundtrip");
    let pk = sk.public();
    assert_eq!(
        pk.pk.x,
        BaseField::from_str(
            "6455457437599555712470292006698497651368330439885001091360860505942781961078"
        )
        .expect("Is in BaseField"),
        "derived public key x-coordinate should match KAT"
    );
    assert_eq!(
        pk.pk.y,
        BaseField::from_str(
            "159582469885801264018994393559668361426312790589452469977288210156289744741"
        )
        .expect("Is in BaseField"),
        "derived public key y-coordinate should match KAT"
    );
    let expected_compressed = [
        101, 95, 19, 110, 162, 140, 107, 58, 57, 76, 28, 109, 107, 186, 157, 141, 210, 165, 150,
        149, 34, 49, 178, 229, 174, 23, 214, 201, 10, 82, 90, 0,
    ];
    assert_eq!(
        pk.to_compressed_bytes().expect("public key serializes"),
        expected_compressed,
        "compressed public key should match KAT"
    );
}

/// KAT generated with taceo-eddsa-babyjubjub v0.5.5. Ensures signing (and thus
/// the signing-key and nonce derivation) stays stable across crate versions.
#[test]
fn test_signature_kat() {
    let seed = *b"a4a7d3b1e2f60b9c8d5e1f2a3b4c5d6e";
    let sk = PrivateKey::from_bytes(seed);
    let message = BaseField::from_str(
        "11402413954866905186435396811587452922431987224444219565589628185750911976901",
    )
    .expect("Is in BaseField");
    let signature = sk.sign(message);
    assert_eq!(
        signature.r.x,
        BaseField::from_str(
            "13510474864897098616813579098554011532099156065498391918941310871279007011380"
        )
        .expect("Is in BaseField"),
        "signature nonce point x-coordinate should match KAT"
    );
    assert_eq!(
        signature.r.y,
        BaseField::from_str(
            "6174281596809503539616638137919225478797775244469469874632974950922119341264"
        )
        .expect("Is in BaseField"),
        "signature nonce point y-coordinate should match KAT"
    );
    assert_eq!(
        signature.s,
        ScalarField::from_str(
            "1417540261437304871044355305314258066261410991135874710101475943871745383953"
        )
        .expect("Is in ScalarField"),
        "signature scalar should match KAT"
    );
    let expected_compressed = [
        208, 228, 124, 4, 10, 67, 232, 77, 22, 151, 32, 204, 155, 41, 216, 151, 215, 14, 76, 210,
        200, 224, 36, 87, 163, 18, 231, 191, 0, 133, 166, 141, 17, 94, 156, 60, 158, 123, 89, 29,
        240, 23, 197, 75, 2, 11, 151, 120, 249, 94, 212, 38, 4, 179, 49, 233, 133, 234, 209, 144,
        162, 76, 34, 3,
    ];
    assert_eq!(
        signature
            .to_compressed_bytes()
            .expect("signature serializes"),
        expected_compressed,
        "compressed signature should match KAT"
    );
    assert!(
        sk.public().verify(message, &signature),
        "KAT signature should verify"
    );
}

/// Pins the challenge and response of the non-subgroup `R` vector (`pk = G`,
/// `R = G + (0, -1)`, message `42`) that the shared suite computes as
/// `e = H(R, G, 42)` and `s = 1 + e`.
#[test]
fn test_non_subgroup_r_vector_kat() {
    let g = Affine::generator();
    let torsion = Affine::new_unchecked(BaseField::zero(), -BaseField::one());
    let r = (g + torsion).into_affine();
    let message = BaseField::from(42u64);
    let e = convert_base_to_scalar::<Config>(challenge_hash::<Config>(message, r, g));
    assert_eq!(
        e,
        ScalarField::from_str(
            "14107477924306369449585376693150860508714550631015857449267997894818346434634"
        )
        .expect("Is in ScalarField"),
        "challenge should match"
    );
    let s = ScalarField::from_str(
        "427326129406822435681373102365063578330480770223021153266919590076109569430",
    )
    .expect("Is in ScalarField");
    assert_eq!(
        s,
        ScalarField::one() + e,
        "the pinned response must equal 1 + e"
    );
}

/// Pins the JSON and CBOR encodings of a public key and a signature, so that renaming or
/// reordering a field cannot go unnoticed. The literals were generated with the Baby Jubjub-only
/// `taceo-eddsa-babyjubjub` code for the all-zero seed.
#[test]
fn test_wire_format_kat() {
    let sk = PrivateKey::from_bytes([0u8; 32]);
    let message = BaseField::from_str(
        "10048157742233984014278280361314073227267650196574644068091004701178252467286",
    )
    .expect("Is in BaseField");
    let pk = sk.public();
    let signature = sk.sign(message);
    assert!(pk.verify(message, &signature), "signature should verify");

    super::assert_wire_format(
        &pk,
        r#"{"pk":["7174301006080227562757207344535772305679503564896467690558574077480306151958","11190794896144709892758168838556993795477944481214153889308375637971229752094"]}"#,
        "a162706b58201e3b3c8647180796d191f88a3f5f9ec95c345f0a74259e22d4bd3e99f4c3bd18",
    );
    super::assert_wire_format(
        &signature,
        r#"{"r":["6413207892323172723136505980230992685563800402750060466366085387123661992362","5561611595003329101593846879028245419596492356825632999231519938611519211536"],"s":"2604780593778330639336950089405261629061661126934403111324022548626709535450"}"#,
        "a26172582010c8388253c5082230487399c5608eb9bebe763d3cc6edf3f412f55bb7c24b0c61735820dada210abf55af8feead8132f8a335a6e8b4ad376f0d18f1ca0410ffe940c205",
    );
}
