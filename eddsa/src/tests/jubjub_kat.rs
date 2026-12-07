//! Known-answer tests for `EdDSA` over Jubjub.
//!
//! Self-generated regression vectors. There is no external reference implementation for this
//! scheme on Jubjub; these only detect unintended changes.
//!
//! The secret keys and messages are those of `test_eddsa_kat0` and `test_signature_kat` in
//! `babyjubjub_kat.rs`. Both messages are below the BN254 scalar field order and hence below the
//! Jubjub base field order, so they are used unreduced.

use std::fmt::Write;
use std::str::FromStr;

use crate::jubjub::PrivateKey;
use ark_ed_on_bls12_381::{Fq as BaseField, Fr as ScalarField};

/// The values a secret key and message are expected to produce.
struct Vector {
    pk_x: &'static str,
    pk_y: &'static str,
    pk_compressed: &'static str,
    r_x: &'static str,
    r_y: &'static str,
    s: &'static str,
    signature_compressed: &'static str,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("writing to a String does not fail");
        hex
    })
}

fn base(value: &str) -> BaseField {
    BaseField::from_str(value).expect("Is in BaseField")
}

fn check(seed: [u8; 32], message: &str, expected: &Vector) {
    let sk = PrivateKey::from_bytes(seed);
    let message = base(message);

    let pk = sk.public();
    assert_eq!(
        pk.pk.x,
        base(expected.pk_x),
        "public key x-coordinate should match"
    );
    assert_eq!(
        pk.pk.y,
        base(expected.pk_y),
        "public key y-coordinate should match"
    );
    assert_eq!(
        to_hex(&pk.to_compressed_bytes().expect("public key serializes")),
        expected.pk_compressed,
        "compressed public key should match"
    );

    let signature = sk.sign(message);
    assert_eq!(
        signature.r.x,
        base(expected.r_x),
        "signature nonce point x-coordinate should match"
    );
    assert_eq!(
        signature.r.y,
        base(expected.r_y),
        "signature nonce point y-coordinate should match"
    );
    assert_eq!(
        signature.s,
        ScalarField::from_str(expected.s).expect("Is in ScalarField"),
        "signature scalar should match"
    );
    assert_eq!(
        to_hex(
            &signature
                .to_compressed_bytes()
                .expect("signature serializes")
        ),
        expected.signature_compressed,
        "compressed signature should match"
    );
    assert!(pk.verify(message, &signature), "signature should verify");
}

#[test]
fn test_eddsa_kat0() {
    check(
        *b"11e822de29de9aef648b12049368633f",
        "3126080974277891902445700130528654565374341115115698716199527644337840721369",
        &Vector {
            pk_x: "48057404059898940559460816909666213066873789783154952718414594932774972688224",
            pk_y: "49634597083483221595866378923987427549164382294935155752238242568574057072607",
            pk_compressed: "df4750221e305dec5a74a36cd8ab56255a0d8e6aee5dde2b67e7b4e3b72fbced",
            r_x: "17089740463942153732308712426280524564175415003726705932281804994817968363696",
            r_y: "13222729817704023112768752214585979930379973915207553515062677247003397670349",
            s: "647167461180944829486343107500526040330290489752849960748819462998053744075",
            signature_compressed: "cd45cf3da6ea01c6e2e880fa00424bf850999436b17fa39980fce2afc3cc3b1dcbedc1ea953b191c7fc6e1a8e73ee01010084b760b4589e7b3ba7e46a7486e01",
        },
    );
}

#[test]
fn test_signature_kat() {
    check(
        *b"a4a7d3b1e2f60b9c8d5e1f2a3b4c5d6e",
        "11402413954866905186435396811587452922431987224444219565589628185750911976901",
        &Vector {
            pk_x: "5519216559782213909738980430318243767818797805603617721108053232204797948281",
            pk_y: "50974253946705666952337934267961822563736684336249080891326553116615739102270",
            pk_compressed: "3ed4b6a04212a8d4d61e4ddde79f21b1988d5cbece62cf7888e881a8c267b270",
            r_x: "36377575720284738292211172059355371119630285061760735984684616831994354961031",
            r_y: "11657430441402198457783216480763927650756429019069169994423334610649596150001",
            s: "3998944149456987561835181750606211941988048812213965828704629782545796899881",
            signature_compressed: "f1c0b97b6f4da5a72eadddad665930d657d7a854c338b4b2622fd1f12edfc599292477cd7b4f474b77677d1d0c0ab0aa19ab93ba9e61a68c3ebaad5a7a52d708",
        },
    );
}
