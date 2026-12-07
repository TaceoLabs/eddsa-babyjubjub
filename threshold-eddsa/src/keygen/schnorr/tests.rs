//! Tests for the Schnorr proof of knowledge of the DKG.

use super::curve::*;
use crate::keygen::schnorr::SchnorrZkProof;
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_ff::UniformRand;
use rand::thread_rng;
use std::num::NonZeroU16;

#[test]
fn basic_schnorr_nizk() {
    let mut rng = thread_rng();
    let idx = NonZeroU16::new(1).expect("non-zero");
    let secret = ScalarField::rand(&mut rng);
    let public = (Affine::generator() * secret).into_affine();
    let nizk = SchnorrZkProof::<Curve>::new(b"test", idx, &secret, &public, &[], &mut rng);
    assert!(nizk.verify(b"test", idx, &public, &[]));
    assert!(!nizk.verify(b"other session", idx, &public, &[]));
}

#[test]
fn basic_schnorr_nizk_invalid() {
    let mut rng = thread_rng();
    let idx = NonZeroU16::new(1).expect("non-zero");
    let secret = ScalarField::rand(&mut rng);
    let public = (Affine::generator() * secret + Curve::generator()).into_affine();
    let nizk = SchnorrZkProof::<Curve>::new(b"test", idx, &secret, &public, &[], &mut rng);
    assert!(!nizk.verify(b"test", idx, &public, &[]));
}
