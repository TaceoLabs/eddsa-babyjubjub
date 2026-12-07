//! Test helpers shared by all fields and state sizes.

use crate::perm::Poseidon2Permutation;

use ark_ff::PrimeField;
use ark_std::rand::thread_rng;

/// Number of random inputs per consistency test.
pub(crate) const TESTRUNS: usize = 10;

pub(crate) fn poseidon2_kat<
    F: PrimeField,
    const T: usize,
    const D: u64,
    const ROUNDS_F: usize,
    const ROUNDS_P: usize,
>(
    poseidon2_perm: &'static Poseidon2Permutation<F, T, D, ROUNDS_F, ROUNDS_P>,
    input: &[F; T],
    expected: &[F; T],
) {
    let result = poseidon2_perm.permutation(input);
    assert_eq!(&result, expected, "permutation output does not match KAT");
}

pub(crate) fn poseidon2_consistent_perm<
    F: PrimeField,
    const T: usize,
    const D: u64,
    const ROUNDS_F: usize,
    const ROUNDS_P: usize,
>(
    poseidon2_perm: &'static Poseidon2Permutation<F, T, D, ROUNDS_F, ROUNDS_P>,
) {
    let mut rng = thread_rng();
    let input1: Vec<F> = (0..T).map(|_| F::rand(&mut rng)).collect();
    let mut input2 = input1.clone();
    input2.rotate_right(T / 2);

    let perm1 = poseidon2_perm.permutation(input1.as_slice().try_into().expect("vec has length T"));
    let perm2 = poseidon2_perm.permutation(&input1.try_into().expect("vec has length T"));
    let perm3 = poseidon2_perm.permutation(&input2.try_into().expect("vec has length T"));

    assert_eq!(perm1, perm2, "same input should give same output");
    assert_ne!(perm1, perm3, "different input should give different output");
}
