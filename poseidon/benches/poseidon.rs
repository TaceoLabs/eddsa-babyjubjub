//! Benchmarks for the Poseidon permutation.

use criterion::{Criterion, criterion_group, criterion_main};

macro_rules! bench_state_size {
    ($c:ident, $curve:ident, $field:ty, $t:ident) => {{
        use taceo_poseidon::$curve::$t;
        let input: [$field; $t::T] = std::array::from_fn(|i| <$field>::from(42 + i as u64));
        let name = concat!(stringify!($curve), " ", stringify!($t));

        $c.bench_function(&format!("Poseidon Permutation optimized ({name})"), |b| {
            b.iter(|| std::hint::black_box($t::permutation(std::hint::black_box(&input))));
        });
        $c.bench_function(&format!("Poseidon Permutation plain ({name})"), |b| {
            b.iter(|| std::hint::black_box($t::permutation_plain(std::hint::black_box(&input))));
        });
    }};
}

fn poseidon_bench(c: &mut Criterion) {
    bench_state_size!(c, bn254, ark_bn254::Fr, t3);
    bench_state_size!(c, bn254, ark_bn254::Fr, t4);
    bench_state_size!(c, bn254, ark_bn254::Fr, t16);
    bench_state_size!(c, bls12_381, ark_bls12_381::Fr, t3);
    bench_state_size!(c, bls12_381, ark_bls12_381::Fr, t16);
}

criterion_group!(benches, poseidon_bench);
criterion_main!(benches);
