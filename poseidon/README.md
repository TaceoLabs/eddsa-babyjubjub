# Poseidon

The Poseidon permutation from the original publication ([eprint.iacr.org/2019/458](https://eprint.iacr.org/2019/458)) over the scalar fields of BN254 and BLS12-381, for the state sizes `t = 2, 3, 4, 8, 12, 16`.

Round numbers, round constants and MDS matrices are the unmodified output of the official parameter generation script [`generate_params_poseidon.sage`](https://extgit.isec.tugraz.at/krypto/hadeshash/-/blob/master/code/generate_params_poseidon.sage) for the S-box `x^5` and 128 bits of security:

```bash
# BN254
sage generate_params_poseidon.sage 1 0 254 <t> 5 128 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
# BLS12-381
sage generate_params_poseidon.sage 1 0 255 <t> 5 128 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
```

## Optimized permutation

`permutation` and `permutation_in_place` use the optimized partial rounds from Appendix B of the publication: each partial round adds a single round constant and multiplies with a sparse matrix (`2t - 1` multiplications) instead of the dense MDS matrix (`t^2` multiplications).
The tables for this (`OPT_*`) are derived from the MDS matrix and the round constants and are stored next to them.

`permutation_plain` and `permutation_plain_in_place` evaluate the permutation exactly as specified, using only the script output. Both variants return the same result.

## Compatibility

The script derives the round constants from the round numbers, so two parameter sets only agree if they use the same round numbers.

* **BLS12-381**: identical to [`poseidon-bls12381`](https://github.com/jmagan/poseidon-bls12381) and, for `t = 2, 3, 4`, to [`rs-soroban-poseidon`](https://github.com/stellar/rs-soroban-poseidon).
* **BN254**: `circomlib` (and everything derived from it) uses older round numbers, where the number of partial rounds is rounded up to a multiple of `t`. Only `t = 2` and `t = 4` have the same round numbers and are therefore identical to `circomlib`. **All other BN254 state sizes in this crate are not compatible with `circomlib`.**
