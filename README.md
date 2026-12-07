# Collection of crates for creating EdDSA signatures over Baby Jubjub and Jubjub

This repository holds a few crates related to creating EdDSA signatures over the Baby Jubjub and Jubjub elliptic curves.
Baby Jubjub is defined over the BN254 scalar field and Jubjub over the BLS12-381 scalar field, so the signatures are friendly to verify in SNARK systems working over the respective field.
This is also why the SNARK-friendly Poseidon2 hash function is used.

## Crates

* `ark-babyjubjub`: Arkworks implementation of the Baby Jubjub curve.
* `ark-serde-compat`: A few helper functions for serializing arkworks types with serde.
* `eddsa`: An implementation of EdDSA over twisted Edwards curves (Baby Jubjub, Jubjub). Published as `taceo-eddsa`, formerly `taceo-eddsa-babyjubjub`.
* `poseidon2`: An implementation of the SNARK-friendly Poseidon2 hash function over the BN254 and BLS12-381 scalar fields.
* `threshold-eddsa`: A threshold implementation of `eddsa` using Frost3. Named `taceo-threshold-eddsa`, formerly `taceo-threshold-eddsa-babyjubjub`; not published to crates.io.

The Jubjub curve is taken from [`ark-ed-on-bls12-381`](https://crates.io/crates/ark-ed-on-bls12-381).

Since there is no namespace support on crates.io, the above crates are published with a `taceo-` prefix, to not add confusion whether these belong to the arkworks ecosystem or not (e.g., `taceo-ark-babyjubjub`).
This might change in the future, once namespaces are available.
