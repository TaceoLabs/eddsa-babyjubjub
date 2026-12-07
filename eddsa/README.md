# EdDSA over Baby Jubjub and Jubjub

An implementation of EdDSA on twisted Edwards curves, using Poseidon2 as the hash function of the Fiat-Shamir transform. Two curves are supported:

| Curve | Base field | Feature | Curve crate |
| --- | --- | --- | --- |
| Baby Jubjub | BN254 scalar field | `babyjubjub` | `taceo-ark-babyjubjub` |
| Jubjub | BLS12-381 scalar field | `jubjub` | `ark-ed-on-bls12-381` |

The main use-case of this variant of EdDSA is to be efficiently verifiable in ZK proof systems working over the curve's base field.

The package is named `taceo-eddsa` and the library `eddsa`. It was previously published as `taceo-eddsa-babyjubjub` (library `eddsa_babyjubjub`) and supported Baby Jubjub only.

## Features

Both curve features are enabled by default. The crate also builds with either one alone or with neither, in which case only the generic items remain.

```toml
[dependencies]
# both curves
taceo-eddsa = "0.1"
# Jubjub only
# taceo-eddsa = { version = "0.1", default-features = false, features = ["jubjub"] }
```

The usage snippets below additionally need `rand` for the random key:

```toml
[dependencies]
rand = "0.8"
```

The key, signature and public key types are generic over the curve (`EdDSAPrivateKey<C>`, `EdDSAPublicKey<C>`, `EdDSASignature<C>`). For each enabled curve the modules `eddsa::babyjubjub` and `eddsa::jubjub` provide the aliases `Config`, `BaseField`, `ScalarField`, `Affine`, `PrivateKey`, `PublicKey` and `Signature`, so no direct dependency on the curve crate is needed. A message is an element of the curve's base field (`BaseField`).

## Usage

Baby Jubjub:

```rust,ignore
use eddsa::babyjubjub::{BaseField, PrivateKey};

let sk = PrivateKey::random(&mut rand::thread_rng());
let pk = sk.public();
let message = BaseField::from(42u64);
let signature = sk.sign(message);
assert!(pk.verify(message, &signature));
```

Jubjub:

```rust,ignore
use eddsa::jubjub::{BaseField, PrivateKey};

let sk = PrivateKey::random(&mut rand::thread_rng());
let pk = sk.public();
let message = BaseField::from(42u64);
let signature = sk.sign(message);
assert!(pk.verify(message, &signature));
```

Points are serialized by the `point_serde` module: as `[x, y]` decimal strings in human-readable formats and as compressed bytes otherwise.

Jubjub points use the arkworks compressed encoding and the generator of `ark-ed-on-bls12-381`. These are not the Zcash (ZIP-216) point encoding or base points, so keys and signatures are not interchangeable with Zcash's.

## Side channels

Scalar multiplication is where secret scalars are used, and it differs between the curves.

- Baby Jubjub uses the Montgomery ladder of `taceo-ark-babyjubjub`, which performs the same sequence of group operations for every scalar. This is a best-effort mitigation, not a constant-time guarantee: the underlying arkworks field arithmetic is not constant time and the compiler may turn the masked selects back into branches.
- Jubjub uses the default variable-time double-and-add of `ark-ed-on-bls12-381`, so the running time of signing and key derivation depends on the secret scalars.

Neither curve should be treated as resistant to local timing, cache or similar side-channel attackers.

## Adding a curve

A curve is added by implementing `EdDSACurve` for its arkworks twisted Edwards configuration. The trait requires `poseidon2_t8`, a Poseidon2 permutation of width 8 over the base field, and has a provided `mul_by_cofactor` (multiplication by `COFACTOR`, used during verification) that an implementation may override with a faster equivalent, as both in-tree curves do with three doublings for their cofactor of 8.

An implementation must also meet these requirements, which the type system does not check:

- Compressed points and scalars serialize to exactly 32 bytes each; the byte encodings of public keys (32 bytes) and signatures (64 bytes) return an error otherwise.
- `GENERATOR` generates the prime-order subgroup.
- The addition law is complete: the nonce point `R` of a signature only has to lie on the curve, not in the prime-order subgroup.
- The base field is large enough, as for the supported curves (254 and 255 bits), for the challenge reduction in `convert_base_to_scalar` to be negligibly biased; see its documentation for the argument.
- An override of `mul_by_cofactor` returns exactly `p * COFACTOR` for every point, including points outside the prime-order subgroup.

Key derivation fixes five of the 256 bits it takes from the hash output, so a secret key carries at most about 251 bits of entropy on any curve.

Based on the MIT licensed reference implementation of the zk-kit <https://github.com/zk-kit/zk-kit/blob/main/packages/eddsa-poseidon/src/eddsa-poseidon-factory.ts>, modified to using Poseidon2 as the hash function.
