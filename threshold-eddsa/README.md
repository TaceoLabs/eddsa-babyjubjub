# Threshold EdDSA over Baby Jubjub and Jubjub

Threshold signing, distributed key generation, and key resharing for the
Poseidon2-based EdDSA implementation over Baby Jubjub and Jubjub in
[`taceo-eddsa`](../eddsa).

The signing protocol is an adaptation of **FROST3**, the semi-interactive
threshold Schnorr construction described in
[ROAST: Robust Asynchronous Schnorr Threshold Signatures](https://eprint.iacr.org/2022/550.pdf).
It produces an ordinary `EdDSASignature`, so the result is verified with the
existing single-party `EdDSAPublicKey::verify` API. The distributed key
generation (DKG) protocol uses Feldman commitments and Schnorr proofs of
possession, following the abort-on-error model of
[`frost-core` key generation](https://docs.rs/frost-core/3.0.0/frost_core/keys/dkg/index.html).
The resharing protocol follows the PedPoP-based reshare algorithm in the
[TACEO OPRF protocol documentation](https://github.com/TaceoLabs/oprf-service/tree/main/docs),
adopting the same abort-on-error model in place of that document's public
complaint round.

> [!WARNING]
> **Key generation and resharing require reliable broadcast for the messages
> marked “reliable broadcast” below.** Sending a message separately to every
> participant is not sufficient: a malicious sender must not be able to make
> two honest participants accept different messages for the same protocol step.
> The application must provide agreement, sender authentication, duplicate
> suppression, and coordination of aborted runs and restarts.
>
> This crate does not implement networking, reliable broadcast, participant
> authentication, persistence, or timeouts. Supplying these is the integrator's
> responsibility. A consensus-backed ledger, a smart contract, or a dedicated
> Byzantine reliable-broadcast protocol are possible implementations.

## Features

- `t`-out-of-`n` EdDSA signing with Shamir-shared keys.
- A FROST3 two-nonce preprocessing round that can run before the message is
  known, followed by one signing round.
- Binding of an opaque caller-supplied context, the signer set, aggregate nonce
  commitments, public key, and message into the BLAKE3 nonce-combining hash.
- Poseidon2 for the final EdDSA Fiat-Shamir challenge.
- Signature-share aggregation with optional identifiable abort.
- Dealerless DKG requiring valid contributions from every configured participant.
- Resharing to a different party set and/or threshold without changing or
  reconstructing the signing key.
- Serde support for protocol messages and zeroization of secret state on drop.

The package name is `taceo-threshold-eddsa` and the library is
`taceo_threshold_eddsa`. It was previously named
`taceo-threshold-eddsa-babyjubjub` and supported Baby Jubjub only. The crate
currently requires Rust 1.90 or newer.

```toml
[dependencies]
taceo-threshold-eddsa = "0.1"
```

## Curves

The protocol types are generic over the curve, selected by a type parameter
implementing `eddsa::EdDSACurve`. Two curves are supported, each behind a
feature flag, and both features are enabled by default:

| Curve | Feature |
| --- | --- |
| Baby Jubjub (BN254 scalar field) | `babyjubjub` |
| Jubjub (BLS12-381 scalar field) | `jubjub` |

The crate builds with either feature alone or with neither. For each enabled
curve, the modules `taceo_threshold_eddsa::babyjubjub` and
`taceo_threshold_eddsa::jubjub` provide the aliases `Config`, `BaseField`,
`ScalarField`, `Affine`, `Curve`, `Session`, `SigShare`, `PartialCommitments`,
`Commitments` and `KeyShare`. `Curve` is the projective curve type that
distributed key generation and resharing are instantiated with.

```rust,ignore
use taceo_threshold_eddsa::jubjub::{Session, PartialCommitments, Commitments, KeyShare};
// `Session` is `EdDSASession<ark_ed_on_bls12_381::JubjubConfig>`, and so on.
// For Baby Jubjub use `taceo_threshold_eddsa::babyjubjub` instead.
```

## Network requirements

The protocol APIs operate on already-delivered messages and identify senders
only by the party ID embedded in each message. That ID is a self-claimed field:
before passing a commitment or signature share to the aggregation APIs, check
that its `party_id()` equals the identity the transport authenticated. Never
trust an ID carried only by an unauthenticated transport — a message accepted
under the wrong ID lets its sender speak, and be blamed, as someone else.

| Protocol step | Required channel | Why |
| --- | --- | --- |
| FROST3 preprocessing commitments and signature shares | **Authenticated signer-to-aggregator communication** | The aggregator must attribute each contribution to the correct signer. Reliable broadcast is not required for the signing flow implemented here. |
| Signing requests (context, signer set, aggregate commitments, message) | **Authenticated aggregator-to-signer communication** | Blame from `sign_agg_with_identifiable_abort` is sound only if every signer received exactly the inputs the aggregator later verifies against. A tampered request makes the honest recipient's share fail validation, so the honest signer is blamed. |
| DKG round-one polynomial commitments and proof of possession | **Reliable broadcast to every DKG party** | All honest parties must use the same commitments and derive the same public key and public-key shares. |
| DKG round-two polynomial evaluations | **Private, authenticated point-to-point channel** | Each evaluation is a secret intended only for its recipient. |
| DKG restarts | **Agreement on a fresh session and participant set** | Discard an aborted run and generate fresh polynomials before retrying. |
| Reshare sender set, old/new parameters, public key, public-key shares, and session context | **Global agreement before starting** | Every old sender and new receiver must execute the same handover. |
| Reshare polynomial commitments and proof of possession | **Reliable broadcast from each selected old sender to every new party** | A sender must not equivocate about the polynomial against which private evaluations are checked. |
| Reshare polynomial evaluations | **Private, authenticated point-to-point channel** | Each new party receives a different secret evaluation. |
| Reshare restarts | **Agreement on a fresh session and sender set** | Discard an aborted run and generate fresh polynomials before retrying. |

The authenticated channels must also be replay-protected and bind each message
to its protocol, session, sender, and recipient. DKG round-one proofs bind the
session context; private round-two messages carry only a scalar. A share replayed
from another session fails validation and can incorrectly implicate its honest
author. The same transport binding is required for signing messages.

Reliable broadcast means more than best-effort multicast. In particular, if one
honest participant accepts a broadcast from a sender, all honest participants
that complete the step must accept the same payload from that sender. Do not
advance merely because a local node has received enough mutually inconsistent
point-to-point copies.

Protocol deserializers cap participant-sized collections at the largest count
representable by a `u16`. This is a defense-in-depth limit, not a network frame
limit: reject oversized byte frames before invoking Serde, because the input
format and individual field encodings may allocate while decoding.

## Threshold signing

The protocol proceeds as follows:

- `EdDSASession::pre_round` samples two secret, single-use nonces and
  returns their public, identity-bound `PartialEdDSACommitments`.
- The aggregator selects a signing set of at least the threshold size and calls
  `EdDSACommitments::pre_agg`; aggregation canonicalizes the party order
  and rejects empty or duplicate sets.
- Each selected party consumes its session with
  `EdDSASession::sign_round`. The signer validates its identity and
  committee metadata and derives both its Lagrange coefficient and the public key
  internally, from the `DLogShareShamir` it was given. `sign_round` takes no
  public key argument, so a signer cannot be pointed at a key it does not hold a
  share of.
- The aggregator calls `sign_agg` or, when public-key shares and individual
  commitments are available, `sign_agg_with_identifiable_abort`.

The high-level message flow is:

```text
signers                         aggregator
   |-- pre-round commitments ------>|
   |                                | select signer set T
   |<-- (context, T, aggregate commitments, public key, message)
   |-- signature shares ----------->|
   |                                | aggregate and verify
   |                                `--> ordinary EdDSA signature
```

Party IDs, the committee size, and the signing threshold are `NonZeroU16`
values, so a zero ID is unrepresentable and rejected already during
deserialization. DKG parameters, both old and new resharing parameters, and
signing key shares require `2 <= t <= n`; construction and deserialization
reject threshold one, which would give every participant the complete signing key.

We recommend limiting the total committee size `n` to **128 participants**,
following the [FROST3 signing draft (BIP 445)](https://github.com/siv2r/bip-frost-signing#footnotes),
which adopts this bound to address adaptive-corruption concerns related to the
Low-Dimensional Vector Representation (LDVR) problem. This recommendation applies
to the full committee, including participants not selected for a particular
signing session, and is not enforced by the API. The draft's security rationale
is specific to secp256k1; establishing the corresponding adaptive-security
guarantees for Baby Jubjub or Jubjub requires a separate analysis.

Commitments and signature shares carry party IDs, and public-key shares used
for identifiable abort are supplied in a `BTreeMap<NonZeroU16, Affine>`. The map must
come from an authenticated, immutable source such as the DKG or reshare output;
the type system cannot
authenticate application-provided public-key metadata. Prefer
`sign_agg_with_identifiable_abort` when an invalid share must be attributed;
plain `sign_agg` only combines shares and may therefore return a signature that
does not verify if a participant supplied a malformed share.

`sign_agg_with_identifiable_abort` fails with `IdentifiableAbortError`, which
separates the two outcomes that must not be conflated:
`MaliciousParties` names the parties whose share failed validation, while
`InvalidInput` means the aggregator's own inputs were inconsistent, so nothing
was validated and nobody may be accused. Read the attribution with
`IdentifiableAbortError::malicious_parties`; logging the error alone discards it.

A `DLogShareShamir` binds its scalar to a party ID, the committee size, the
threshold, and the public key. Build it with `DLogShareShamir::new`, which
rejects zero secret shares, out-of-range metadata, and a small-order public key;
deserialization enforces the same invariants, so a persisted share cannot be
loaded with its binding altered.

### Nonce and session safety

`EdDSASession` deliberately cannot be cloned and `sign_round` consumes it.
Never reuse or restore its nonce state. Secret-key shares and DKG or reshare
polynomial evaluations must be stored and transported as secrets.

`sign_round` and the aggregation APIs take an opaque `context: &[u8]` that is
mixed into the nonce-binding hash. Every participant of one session must use
byte-identical context bytes, alongside the same signer set, public key, and
message; a participant with a mismatched context produces an invalid share and
is blamed by `sign_agg_with_identifiable_abort`. Use the context to bind the
session to application data — a unique session identifier, an application
label, a key epoch. Unforgeability does not depend on it (the fresh nonce
commitments already make each session's binding factor unique), and it is not
verifier-visible domain separation: the final signature is a plain EdDSA
signature over the message and verifies regardless of the context it was
produced under. An empty context is therefore safe, but forgoes the early
abort on crossed sessions that a unique per-session context provides.

### Side-channel limitations

The implementation uses arkworks curve and field arithmetic, and the two curves
differ in how scalar multiplication treats secret scalars.

- Baby Jubjub: `taceo-ark-babyjubjub` replaces the arkworks scalar
  multiplication with a Montgomery ladder that performs the same sequence of
  group operations for every scalar. This is a best-effort mitigation: the
  arkworks 0.6 field arithmetic underneath is not constant-time, and the
  ladder's masked selects are not guaranteed to survive compilation as
  branch-free code.
- Jubjub: `ark-ed-on-bls12-381` uses the default arkworks double-and-add, which
  is variable time, so the running time of signing and key generation depends on
  the secret scalars.

Consequently, this crate must not be treated as resistant to local timing,
cache, branch-trace, power, or similar side-channel attackers, and on Jubjub
not even in the best-effort sense. Deploy it only where that threat is
excluded or use a separately reviewed constant-time arithmetic backend.

## Distributed key generation

`keygen::Parameters::new(n, t)` requires `2 <= t <= n` and configures an `n`-party
sharing whose polynomial degree is `t - 1`; any `t` resulting shares can sign.
Note that the source protocol document uses `t` for the polynomial _degree_
instead, so its `t` maps to `Parameters::new(n, t + 1)` here.

Key generation and resharing take an opaque session context (`context: &[u8]`)
that must be globally unique per run, not merely agreed. The context is the only
run-specific input to the proof-of-possession context, so reusing it with the
same parameters makes round-one broadcasts replayable: an adversary with network
control can suppress an honest party's fresh broadcast, inject its stale one from
the earlier run, and have that party's fresh private evaluations fail against the
stale commitments — which incorrectly implicates an honest party and aborts the
run. Use fresh
random bytes per run and never derive the context from configuration alone.
The context is not carried in the protocol
messages: a party running with a different context fails proof verification at
every peer and is reported as malicious, so establish agreement on the context
before starting the run.

1. Every party creates `keygen::round1::RoundOne` with identical parameters and
   session context. It reliably broadcasts `get_broadcast_message()`, containing
   coefficient commitments and a Schnorr proof of possession. Each recipient
   passes that broadcast and its authenticated sender ID to `add_party_communication`.
2. After every other participant's broadcast verifies, `round2()` creates the
   private polynomial evaluations. Deliver each `get_party_communication(recipient)`
   over a confidential, authenticated channel bound to this session and recipient,
   and process received shares with `add_party_communication`.
3. After every other participant's share verifies, `finalize()` returns
   `keygen::finished::Finished`, containing the local secret share, every
   public-key share, the aggregate public key, and the agreed threshold. Compare
   `agreement_digest()` across participants before using the key; this does not
   replace reliable broadcast.

All `n` participants must contribute even though only `t` resulting shares are
needed to sign. An invalid contribution aborts the run. A missing contribution
prevents advancement; abort if the application's delivery deadline expires.
There is no participant-exclusion, complaint, or public share-revelation API.
Never publish private evaluations to recover from a timeout: an honest
recipient's revealed evaluation, combined with evaluations already held by
corrupt participants, can disclose a dealer's entire polynomial.

To retry, discard the old state, agree on the new participant set and parameters,
and start a new run with fresh randomness and a fresh context. A failure
identifies a sender locally when a cryptographic check fails; it does not produce
a publicly verifiable proof of private delivery. A timeout alone is not proof
that its sender acted maliciously.

Like the ordinary FROST/Pedersen DKG, this protocol does **not** guarantee an
unbiased public key. A last broadcaster can try known secret contributions until
the resulting public key has a desired property, and abort/retry choices can
introduce further bias. Schnorr proofs prevent rogue-key attacks; they do not
force independently chosen contributions. Applications needing unbiased
randomness require a protocol designed for that guarantee.

## Resharing

Resharing replaces the Shamir sharing while preserving the secret key and
public key. It can change `n`, change `t`, rotate participants, or refresh shares
for the same configuration. Both the old and new `Parameters` require
`2 <= t <= n`.

> [!WARNING]
> Resharing does not cryptographically revoke or erase the old shares. During
> handover, both the old and new sharings authorize the same public key. After
> every honest participant has durably committed to the same successful new
> epoch, securely erase the old shares and make honest signers reject stale
> epoch/session coordination. Epoch checks alone cannot stop an attacker that
> has retained an old threshold. Proactive security across refreshes requires
> secure erasure and fewer than the threshold shares being compromised in each
> epoch; otherwise retained shares can accumulate across epochs.

1. All participants first agree on identical old and new `Parameters`, the old
   public key, a fresh session context, and a selected old-party sender set containing
   at least the old threshold. Build it with
   `ReShareSenderSet::for_pk_and_parameters`, `add_party`, and `correct`.
2. Each selected old party creates a `ReShareProtocolSender`. Its polynomial
   commitment from `get_broadcast_message()` requires reliable broadcast to all
   new parties. Its `get_party_communication(new_party)` result is delivered
   privately to that new party. These two deliveries may happen in parallel.
3. Each new party creates a `ReShareProtocolReceiver`, adds every selected old
   sender's broadcast and private message with
   `add_old_party_communication`, and calls `finalize()`.

Like the DKG, resharing follows an abort-on-error model. Every selected old
sender must contribute a valid broadcast and a valid private evaluation to every
new party. An invalid contribution aborts the run. A missing contribution
prevents advancement; abort if the application's delivery deadline expires.
There is no participant-exclusion, complaint, or public share-revelation API.
Never publish private evaluations to recover from a timeout: the constant term
of a sender's resharing polynomial is its own secret key share, so its revealed
evaluations, combined with evaluations already held by corrupt new parties, can
disclose that share.

To retry, discard the old state, agree on the new sender set (and parameters, if
they changed), and start a new run with fresh randomness and a fresh context. A
failure identifies a sender locally when a cryptographic check fails; it does
not produce a publicly verifiable proof of private delivery. A timeout alone is
not proof that its sender acted maliciously.

Do not let each receiver choose its own sender set, and note that **the
public-key check cannot detect a violation**. Resharing combines the selected
senders as `P_S(Z) = Σ_{i∈S} λ_i^S · f_i(Z)`; every Lagrange coefficient depends
on the selected set `S`, but `P_S(0)` is the signing key for _every_ valid `S`.
Receivers that disagreed on `S` therefore hold points on unrelated polynomials
while both reconstruct the correct public key, so `finalize` succeeds on both
sides and the shares silently fail to interpolate. The DKG has no such blind
spot: there a divergent dealer set changes the public key itself.

Compare `Finished::agreement_digest()` across all receivers and treat any
mismatch as a failed run **before** erasing the old shares. The digest covers the
session context, `threshold`, `contributing_parties`, `pk`, and `pk_shares` — everything
that must agree — and excludes the per-party `my_idx` and `sk_share`. The selected sender
set is also reported directly as `Finished::contributing_parties`; for a reshare
these are old-committee indices, whereas `pk_shares` is keyed by new-party index.

## Outputs and interoperability

DKG and reshare return `keygen::finished::Finished<C>`, where `C` is the
projective group of the curve, available as the alias `babyjubjub::Curve` or
`jubjub::Curve` (`ark_babyjubjub::EdwardsProjective` for Baby Jubjub and
`ark_ed_on_bls12_381::EdwardsProjective` for Jubjub); pass it as the type
parameter when starting key generation (`keygen::round1::RoundOne<Curve>`) or
resharing. Its `sk_share` can be converted into
`key_share::DLogShareShamir` for signing by binding the share to its party
ID, total party count, and threshold; `pk` and `pk_shares` supply the public
values required for verification and identifiable abort.
Use `Finished::my_idx` and `Finished::threshold` for the signing-share identity
and threshold, and the length of `Finished::pk_shares` for the total party count.
After a reshare, these describe the new committee. `contributing_parties` names
all DKG participants or the selected old senders of a reshare.
`agreement_digest()` reduces every value that must agree across participants,
including the threshold, to one comparable 32-byte hash.

## Error attribution

The message-intake APIs — `RoundOne::add_party_communication`,
`RoundTwo::add_party_communication`, and
`ReShareProtocolReceiver::add_old_party_communication` — return
`keygen::MessageError`, which keeps three outcomes apart:

- `MaliciousParty` attributes a failed cryptographic check to the authenticated
  sender, assuming all parties agreed on parameters and context.
- `Malformed` does not. The message did not fit the local protocol view, most
  often because the _local_ node is misconfigured — a node started with different
  `Parameters` derives a different proof-of-possession context and expects a
  different commitment count, so every honest peer looks wrong to it.
  Disqualifying on this basis would remove an honest participant.
- `LocalFault` means the caller misused the API, so no remote message was
  evaluated.

Use `MessageError::attributable_parties()` to inspect local attribution. The
`Display` output retains the relevant party IDs. Abort after a rejected protocol
contribution and investigate its cause before deciding which participants to
include in a fresh run.

The final threshold signature is an
`eddsa::EdDSASignature<Config>` for the curve used and is verified exactly like a regular
signature:

```rust,ignore
let valid = public_key.verify(message, &signature);
```

## References

- Tim Ruffing et al., [ROAST: Robust Asynchronous Schnorr Threshold
  Signatures](https://eprint.iacr.org/2022/550.pdf), especially the FROST3
  signing algorithms and identifiable-abort construction.
- Zcash Foundation, [`frost-core` DKG implementation](https://github.com/ZcashFoundation/frost/blob/frost-core/v3.0.0/frost-core/src/keys/dkg.rs).
- Chelsea Komlo and Ian Goldberg, [FROST: Flexible Round-Optimized Schnorr Threshold Signatures](https://eprint.iacr.org/2020/852), including the discussion of DKG bias in section 2.3.
- TACEO, [OPRF protocol documentation](https://github.com/TaceoLabs/oprf-service/tree/main/docs),
  section “Key Generation and Reshare” ([PDF](https://github.com/TaceoLabs/oprf-service/blob/main/docs/oprf.pdf),
  [Typst source](https://github.com/TaceoLabs/oprf-service/blob/main/docs/oprf.typst)).

## License

Licensed under either of Apache License, Version 2.0 or the MIT license, at your
option.
