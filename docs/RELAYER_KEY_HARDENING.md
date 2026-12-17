# Relayer key hardening

This note covers the secp256k1 key(s) that baalsd uses to send transactions to the
Resurgence hub, what that key could do before this change, what BaaLS now checks
before it signs, and what still has to change on the contracts.

## What the key could do before

One EOA, loaded from `oracle.evm_private_key_env`, was used by two workers on every
node service:

| Worker | Hub call | Role needed | What the key alone decided |
|---|---|---|---|
| `EVMSubmitter` | `LegacyClaimRegistry.submitLegacyClaim` / `submitZkDormancyClaim` | `DORMANCY_ORACLE_ROLE` (registry) | recipient wallet and `rewardAmount`; the `baalsAttestation` bytes are ignored on-chain |
| `RelayWatcher` | `RewardDistributor.mintForRelay` | `RELAY_MINTER_ROLE` | user, amount and nonce; the hub cannot see the spoke event |

On top of that:

- BaaLS accepted a dormancy proof signed by **any** ed25519 key.
- The v1 proof message (`version:chain_id:address:blocks`) does not cover `evm_wallet`,
  `claim_type`, `confidence_tier` or `source_tx_hash`, so the payout address and the
  reward multiplier were not signed by anyone.
- The same key's EIP-712 signature authorises permissionless `submitTransferClaim` calls.
- Nothing was post-quantum. Every on-chain authority is secp256k1 and still is.

So a leaked key could mint up to whatever the hub's own caps allow, on both paths.

> **The key for `0x201624cBa366250D08bCdA95e6eF64151687A447` was committed in a unit
> test (May 2026) in this public repository.** It stays in git history, so treat it as
> public forever. Per `RELAY_ORACLE_KEY_ROTATION.md` it was rotated on 2026-12-13 to
> `0x01DDa2030eb2FD5864131aaf9e4e2853fc1eB6Bc`, which is again one key for both roles;
> section 5 below is how to split it.

## What baalsd now checks

### 1. Pinned ChronoNode signers

`oracle.trusted_chrononode_pubkeys` lists the ChronoNode operator keys (hex ed25519).
Keys in master's `oracle.oracle_signer_pubkeys` (or `BAALS_ORACLE_SIGNER_PUBKEYS`, which
replaces that list) are pinned too, so either name works.
`POST /api/v1/oracle/attest` refuses every proof when the list is empty, and refuses
proofs signed by any key not on it.

### 2. Proofs that bind the payout (v2)

A proof whose `version` ends in `:v2` is verified over the binding message below, which
covers every field that decides who is paid and how much. v1 proofs are refused unless
`oracle.allow_unbound_v1_proofs = true` (a stop-gap until ChronoNode signs v2).

BaaLS always adds its own ed25519 signature over the same binding message
(`baals_binding_signature`, digest in `binding_digest`), for v1 and v2 proofs alike, so
a stored attestation cannot be edited between attest and submit.

Binding message (byte-exact, for ChronoNode to implement):

```text
field(x) = u32_be(len(x)) || x

field("baals:oracle:binding:v2")
field(version)            // UTF-8, e.g. "chrononode:dormancy:v2"
field(chain_id)           // UTF-8
field(address)            // UTF-8, exactly as in the proof
field(u64_be(dormant_since_block))
field(u64_be(current_block))
field(u64_be(threshold_blocks))
field(evm_wallet)         // lowercase hex without "0x", or empty
field([claim_type])       // 1 byte
field([confidence_tier])  // 1 byte
field(source_tx_hash)     // lowercase hex without "0x", or empty
field(sha256(zk_proof))   // sha256 of the lowercase hex text without "0x", or empty
field(sha256(public_inputs))
```

ChronoNode signs this message with its ed25519 key and sets `version` to `...:v2`.

### 3. Re-check before every signature

Before the EVM key signs a claim, `EVMSubmitter` re-verifies the stored attestation:
the signer is pinned, the attestation was made by this node's ed25519 key, the binding
digest and binding signature match the proof, and (if configured) the ML-DSA-65
co-signature verifies. Attestations stored before this change have no binding
signature and are refused; re-attest them.

The same check runs on all three claim paths: `submitLegacyClaim`, zk v1 and the
checkpoint-anchored zk v2 path. On the zk paths the spend limits are charged with the
`zkRewardPerClaim` value read from the registry, the amount it will actually mint.

### 4. Off-chain spend limits

Each worker keeps a ledger of what its key has signed for, and refuses to sign past:

```toml
[oracle.limits]                 # claim submitter (reward computed as the registry would)
max_tokens_per_tx = 3300
max_tokens_per_window = 10000
max_txs_per_window = 20
window_secs = 86400
state_path = "/var/lib/baals/oracle_spend_state.json"

[relay.limits]                  # mintForRelay amounts
max_tokens_per_tx = 250
max_tokens_per_window = 500
max_txs_per_window = 50
window_secs = 86400
state_path = "/var/lib/baals/relay_spend_state.json"
```

The numbers above are examples (the relay ones follow Resurgence
`docs/minting-parameters.md`). If a limits section is missing or zero, or the ledger
cannot be read, the worker does not start. A resend of the same proof or relay nonce is
not charged twice. A replacement proof for the same address (for example a new claim
type after a quarantined claim) mints again, so it is charged as a new claim. Limits are per node service: if `baalsd` and `baalsd-node2` both run
the workers with the same key, the key can sign twice the limit. Run the workers on one
service, or halve the limits.

These limits stop a compromised or buggy **node** from overspending. They do not stop
someone who holds the raw key, which is why the hub caps (section below) still matter.

### 5. Separate keys per role

`relay.evm_private_key_env` names the relay watcher's own key. If unset, it falls back
to the oracle key with a warning. `oracle.require_split_keys = true` refuses to start
the relay watcher unless its key is set and has a different address.

### 6. Post-quantum co-signature (shadow mode)

`oracle.pq_seed_env` (default `BAALS_PQ_ATTEST_SEED`) names an env var holding a
32-byte hex seed. When set, every attestation also carries an ML-DSA-65 (FIPS 204)
signature over the binding message (`pq_scheme`, `pq_pubkey`, `pq_signature`), and the
submitter verifies it. `oracle.require_pq_attestation = true` refuses to submit
attestations without a valid one.

## What is and is not post-quantum safe

- **PQ-safe (once the seed is set):** the BaaLS attestation record itself. A forged
  attestation would also need a valid ML-DSA-65 signature.
- **Not PQ-safe:** everything the hub enforces. The hub only checks
  `msg.sender` roles (secp256k1 ECDSA), EIP-712 secp256k1 signatures, and the timelock
  and admin keys behind them. ChronoNode proofs are ed25519. A quantum attacker who
  recovers any of those keys from a public key can act as that key. Moving the hub to
  PQ needs the contract changes below.

## Config to set before deploying this version

```toml
[oracle]
trusted_chrononode_pubkeys = ["<chrononode operator ed25519 pubkey hex>"]
allow_unbound_v1_proofs = true     # only until ChronoNode signs v2 proofs
pq_seed_env = "BAALS_PQ_ATTEST_SEED"
require_pq_attestation = false     # true once every stored attestation is re-attested
require_split_keys = true          # after the new relay key holds RELAY_MINTER_ROLE

[relay]
evm_private_key_env = "BAALS_RELAY_EVM_PRIVATE_KEY"
```

plus the two `limits` sections above.

## Contract changes still needed (Resurgence, not in this repo)

> **Mainnet (Option A, 2026-12-14, governance adoption pending):** Resurgence's
> `docs/attestation-signoff-resolution.md` keeps the attested oracle and relay paths
> disabled on mainnet. zk v2 claims, checked on chain against an SP1 proof and a 2-of-3
> Safe checkpoint, are the only public path, and the BaaLS submitter is a gas-paying relayer
> with no `DORMANCY_ORACLE_ROLE` or `RELAY_MINTER_ROLE`. Under that plan, items 1-7 below
> apply to the testnet canary only (where the attested path is still enabled), and the
> separate oracle and relay keys of section 5 are not needed on mainnet: there is no
> role to split. The checks in this file still matter on mainnet as a filter on what the
> relayer pays gas for, and on the testnet canary as the main guard. Note that the mainnet
> trust roots (SP1 Groth16 over BN254 and the secp256k1 Safe signers) are not
> post-quantum safe either.


1. Confirm `0x2016…A447` holds no role on any hub, and give the two roles to separate
   keys instead of the single replacement `0x01DD…B6Bc`.
2. Revoke `DORMANCY_ORACLE_ROLE` on `RewardDistributor`; its only user always reverts.
3. Set a non-zero `maxRewardPerEpoch` on every claim policy (0 means uncapped).
4. Set relay allowances (per-tx and per-period) on every authorised spoke sender.
5. Make `submitLegacyClaim` verify the attestation it is given (EIP-712 over the whole
   claim by a pinned signer set, ideally k-of-n) instead of discarding it, and use a
   different key for EIP-712 attestations than for sending transactions.
6. Have `mintForRelay` require proof that the spoke event happened (a cross-chain
   message, or k-of-n relayer signatures) instead of trusting one caller.
7. Hold the roles in a threshold signer or relayer contract rather than an EOA, and put
   timelock proposer/executor behind a multisig.
8. Follow `docs/post-quantum.md` there: a scheme/key allowlist so ML-DSA attestations
   can be required on-chain (verified off-chain with a zk proof or by a verifier
   contract) once the shadow-mode co-signatures here have run cleanly.
