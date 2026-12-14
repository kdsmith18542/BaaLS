# BaaLS zk v2 checkpoint feed

`POST /api/v1/oracle/checkpoint` is the loopback-only endpoint ChronoNode uses to turn a v2
activity-index root into a signed EIP-712 checkpoint.

## Request

```json
{
  "source_chain_id": "bitcoin",
  "tip_height": 800010,
  "tip_hash": "0x...",
  "indexed_from_height": 0,
  "indexed_height": 800010,
  "activity_root": "0x...",
  "checkpoint_time": 0,
  "nonce": 0
}
```

The server rejects `tip_height != indexed_height`, reversed coverage, zero/invalid hashes, and
long chains. It overwrites `checkpoint_time` with BaaLS's clock and `nonce` with the persisted
latest nonce + 1 for the chain.

## Response

```json
{
  "checkpoint": { "...": "signed fields, with server time and nonce" },
  "signature": "0x<65-byte r||s||v>",
  "signer": "0x<checkpoint signer address>",
  "digest": "0x<eip-712 digest>"
}
```

The feed is persisted under `oracle:checkpoint:{chain}:{nonce}` and
`oracle:checkpoint:latest:{chain}` in the oracle namespace.

## Key separation and configuration

- `BAALS_CHECKPOINT_PRIVATE_KEY`: secp256k1 signer key. Must differ from
  `BAALS_EVM_PRIVATE_KEY` (the claim submitter); the endpoint fails closed if they match.
- `BAALS_CHECKPOINT_VERIFIER`: deployed `SP1DormancyVerifierV2` address; used as the EIP-712
  `verifyingContract`.
- `BAALS_CHECKPOINT_CHAIN_ID`: hub chain id (default `421614`, Arbitrum Sepolia).

The EIP-712 domain is `name="BaaLSCheckpoint"`, `version="1"`, and the struct is
`ZkCheckpoint(bytes32 sourceChainId,uint64 tipHeight,bytes32 tipHash,uint64 indexedFromHeight,uint64 indexedHeight,bytes32 activityRoot,uint64 checkpointTime,uint64 nonce)`.
`src/checkpoint.rs` matches the Solidity verifier and the canonical vector
(`digest 0xf8cc1ddb…b310`, signature `0x3ed9a440…1c1b`).

## Submitter wiring (2026-12-14)

The EVM submitter loop now dispatches zk attestations by `proof.zk_proof_version`:

- `zk_proof_version == 2`: requires `checkpoint` + 65-byte `checkpoint_signature` in the proof
  JSON, reads the reward from `LegacyClaimRegistry.zkRewardPerClaim(chain)`, calls
  `build_sp1_v2_calldata` (which decodes and cross-checks the 416-byte public-values blob against
  the attestation and signed checkpoint), and sends `submitZkDormancyClaimV2` with a 3,000,000 gas
  limit.
- otherwise: legacy v1 `submitZkDormancyClaim` path unchanged.

`POST /api/v1/oracle/attest` rejects structurally invalid v2 proofs before storing/counter-signing:
missing checkpoint/signature, chain mismatch, coverage failure, zero tip/root, or malformed
signature length. ChronoNode attaches the checkpoint by first POSTing the index tip/coverage/root
to `/api/v1/oracle/checkpoint`; the signed response is embedded in its proof JSON.

The submitter still never signs checkpoints; the checkpoint private key is a separate env secret
(`BAALS_CHECKPOINT_PRIVATE_KEY`) and is rejected if it equals `BAALS_EVM_PRIVATE_KEY`.
