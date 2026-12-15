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
  "signature": "0x<65-byte r||s||v EOA signature, or Safe EIP-1271 blob>",
  "signer": "0x<checkpoint signer address (EOA or Safe)>",
  "digest": "0x<eip-712 digest>"
}
```

The feed is persisted under `oracle:checkpoint:{chain}:{nonce}` and
`oracle:checkpoint:latest:{chain}` in the oracle namespace.

Read the latest stored checkpoint without creating a new one:

```
GET /api/v1/oracle/checkpoint/latest/{chain}
```

It returns the same `{checkpoint, signature, signer, digest}` object (HTTP 404 if none exists)
and is suitable as a URL input for `scripts/collectIndexerEvidence.js` in the protocol repo.

## Key separation and configuration

- `BAALS_CHECKPOINT_PRIVATE_KEY`: secp256k1 signer key for EOA mode. Must differ from
  `BAALS_EVM_PRIVATE_KEY` (the claim submitter); the endpoint fails closed if they match.
- `BAALS_CHECKPOINT_SAFE_ADDRESS`: Safe contract address for EIP-1271 mode. Mutually exclusive
  with `BAALS_CHECKPOINT_PRIVATE_KEY`.
- `BAALS_CHECKPOINT_SAFE_OWNER_KEYS`: comma/whitespace-separated 32-byte owner keys for the Safe
  (at least two required; must not include `BAALS_EVM_PRIVATE_KEY` or duplicate owners). BaaLS
  sorts owner signatures by address ascending and emits the concatenated Safe signature blob.
- `BAALS_CHECKPOINT_VERIFIER`: deployed `SP1DormancyVerifierV2` address; used as the EIP-712
  `verifyingContract`.
- `BAALS_CHECKPOINT_CHAIN_ID`: hub chain id (default `421614`, Arbitrum Sepolia) — also the Safe
  domain chain id in EIP-1271 mode.

### Safe EIP-1271 mode

When `BAALS_CHECKPOINT_SAFE_ADDRESS` is set, BaaLS first computes the normal `ZkCheckpoint`
EIP-712 digest, then wraps it the way Safe's fallback handler expects:
`SafeMessage(bytes message)` with `message = abi.encode(checkpointDigest)` under Safe's domain
`EIP712Domain(uint256 chainId,address verifyingContract)`. Each configured owner key signs that
Safe message hash; the response `signer` is the Safe address and `signature` is the concatenated
65-byte owner signatures sorted by owner address (length `65 * ownerCount`). The verifier sees
contract code at `checkpointSigner` and checks it through EIP-1271. `src/checkpoint.rs` pins the
Safe message-hash vector (`0x53a9c9a1…1c1f` for the test checkpoint digest). Production still
requires deploying the 2-of-3 Safe and updating `checkpointSigner` through governance.

The EIP-712 domain is `name="BaaLSCheckpoint"`, `version="1"`, and the struct is
`ZkCheckpoint(bytes32 sourceChainId,uint64 tipHeight,bytes32 tipHash,uint64 indexedFromHeight,uint64 indexedHeight,bytes32 activityRoot,uint64 checkpointTime,uint64 nonce)`.
`src/checkpoint.rs` matches the Solidity verifier and the canonical vector
(`digest 0xf8cc1ddb…b310`, signature `0x3ed9a440…1c1b`).

## Submitter wiring (2026-12-14)

The EVM submitter loop now dispatches zk attestations by `proof.zk_proof_version`:

- `zk_proof_version == 2`: requires `checkpoint` + `checkpoint_signature` in the proof JSON
  (65-byte EOA signature or variable-length EIP-1271/Safe blob up to 4096 bytes), reads the
  reward from `LegacyClaimRegistry.zkRewardPerClaim(chain)`, calls `build_sp1_v2_calldata` (which
  decodes and cross-checks the 416-byte public-values blob against the attestation and signed
  checkpoint), and sends `submitZkDormancyClaimV2` with a 3,000,000 gas limit.
- otherwise: legacy v1 `submitZkDormancyClaim` path unchanged.

`POST /api/v1/oracle/attest` rejects structurally invalid v2 proofs before storing/counter-signing:
missing checkpoint/signature, chain mismatch, coverage failure, zero tip/root, or malformed
signature hex (empty, odd-length, non-hex, or >4096 bytes). ChronoNode attaches the checkpoint by
first POSTing the index tip/coverage/root to `/api/v1/oracle/checkpoint`; the signed response is
embedded in its proof JSON.

The submitter still never signs checkpoints; the checkpoint signer key(s) are separate env
secrets and are rejected if they equal `BAALS_EVM_PRIVATE_KEY`.
