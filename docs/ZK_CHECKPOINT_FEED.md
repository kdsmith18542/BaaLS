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

## Not yet wired

The EVM submitter loop still submits the v1 zk entrypoint. Wiring `submitZkDormancyClaimV2` needs
ChronoNode to include/select the signed checkpoint for its proof and the submitter to call
`encode_submit_zk_dormancy_v2`; `zkProofEnabled` stays false until that and the Resurgence
deployment steps land.
