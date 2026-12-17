# Changelog

## [0.1.0] — Unreleased (pre-production)

### Added (2026-12-17 read-only contract views)
- `baals_view_contract` host function: a contract runs another contract's method read-only (no
  storage writes, nested calls or value; side effects discarded) and receives its output, so
  compilers can offer typed return values without reentrancy into state-changing code.

### Added (2026-12-17 ChronoNode proof host functions)
- Pure contract host functions `baals_chrono_verify_proof`, `baals_chrono_verify_range` and
  `baals_json_query`: contracts verify caller-supplied ChronoNode block proofs against a pinned
  checkpoint signer and read JSON fields deterministically (`src/chrono_host.rs`).

### Changed (2026-12-17 open transaction submission)
- `POST /api/v1/transactions` accepts signed transactions from any client without an admin JWT,
  so wallets and tools can deploy (`ContractDeploy`) and call contracts on a remote node. The
  response includes `tx_hash`. Validator-set changes still require the operator's loopback JWT.

### Fixed (2026-12-17)
- The ledger applied a `ValidatorSetChange` from any sender; it now requires a current validator
  (when a validator set exists), which also covers transactions gossiped by peers.

### Added (2026-12-16 contract value and events)
- Contract calls move native value: a `ContractCall`'s `value` now reaches the called contract, `baals_call_contract` moves its `value` argument to the callee, and the new `baals_transfer_value` host function pays a wallet. `baals_get_call_value` reads the value received. All of a call's transfers apply only if it succeeds, and the ledger re-checks each against balances changed earlier in the block.
- Contract events are broadcast on a new WebSocket channel, `contracts`, after each applied block (produced or received from peers), with the contract id, topic, data, transaction hash and block height.
- Tests in `tests/contract_value_and_events.rs`.

### Fixed (2026-12-16)
- A contract's storage-root update after a call read its account from committed storage, dropping balance changes made earlier in the same block.

### Added (2026-05-19 completeness pass)
- Canonical HTTP API namespace support under `/api/v1/*` with backward-compatible legacy route aliases.
- API endpoint contract smoke tests in `tests/cli_lifecycle.rs`.
- CQ regression coverage for contract-call value rollback safety (`CQ-1`) in `tests/cq_regression.rs`.
- Transaction lookup + finality APIs: `/api/v1/transactions/{hash}` and `/api/v1/transactions/{hash}/finality` (legacy `/tx/{hash}` aliases).
- Total supply query surfaces: `baalsd query supply`, `GET /api/v1/supply` (legacy `/supply` alias).
- Prometheus-style runtime endpoint: `GET /metrics`.
- Short-lived JWT admin auth flow: `POST /auth/token` (loopback + node-key signature proof).
- CLI helper for JWT minting: `baalsd api token --private-key <hex>`.
- HTTPS API serving support via `tiny_http` rustls mode when `network.tls_enabled = true`.
- Node.js native SDK entrypoints (`sdk/nodejs-native/index.js`, `index.d.ts`).
- Release checksum manifest in `RELEASES.md`.
- Batch tx-index regression tests for both backends in `tests/tx_index_batch_regression.rs`.
- Storage checksum regression tests for both backends in `tests/storage_checksums.rs`.

### Changed (2026-05-19 completeness pass)
- `api` CLI subcommands now execute live HTTP requests instead of printing static examples.
- Placeholder-success paths in selected `p2p`, `contract`, and `admin` subcommands now return explicit not-implemented errors.
- Compliance and operating docs updated to align with actual route surface, quality-gate status, and SDK support matrix.
- Node.js package naming clarified: `sdk/nodejs` renamed to `@baals/sdk-ffi` to avoid package-name collision with native addon metadata.
- Runtime/CLI transaction introspection now includes stored status and confirmation/finality depth metadata.
- Sled/Redb batch write handling now preserves tx->block reverse mapping for reliable status/finality lookup.
- Reorg path now enforces common-ancestor discovery with configurable `max_reorg_depth` and rejects divergent forks that would require rollback support not yet present.
- Mutating HTTP routes now require valid Bearer JWTs (HS256) instead of static admin token strings.
- Sled/Redb now persist per-block SHA256 checksums; `db verify` recomputes and validates checksums for integrity reporting.
- Reorg logging now includes ancestor/height transitions and before/after state roots for traceability.
- When TLS API mode is enabled, HTTP handling can be limited to `/health` while full API routes are served over HTTPS.


### Security
- **P0**: WASM host function gas exhaustion now properly aborts execution instead of silently continuing.
- **P0**: Contract deployment state changes (code, deployer, init side effects) now committed atomically in block batch.
- **P0**: P2P TlsConfig::load now pins CA certificates from `ca_cert_path` parameter.
- **P0**: Consensus validation enforced on all block import paths (sync, fork, direct).
- **P1**: Keystore PBKDF2 iterations increased to 600,000; SALT_LEN increased to 32 bytes.
- **P1**: Keystore atomic writes (temp file + rename), Unix 0600 permissions, symlink rejection, full plaintext zeroization.
- **P1**: FFI: `baals_sdk_submit_tx` now uses proper string parsing; distinct reinit error code; added `baals_sdk_shutdown` and `baals_sdk_version`.
- **P1**: Go SDK input validation (regex) on binPath/dataDir to prevent command injection.
- **P1**: NodeJS native SDK path traversal prevention (rejects `..` in data_dir).
- **P1**: Kubernetes deployment `runAsNonRoot: true` security context.
- **P1**: GitHub Actions pinned to commit SHAs for supply-chain security.
- **P2**: Mempool byte accounting uses `payload_size_estimate` instead of `size_of_val`.
- **P2**: All mempool/consensus arithmetic uses `saturating_add`/`saturating_sub`.
- Added `--allow-insecure-dev-network` flag (must be explicitly set for non-TLS P2P).
- Added `deny.toml` for cargo-deny license/security/dependency scanning.
- Added `SECURITY.md` with threat model, disclosure process, hardening checklist.

### Added
- CI: `cargo audit`, `cargo deny`, `--all-features` tests, `--release` tests.
- Wasmtime upgraded from 27.0 to 43.0.1.
- sha2 upgraded to 0.11.0.
- criterion upgraded to 0.8.2.
- actions/checkout upgraded to v6.

### Fixed
- Pre-existing compilation errors: SparseMerkleTree API, LedgerError variants, TransactionPayload::Data match arm, contract_events_tree field, duplicate bincode import.
- Spec_Compliance_Notes.md header corrected (12 resolved, 10 WONTFIX deviations).
- Cargo.lock cranelift-codegen at 0.130.2 (AIKIDO-2025-10778 false positive — already patched).

### Dependencies
| Crate | Version | Notes |
|-------|---------|-------|
| wasmtime | 43.0.1 | WASM runtime sandbox |
| ed25519-dalek | 2.2 | Ed25519 signatures |
| sled | 0.34 | Default storage backend |
| redb | 2.x | Alternative storage backend |
| tokio | 1.x | Async runtime |
| rustls | 0.23 | TLS for P2P |
| aes-gcm / pbkdf2 | 0.10 / 0.12 | Keystore encryption |
| sha2 | 0.11 | Hashing |
