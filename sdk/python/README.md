# BaaLS Python SDK

Python 3.9+ client for the [BaaLS](https://baals.network) blockchain node API.

## Install

```bash
pip install -e .
# or from PyPI once published:
pip install baals
```

Dependencies: `PyNaCl`, `httpx`

## Quick start

```python
from baals import BaaLSClient, Keypair, Address, Transaction, TransactionPayload

# Read-only — no keypair required
with BaaLSClient("https://baals.network") as client:
    health = client.health()
    block = client.get_block_latest()
    print(f"Height {block['index']}: {block['hash'][:16]}…")

# Authenticated — generate or load a keypair
kp = Keypair.generate()
with BaaLSClient("https://baals.network", kp) as client:
    client.authenticate()
    # Build and sign a transfer transaction
    recipient = Address.wallet(bytes.fromhex("8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"))
    tx = Transaction(
        sender_pk=bytes.fromhex(kp.pk_hex),
        recipient=recipient,
        payload=TransactionPayload.transfer(1000),
        nonce=1,
    ).sign(kp.sk_hex)
    result = client.submit_transaction(tx)
    print("Submitted:", result)
```

## Async client

```python
import asyncio
from baals import AsyncBaaLSClient

async def main():
    async with AsyncBaaLSClient("https://baals.network") as client:
        block = await client.get_block_latest()
        print(block["index"])

asyncio.run(main())
```

## Dormancy oracle

```python
from baals import OracleClient, canonical_dormancy_message

with OracleClient("https://chrono.baals.network", "https://baals.network") as oracle:
    # Check dormancy status
    status = oracle.get_dormancy_status("bitcoin-light", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    print(status.status, status.dormant_since_block)

    # Get a signed dormancy proof
    proof = oracle.get_dormancy_proof("bitcoin-light", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    print(proof.canonical_message())

    # Submit attestation to BaaLS
    result = oracle.submit_attestation(proof, auth_token="<jwt>")
    print(result)
```

## Transaction hashing

Python hash output is byte-identical to the Rust node's `Transaction::calculate_hash()` — verified by cross-language test vectors in `tests/test_transaction.py`.

## Testing

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

Integration tests (requires live nodes):
```bash
BAALS_INTEGRATION_URL=https://baals.network pytest tests/test_integration.py -v
```

## Modules

| Module | Purpose |
|--------|---------|
| `baals.client` | Sync HTTP client (`BaaLSClient`) |
| `baals.async_client` | Async HTTP client (`AsyncBaaLSClient`) |
| `baals.transaction` | Transaction building, bincode serialization, signing |
| `baals.types` | `Address`, `TransactionPayload` with bincode encoding |
| `baals.auth` | JWT auth challenge + token request generation |
| `baals.oracle` | `OracleClient` for ChronoNode + BaaLS dormancy oracle |
