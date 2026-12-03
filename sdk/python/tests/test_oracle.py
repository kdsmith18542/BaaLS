"""Tests for the oracle module — deterministic / no HTTP required."""

from baals.oracle import (
    DormancyProof,
    canonical_dormancy_message,
    proof_hash,
)


def make_proof(**kwargs) -> DormancyProof:
    defaults = dict(
        chain="bitcoin-light",
        address="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        dormant_since_block=500_000,
        current_block=526_280,
        threshold_blocks=26_280,
        evm_wallet="0x42060A5Fc138ee019BC3F777B51c6490A1b881f0",
        proof_type="ed25519",
        signature_hex="deadbeef",
    )
    defaults.update(kwargs)
    return DormancyProof(**defaults)


def test_canonical_message_format():
    """canonical_message() returns bytes with binary block numbers (matches WASM contract)."""
    import struct
    proof = make_proof()
    msg = proof.canonical_message()
    assert isinstance(msg, bytes)
    expected_prefix = b"chrononode:dormancy:v1:bitcoin-light:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa:"
    assert msg.startswith(expected_prefix)
    # Tail: dormant_since, current_block, threshold as big-endian u64
    expected_tail = struct.pack(">Q", 500_000) + struct.pack(">Q", 526_280) + struct.pack(">Q", 26_280)
    assert msg.endswith(expected_tail)


def test_canonical_message_human():
    """canonical_message_human() returns the decimal string format for off-chain signing."""
    proof = make_proof()
    msg = proof.canonical_message_human()
    assert isinstance(msg, str)
    parts = msg.split(":")
    assert len(parts) == 9
    assert parts[3] == "bitcoin-light"
    assert parts[6] == "500000"


def test_canonical_message_standalone_helper():
    """canonical_dormancy_message() is the human-readable format."""
    proof = make_proof()
    via_helper = canonical_dormancy_message(
        chain=proof.chain,
        address=proof.address,
        evm_wallet=proof.evm_wallet,
        dormant_since_block=proof.dormant_since_block,
        current_block=proof.current_block,
        threshold_blocks=proof.threshold_blocks,
    )
    assert via_helper == proof.canonical_message_human()


def test_proof_hash_is_32_bytes():
    h = proof_hash(make_proof())
    assert len(h) == 32


def test_proof_hash_deterministic():
    p = make_proof()
    assert proof_hash(p) == proof_hash(p)


def test_proof_hash_changes_with_address():
    p1 = make_proof(address="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    p2 = make_proof(address="12cbQLzq2UgJm9jkyP47eYqyH68X57m59F")
    assert proof_hash(p1) != proof_hash(p2)


def test_proof_hash_changes_with_dormancy():
    p1 = make_proof(dormant_since_block=500_000)
    p2 = make_proof(dormant_since_block=400_000)
    assert proof_hash(p1) != proof_hash(p2)


def test_to_baals_payload_keys():
    p = make_proof()
    payload = p.to_baals_payload()
    required_keys = {
        "chain", "address", "dormant_since_block", "current_block",
        "threshold_blocks", "evm_wallet", "proof_type", "signature",
    }
    assert required_keys.issubset(payload.keys())


def test_to_baals_payload_values():
    p = make_proof()
    pl = p.to_baals_payload()
    assert pl["chain"] == "bitcoin-light"
    assert pl["dormant_since_block"] == 500_000
    assert pl["proof_type"] == "ed25519"


def test_sp1_proof_has_zk_fields():
    p = make_proof(
        proof_type="sp1_groth16",
        signature_hex="",
        zk_proof="0xdeadbeef" * 16,
        public_inputs={"merkle_root": "0xabcd"},
    )
    pl = p.to_baals_payload()
    assert pl["zk_proof"] is not None
    assert pl["public_inputs"] == {"merkle_root": "0xabcd"}
