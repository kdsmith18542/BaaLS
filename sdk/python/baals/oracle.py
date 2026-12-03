"""Dormancy oracle helpers — encode and query Resurgence Protocol dormancy proofs.

Covers:
- Constructing the canonical dormancy challenge message (matches BaaLS/ChronoNode format)
- Building BaaLS oracle attestation payloads
- Querying ChronoNode dormancy endpoints
- Submitting dormancy attestations to BaaLS
"""

from __future__ import annotations

import hashlib
import json
import struct
import time
from dataclasses import dataclass
from typing import Optional

import httpx


CANONICAL_DORMANCY_PREFIX = "chrononode:dormancy:v1"


@dataclass
class DormancyStatus:
    chain: str
    address: str
    status: str  # "active" | "dormant" | "offline" | "unknown"
    dormant_since_block: Optional[int] = None
    current_block: Optional[int] = None
    threshold_blocks: Optional[int] = None
    evm_wallet: Optional[str] = None


@dataclass
class DormancyProof:
    chain: str
    address: str
    dormant_since_block: int
    current_block: int
    threshold_blocks: int
    evm_wallet: str
    proof_type: str      # "ed25519" | "sp1_groth16"
    signature_hex: str   # ed25519 sig from ChronoNode operator key, OR empty for zk proofs
    zk_proof: Optional[str] = None
    public_inputs: Optional[dict] = None

    def canonical_message(self) -> bytes:
        """Canonical message matching the on-chain WASM oracle contract format.

        Format: ``{version}:{chain_id}:{address}:`` + big-endian u64 block numbers
        (dormant_since_block ++ current_block ++ threshold_blocks as 8 bytes each).

        Note: The off-chain resurge-wallet uses a human-readable decimal format.
        This matches the on-chain WASM contract's ``canonical_message()`` output.
        """
        prefix = (
            f"{CANONICAL_DORMANCY_PREFIX}"
            f":{self.chain}"
            f":{self.address}:"
        ).encode("utf-8")
        return (
            prefix
            + struct.pack(">Q", self.dormant_since_block)
            + struct.pack(">Q", self.current_block)
            + struct.pack(">Q", self.threshold_blocks)
        )

    def canonical_message_human(self) -> str:
        """Human-readable decimal format used by resurge-wallet for signing.

        Format: ``chrononode:dormancy:v1:{chain}:{address}:{evm}:{dormant}:{current}:{threshold}``
        """
        return (
            f"{CANONICAL_DORMANCY_PREFIX}"
            f":{self.chain}"
            f":{self.address}"
            f":{self.evm_wallet}"
            f":{self.dormant_since_block}"
            f":{self.current_block}"
            f":{self.threshold_blocks}"
        )

    def to_baals_payload(self) -> dict:
        """Serialise for submission to BaaLS oracle endpoint."""
        return {
            "chain": self.chain,
            "address": self.address,
            "dormant_since_block": self.dormant_since_block,
            "current_block": self.current_block,
            "threshold_blocks": self.threshold_blocks,
            "evm_wallet": self.evm_wallet,
            "proof_type": self.proof_type,
            "signature": self.signature_hex,
            "zk_proof": self.zk_proof,
            "public_inputs": self.public_inputs,
        }


class OracleClient:
    """Query ChronoNode for dormancy data and submit attestations to BaaLS.

    Parameters
    ----------
    chrononode_url : str
        ChronoNode REST API base URL, e.g. ``"https://chrono.baals.network"``.
    baals_url : str | None
        BaaLS node API base URL for attestation submission.
    verify_ssl : bool
        Set to ``False`` for self-signed certificates.
    """

    def __init__(
        self,
        chrononode_url: str,
        baals_url: Optional[str] = None,
        *,
        verify_ssl: bool = True,
        timeout: float = 30.0,
    ):
        self._chrono = chrononode_url.rstrip("/")
        self._baals = baals_url.rstrip("/") if baals_url else None
        self._http = httpx.Client(verify=verify_ssl, timeout=timeout)

    def close(self):
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------
    # ChronoNode queries
    # ------------------------------------------------------------------

    def get_dormancy_status(self, chain: str, address: str) -> DormancyStatus:
        """Query ChronoNode for the dormancy status of a non-EVM address."""
        resp = self._http.get(f"{self._chrono}/v1/chains/{chain}/addresses/{address}/dormancy")
        resp.raise_for_status()
        data = resp.json()
        return DormancyStatus(
            chain=chain,
            address=address,
            status=data.get("status", "unknown"),
            dormant_since_block=data.get("dormant_since_block"),
            current_block=data.get("current_block"),
            threshold_blocks=data.get("threshold_blocks"),
            evm_wallet=data.get("evm_wallet"),
        )

    def get_dormancy_proof(self, chain: str, address: str) -> DormancyProof:
        """Fetch a signed dormancy proof from ChronoNode."""
        resp = self._http.get(
            f"{self._chrono}/v1/chains/{chain}/addresses/{address}/dormancy/proof"
        )
        resp.raise_for_status()
        data = resp.json()
        return DormancyProof(
            chain=chain,
            address=address,
            dormant_since_block=data["dormant_since_block"],
            current_block=data["current_block"],
            threshold_blocks=data["threshold_blocks"],
            evm_wallet=data.get("evm_wallet", ""),
            proof_type=data.get("proof_type", "ed25519"),
            signature_hex=data.get("signature", ""),
            zk_proof=data.get("zk_proof"),
            public_inputs=data.get("public_inputs"),
        )

    def get_sp1_proof(
        self, chain: str, address: str, *, mock: bool = False
    ) -> DormancyProof:
        """Request SP1 Groth16 zkVM proof generation (may take 30+ seconds)."""
        params = {"mock": "true"} if mock else {}
        resp = self._http.get(
            f"{self._chrono}/v1/proofs/{address}/sp1",
            params={"chain": chain, **params},
            timeout=120.0,
        )
        resp.raise_for_status()
        data = resp.json()
        return DormancyProof(
            chain=chain,
            address=address,
            dormant_since_block=data.get("dormant_since_block", 0),
            current_block=data.get("current_block", 0),
            threshold_blocks=data.get("threshold_blocks", 0),
            evm_wallet=data.get("evm_wallet", ""),
            proof_type="sp1_groth16",
            signature_hex="",
            zk_proof=data.get("zk_proof"),
            public_inputs=data.get("public_inputs"),
        )

    def get_last_seen(self, chain: str, address: str) -> dict:
        """Get the last-seen block height for a watched address."""
        resp = self._http.get(
            f"{self._chrono}/v1/chains/{chain}/addresses/{address}/last-seen"
        )
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # BaaLS attestation submission
    # ------------------------------------------------------------------

    def submit_attestation(
        self,
        proof: DormancyProof,
        *,
        baals_url: Optional[str] = None,
        auth_token: Optional[str] = None,
    ) -> dict:
        """Submit a dormancy attestation to a BaaLS node's oracle namespace.

        Parameters
        ----------
        proof : DormancyProof
        baals_url : str | None
            Override the BaaLS URL set at construction.
        auth_token : str | None
            JWT bearer token for authenticated endpoints.
        """
        base = (baals_url or self._baals or "").rstrip("/")
        if not base:
            raise ValueError("baals_url must be set to submit attestations")
        headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
        resp = self._http.post(
            f"{base}/api/v1/oracle/attest",
            json=proof.to_baals_payload(),
            headers=headers,
        )
        resp.raise_for_status()
        return resp.json()

    def query_attestation(self, chain: str, address: str, *, baals_url: Optional[str] = None) -> Optional[dict]:
        """Retrieve a recorded dormancy attestation from BaaLS."""
        base = (baals_url or self._baals or "").rstrip("/")
        if not base:
            raise ValueError("baals_url required")
        resp = self._http.get(f"{base}/api/v1/oracle/attestations/{chain}/{address}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json()


# ---------------------------------------------------------------------------
# Standalone helpers (no HTTP)
# ---------------------------------------------------------------------------

def canonical_dormancy_message_human(
    chain: str,
    address: str,
    evm_wallet: str,
    dormant_since_block: int,
    current_block: int,
    threshold_blocks: int,
) -> str:
    """Human-readable decimal format for off-chain signing (resurge-wallet).

    Format: ``chrononode:dormancy:v1:{chain}:{address}:{evm_wallet}:{dormant}:{current}:{threshold}``
    """
    return (
        f"chrononode:dormancy:v1"
        f":{chain}"
        f":{address}"
        f":{evm_wallet}"
        f":{dormant_since_block}"
        f":{current_block}"
        f":{threshold_blocks}"
    )

# Keep original name as alias (used in resurge-wallet flow)
canonical_dormancy_message = canonical_dormancy_message_human


def proof_hash(proof: DormancyProof) -> bytes:
    """SHA-256 of the on-chain canonical message (binary block numbers).

    Matches the WASM oracle contract's canonical_message() + sha256 format.
    """
    return hashlib.sha256(proof.canonical_message()).digest()
