"""Async HTTP client for BaaLS — mirrors BaaLSClient using httpx.AsyncClient."""

from __future__ import annotations

import httpx

from baals.auth import auth_token_request
from baals.client import Keypair
from baals.transaction import Transaction


class AsyncBaaLSClient:
    """Async BaaLS node client.  Usage::

        async with AsyncBaaLSClient("https://baals.network", keypair) as client:
            block = await client.get_block_latest()

    Parameters
    ----------
    base_url : str
    node_keypair : Keypair | None
        Required for write/admin operations.
    verify_ssl : bool
    timeout : float
    """

    def __init__(
        self,
        base_url: str,
        node_keypair: Keypair | None = None,
        *,
        verify_ssl: bool = True,
        timeout: float = 30.0,
    ):
        self._base = base_url.rstrip("/")
        self._kp = node_keypair
        self._token: str | None = None
        self._http = httpx.AsyncClient(
            base_url=self._base,
            verify=verify_ssl,
            timeout=timeout,
        )

    async def aclose(self):
        await self._http.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.aclose()

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    async def authenticate(self, *, ttl_seconds: int = 900) -> str:
        if self._kp is None:
            raise ValueError("node_keypair required for authentication")
        body = auth_token_request(self._kp.sk, self._kp.pk_hex, ttl_seconds=ttl_seconds)
        resp = await self._http.post("/api/v1/auth/token", json=body)
        resp.raise_for_status()
        self._token = resp.json()["token"]
        return self._token

    async def _auth_headers(self) -> dict[str, str]:
        if self._token is None:
            await self.authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    # ------------------------------------------------------------------
    # Read endpoints
    # ------------------------------------------------------------------

    async def health(self) -> dict:
        return (await self._http.get("/api/v1/health")).json()

    async def get_block_latest(self) -> dict:
        resp = await self._http.get("/api/v1/blocks/latest")
        resp.raise_for_status()
        return resp.json()

    async def get_block(self, height: int) -> dict:
        resp = await self._http.get(f"/api/v1/blocks/{height}")
        resp.raise_for_status()
        return resp.json()

    async def get_block_by_hash(self, hash_hex: str) -> dict:
        resp = await self._http.get(f"/api/v1/blocks/hash/{hash_hex}")
        resp.raise_for_status()
        return resp.json()

    async def get_account(self, pubkey_hex: str) -> dict:
        resp = await self._http.get(f"/api/v1/accounts/{pubkey_hex}")
        resp.raise_for_status()
        return resp.json()

    async def get_transaction(self, hash_hex: str) -> dict:
        resp = await self._http.get(f"/api/v1/transactions/{hash_hex}")
        resp.raise_for_status()
        return resp.json()

    async def get_transactions_by_address(self, pubkey_hex: str) -> list[dict]:
        resp = await self._http.get(f"/api/v1/transactions/address/{pubkey_hex}")
        resp.raise_for_status()
        return resp.json()

    async def get_supply(self) -> dict:
        resp = await self._http.get("/api/v1/supply")
        resp.raise_for_status()
        return resp.json()

    async def get_peers(self) -> list:
        resp = await self._http.get("/api/v1/peers")
        resp.raise_for_status()
        return resp.json()

    async def get_signers(self) -> list:
        resp = await self._http.get("/api/v1/admin/signers")
        resp.raise_for_status()
        return resp.json()

    async def get_contract_state(self, contract_hex: str) -> dict:
        resp = await self._http.get(f"/api/v1/contracts/{contract_hex}/state")
        resp.raise_for_status()
        return resp.json()

    async def get_contract_storage(self, contract_hex: str, key_hex: str) -> dict:
        resp = await self._http.get(f"/api/v1/contracts/{contract_hex}/storage/{key_hex}")
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # Write endpoints
    # ------------------------------------------------------------------

    async def submit_transaction(self, tx: Transaction) -> dict:
        resp = await self._http.post(
            "/api/v1/transactions",
            json=tx.to_json(),
            headers=await self._auth_headers(),
        )
        resp.raise_for_status()
        return resp.json()

    async def deploy_contract(self, tx: Transaction) -> dict:
        resp = await self._http.post(
            "/api/v1/contracts/deploy",
            json=tx.to_json(),
            headers=await self._auth_headers(),
        )
        resp.raise_for_status()
        return resp.json()

    async def invoke_contract(self, tx: Transaction) -> dict:
        resp = await self._http.post(
            "/api/v1/contracts/invoke",
            json=tx.to_json(),
            headers=await self._auth_headers(),
        )
        resp.raise_for_status()
        return resp.json()

    async def query_contract(
        self,
        contract_hex: str,
        method: str,
        payload: list[int] | None = None,
    ) -> dict:
        body: dict = {"contract_id": contract_hex, "method": method}
        if payload is not None:
            body["payload"] = payload
        resp = await self._http.post("/api/v1/contracts/call", json=body)
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # Admin endpoints
    # ------------------------------------------------------------------

    async def add_signer(self, pubkey_hex: str) -> dict:
        resp = await self._http.post(
            "/api/v1/admin/signers",
            json={"public_key": pubkey_hex},
            headers=await self._auth_headers(),
        )
        resp.raise_for_status()
        return resp.json()

    async def remove_signer(self, pubkey_hex: str) -> dict:
        resp = await self._http.delete(
            f"/api/v1/admin/signers/{pubkey_hex}",
            headers=await self._auth_headers(),
        )
        resp.raise_for_status()
        return resp.json()
