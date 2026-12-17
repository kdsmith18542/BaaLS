/// Phase K — Resurgence Protocol oracle integration.
///
/// BaaLS acts as the immutable attestation registry between ChronoNode (dormancy detection)
/// and the Resurgence EVM contracts (reward minting).
///
/// Flow:
///   ChronoNode POST /api/v1/oracle/attest (DormancyProof)
///     → BaaLS verifies ChronoNode ed25519 signature
///     → BaaLS signs attestation with its own node key
///     → stores in contract-storage namespace (oracle_namespace_id)
///     → returns OracleAttestation (signed) to ChronoNode
///   ChronoNode submits OracleAttestation to Resurgence RewardDistributor on-chain
use crate::config::OracleConfig;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqSignerTrait, Verifier as PqVerifierTrait};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// Domain tag that opens every v2 binding message.
pub const BINDING_DOMAIN: &[u8] = b"baals:oracle:binding:v2";

/// ML-DSA (FIPS 204) context string for BaaLS attestation co-signatures.
pub const PQ_CONTEXT: &[u8] = b"baals-attest-v2";

/// Name recorded in `OracleAttestation::pq_scheme`.
pub const PQ_SCHEME_ML_DSA_65: &str = "ml-dsa-65";

/// Fixed 32-byte namespace used as the "contract ID" for oracle attestation storage.
/// Derived from SHA256("baals:oracle:v1") — no real WASM contract required; the REST
/// endpoint writes directly into this namespace via contract_storage_write.
pub fn oracle_namespace_id() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"baals:oracle:v1");
    let result = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&result);
    arr
}

/// Dormancy proof as submitted by ChronoNode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DormancyProof {
    /// Protocol version tag, e.g. "chrononode:dormancy:v1"
    pub version: String,
    /// Chain identifier, e.g. "bitcoin", "dogecoin"
    pub chain_id: String,
    /// Address as a hex string (bytes may be UTF-8 for UTXO chains)
    pub address: String,
    pub dormant_since_block: u64,
    pub current_block: u64,
    pub threshold_blocks: u64,
    /// ChronoNode operator ed25519 verifying key (hex, 32 bytes)
    pub signer_pubkey: Option<String>,
    /// ChronoNode operator ed25519 signature over canonical_message() (hex, 64 bytes)
    pub signature: Option<String>,
    /// EVM address (checksummed hex, 0x-prefixed) that should receive RESURGE.
    /// Required for EVMSubmitter to call submitDormancyProof on the hub chain.
    pub evm_wallet: Option<String>,
    /// Legacy claim type index (matches LegacyClaimType enum in EVM)
    #[serde(default)]
    pub claim_type: u8,
    /// Confidence tier (1-7, lower is stronger)
    #[serde(default)]
    pub confidence_tier: u8,
    /// Source transaction hash for transfer/burn claims
    pub source_tx_hash: Option<String>,
    /// Proof type tag from ChronoNode ("ed25519", "sp1_groth16", "sp1_groth16_v2")
    #[serde(default)]
    pub proof_type: String,
    /// SP1 zkVM Groth16 proof bytes (hex-encoded)
    #[serde(default)]
    pub zk_proof: Option<String>,
    /// Optional bincode SP1 proof struct for off-chain verification
    #[serde(default)]
    pub zk_proof_bincode: Option<String>,
    /// SP1 public inputs (hex-encoded)
    #[serde(default)]
    pub public_inputs: Option<String>,
    /// zk proof version: 0/1 = legacy v1, 2 = checkpoint-anchored v2
    #[serde(default)]
    pub zk_proof_version: u8,
    /// BaaLS-signed v2 activity checkpoint (only present for v2 proofs)
    #[serde(default)]
    pub checkpoint: Option<crate::checkpoint::ZkCheckpoint>,
    /// EIP-712 checkpoint signature (`0x`-prefixed hex): 65-byte EOA signature or a
    /// variable-length EIP-1271 contract/Safe blob, only for v2
    #[serde(default)]
    pub checkpoint_signature: Option<String>,
    /// Canonical sourceAddressHash for v2 proof JSON consumers
    #[serde(default)]
    pub source_address_hash: Option<String>,
    /// Canonical proofHashV2 for v2 proof JSON consumers
    #[serde(default)]
    pub proof_hash_v2: Option<String>,
    /// 256 SMT siblings (leaf-to-root) for v2 proof JSON consumers
    #[serde(default)]
    pub activity_proof: Option<Vec<String>>,
}

fn default_attestation_status() -> String {
    "pending".to_string()
}

/// BaaLS-signed oracle attestation returned to ChronoNode after validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleAttestation {
    pub proof: DormancyProof,
    /// BaaLS node ed25519 verifying key (hex, 32 bytes)
    pub baals_pubkey: String,
    /// BaaLS signature over canonical_message() (hex, 64 bytes)
    pub baals_signature: String,
    /// BaaLS block index at time of attestation (chain anchor)
    pub attested_at_block: u64,
    /// BaaLS block hash at time of attestation (hex, 32 bytes)
    #[serde(default)]
    pub baals_block_hash: String,
    /// Unique attestation ID (hash of proof + block)
    #[serde(default)]
    pub attestation_id: String,
    /// Canonical claim ID (computed from proof fields)
    pub claim_id: Option<String>,
    /// EVM tx hash after submission (set by EVMSubmitter)
    pub evm_tx_hash: Option<String>,
    /// BaaLS internal tx hash for the attestation record
    pub baals_tx_hash: Option<String>,
    /// Hash of the dormancy proof (for replay protection)
    pub proof_hash: Option<String>,
    /// Lifecycle status: pending, submitted, confirmed, failed
    #[serde(default = "default_attestation_status")]
    pub status: String,
    /// Unix timestamp when attestation was created
    #[serde(default)]
    pub created_at: u64,
    /// Unix timestamp when attestation was submitted to EVM
    pub submitted_at: Option<u64>,
    /// Error message if submission failed
    pub error: Option<String>,
    /// SHA-256 of `proof.binding_message()` (hex, 0x-prefixed). Set for every
    /// attestation signed by this version.
    #[serde(default)]
    pub binding_digest: Option<String>,
    /// BaaLS ed25519 signature over `proof.binding_message()` (hex, 64 bytes).
    /// Unlike `baals_signature`, it covers the recipient wallet and claim type.
    #[serde(default)]
    pub baals_binding_signature: Option<String>,
    /// Post-quantum scheme of `pq_signature`, e.g. "ml-dsa-65".
    #[serde(default)]
    pub pq_scheme: Option<String>,
    /// BaaLS ML-DSA-65 public key (hex, 1952 bytes).
    #[serde(default)]
    pub pq_pubkey: Option<String>,
    /// BaaLS ML-DSA-65 signature over the same `proof.binding_message()` bytes
    /// the ed25519 binding signature covers (hex, 3309 bytes).
    #[serde(default)]
    pub pq_signature: Option<String>,
}

fn put_field(msg: &mut Vec<u8>, field: &[u8]) {
    msg.extend_from_slice(&(field.len() as u32).to_be_bytes());
    msg.extend_from_slice(field);
}

fn normalized_hex(value: &Option<String>) -> String {
    value
        .as_deref()
        .map(|v| v.trim().to_ascii_lowercase().trim_start_matches("0x").to_string())
        .unwrap_or_default()
}

fn optional_sha256(value: &Option<String>) -> Vec<u8> {
    match value.as_deref() {
        Some(v) => {
            let norm = v.trim().to_ascii_lowercase();
            let norm = norm.trim_start_matches("0x");
            Sha256::digest(norm.as_bytes()).to_vec()
        }
        None => Vec::new(),
    }
}

/// Normalize and validate a ChronoNode operator ed25519 public key (hex, 32 bytes).
pub fn normalize_operator_pubkey(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let hex_part =
        trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
    let bytes = hex::decode(hex_part).map_err(|e| format!("invalid hex: {}", e))?;
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {} bytes", bytes.len()));
    }
    Ok(hex::encode(bytes).to_ascii_lowercase())
}

/// Every ChronoNode key the node pins: `oracle.trusted_chrononode_pubkeys` plus the
/// operator allowlist (`oracle.oracle_signer_pubkeys`, replaced by the comma-separated
/// `BAALS_ORACLE_SIGNER_PUBKEYS` when that is set). Normalized and de-duplicated.
pub fn pinned_signer_keys(
    cfg: &OracleConfig,
    env_allowlist: Option<&str>,
) -> Result<Vec<String>, String> {
    let allowlist: Vec<String> = match env_allowlist {
        Some(raw) => {
            raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).collect()
        }
        None => cfg.oracle_signer_pubkeys.clone(),
    };
    let mut keys = Vec::new();
    for key in cfg.trusted_chrononode_pubkeys.iter().chain(allowlist.iter()) {
        let norm = normalize_operator_pubkey(key)
            .map_err(|e| format!("pinned ChronoNode key {}: {}", key, e))?;
        if !keys.contains(&norm) {
            keys.push(norm);
        }
    }
    Ok(keys)
}

impl DormancyProof {
    /// Canonical byte string signed by ChronoNode and counter-signed by BaaLS.
    /// Format: {version}:{chain_id}:{address}:{dormant_since_be8}{current_be8}{threshold_be8}
    pub fn canonical_message(&self) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(self.version.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(self.chain_id.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(self.address.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(&self.dormant_since_block.to_be_bytes());
        msg.extend_from_slice(&self.current_block.to_be_bytes());
        msg.extend_from_slice(&self.threshold_blocks.to_be_bytes());
        msg
    }

    /// True when the proof declares the v2 format (`version` ends in ":v2").
    pub fn is_v2(&self) -> bool {
        self.version.ends_with(":v2")
    }

    /// Full-binding message (v2). Every field that decides who is paid and how
    /// much is inside it, length-prefixed so no two field sets share bytes:
    ///
    /// ```text
    /// field(x) = u32_be(len(x)) || x
    /// field("baals:oracle:binding:v2") field(version) field(chain_id) field(address)
    /// field(u64_be dormant_since_block) field(u64_be current_block) field(u64_be threshold_blocks)
    /// field(lowercase evm_wallet without "0x", or "") field([claim_type]) field([confidence_tier])
    /// field(lowercase source_tx_hash without "0x", or "")
    /// field(sha256(lowercase zk_proof hex without "0x"), or "")
    /// field(sha256(lowercase public_inputs hex without "0x"), or "")
    /// ```
    pub fn binding_message(&self) -> Vec<u8> {
        let mut msg = Vec::new();
        put_field(&mut msg, BINDING_DOMAIN);
        put_field(&mut msg, self.version.as_bytes());
        put_field(&mut msg, self.chain_id.as_bytes());
        put_field(&mut msg, self.address.as_bytes());
        put_field(&mut msg, &self.dormant_since_block.to_be_bytes());
        put_field(&mut msg, &self.current_block.to_be_bytes());
        put_field(&mut msg, &self.threshold_blocks.to_be_bytes());
        put_field(&mut msg, normalized_hex(&self.evm_wallet).as_bytes());
        put_field(&mut msg, &[self.claim_type]);
        put_field(&mut msg, &[self.confidence_tier]);
        put_field(&mut msg, normalized_hex(&self.source_tx_hash).as_bytes());
        put_field(&mut msg, &optional_sha256(&self.zk_proof));
        put_field(&mut msg, &optional_sha256(&self.public_inputs));
        msg
    }

    /// SHA-256 of `binding_message()`, hex with 0x prefix.
    pub fn binding_digest_hex(&self) -> String {
        format!("0x{}", hex::encode(Sha256::digest(self.binding_message())))
    }

    /// The bytes ChronoNode must have signed: the binding message for v2 proofs,
    /// the legacy canonical message otherwise.
    pub fn chrononode_signed_message(&self) -> Vec<u8> {
        if self.is_v2() {
            self.binding_message()
        } else {
            self.canonical_message()
        }
    }

    /// Verify the ChronoNode operator signature on this proof.
    ///
    /// This checks the signature only. It accepts any key; use
    /// [`AttestPolicy::verify_proof`] to also require a pinned ChronoNode key.
    pub fn verify_chrononode_signature(&self) -> Result<(), Box<dyn std::error::Error>> {
        let pubkey_hex = self.signer_pubkey.as_deref().ok_or("missing signer_pubkey")?;
        let sig_hex = self.signature.as_deref().ok_or("missing signature")?;

        let pubkey_bytes = hex::decode(pubkey_hex).map_err(|e| format!("signer_pubkey: {}", e))?;
        let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("signature: {}", e))?;

        if pubkey_bytes.len() != 32 {
            return Err("signer_pubkey must be 32 bytes".into());
        }
        if sig_bytes.len() != 64 {
            return Err("signature must be 64 bytes".into());
        }

        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&pubkey_bytes);
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| format!("bad pubkey: {}", e))?;

        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);

        vk.verify(&self.chrononode_signed_message(), &sig)
            .map_err(|e| format!("signature verification failed: {}", e).into())
    }

    /// Verify the ChronoNode signature and, when `allowed_pubkeys` is non-empty, require the
    /// proof's signer_pubkey to match one of the configured operator keys.
    pub fn verify_chrononode_signature_with_allowlist(
        &self,
        allowed_pubkeys: &[String],
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.verify_chrononode_signature()?;
        if allowed_pubkeys.is_empty() {
            return Ok(());
        }
        let signer = self.signer_pubkey.as_deref().ok_or("missing signer_pubkey")?;
        let signer_norm = normalize_operator_pubkey(signer)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        for allowed in allowed_pubkeys {
            let allowed_norm = normalize_operator_pubkey(allowed)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if signer_norm == allowed_norm {
                return Ok(());
            }
        }
        Err(format!(
            "ChronoNode signer_pubkey {} is not in the configured operator allowlist",
            signer
        )
        .into())
    }

    /// Returns true when the proof satisfies the configured dormancy window.
    pub fn meets_dormancy_threshold(&self) -> bool {
        self.current_block >= self.dormant_since_block
            && self.current_block.saturating_sub(self.dormant_since_block) >= self.threshold_blocks
    }

    /// Structural validation for checkpoint-anchored v2 zk attestations before BaaLS stores
    /// and counter-signs them. The V2 verifier re-checks everything cryptographically on-chain.
    pub fn validate_zk_v2(&self) -> Result<(), String> {
        if self.claim_type != 8 || self.zk_proof_version != 2 {
            return Ok(());
        }
        if self.zk_proof.is_none() || self.public_inputs.is_none() {
            return Err("v2 zk proof is missing zk_proof or public_inputs".into());
        }
        let checkpoint = self.checkpoint.as_ref().ok_or("v2 zk proof is missing its checkpoint")?;
        if checkpoint.source_chain_id != self.chain_id {
            return Err("checkpoint chain differs from the proof chain".into());
        }
        if checkpoint.tip_height != checkpoint.indexed_height {
            return Err("checkpoint tip_height must equal indexed_height".into());
        }
        if checkpoint.indexed_height < self.current_block {
            return Err("checkpoint does not cover current_block".into());
        }
        if checkpoint.indexed_from_height > self.dormant_since_block {
            return Err("checkpoint starts after dormant_since_block".into());
        }
        if checkpoint.checkpoint_time == 0 {
            return Err("checkpoint_time is zero".into());
        }
        fn valid_hash(value: &str, name: &str) -> Result<(), String> {
            let hex_part = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
                .ok_or_else(|| format!("{name} must be 0x-prefixed"))?;
            if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("{name} must be 32-byte hex"));
            }
            if hex_part.bytes().all(|b| b == b'0') {
                return Err(format!("{name} must not be zero"));
            }
            Ok(())
        }
        valid_hash(&checkpoint.tip_hash, "checkpoint tip_hash")?;
        valid_hash(&checkpoint.activity_root, "checkpoint activity_root")?;
        let sig_hex = self
            .checkpoint_signature
            .as_deref()
            .ok_or("v2 zk proof is missing checkpoint_signature")?
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        if sig_hex.is_empty()
            || sig_hex.len() % 2 != 0
            || sig_hex.len() > 8192
            || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(
                "checkpoint_signature must be non-empty hex up to 4096 bytes (65-byte EOA or EIP-1271 blob)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Validates dormancy semantics before counter-signing or EVM submission.
    pub fn validate_dormancy_threshold(&self) -> Result<(), String> {
        if self.current_block < self.dormant_since_block {
            return Err("current_block is before dormant_since_block".into());
        }
        let dormant_blocks = self.current_block - self.dormant_since_block;
        if dormant_blocks < self.threshold_blocks {
            return Err(format!(
                "dormancy threshold not met: {} blocks elapsed, {} required",
                dormant_blocks, self.threshold_blocks
            ));
        }
        Ok(())
    }
}

/// Sign a validated DormancyProof with the BaaLS node key and return an OracleAttestation.
pub fn sign_attestation(
    proof: DormancyProof,
    signing_key: &SigningKey,
    attested_at_block: u64,
    baals_block_hash: [u8; 32],
) -> OracleAttestation {
    let vk = signing_key.verifying_key();
    let sig = signing_key.sign(&proof.canonical_message());
    let binding_sig = signing_key.sign(&proof.binding_message());
    let binding_digest = proof.binding_digest_hex();

    let attestation_id = {
        let mut h = Sha256::new();
        h.update(b"attestation:");
        h.update(proof.chain_id.as_bytes());
        h.update(proof.address.as_bytes());
        h.update(attested_at_block.to_be_bytes());
        h.update(baals_block_hash);
        format!("0x{}", hex::encode(h.finalize()))
    };

    let claim_id = if proof.source_tx_hash.is_some() || proof.claim_type > 0 {
        let mut h = Sha256::new();
        h.update(b"claim:");
        h.update(proof.chain_id.as_bytes());
        h.update(proof.address.as_bytes());
        if let Some(evm) = &proof.evm_wallet {
            h.update(evm.as_bytes());
        }
        h.update(proof.claim_type.to_be_bytes());
        if let Some(tx) = &proof.source_tx_hash {
            h.update(tx.as_bytes());
        }
        Some(format!("0x{}", hex::encode(h.finalize())))
    } else {
        None
    };

    let proof_hash = {
        let mut h = Sha256::new();
        h.update(b"proof:");
        h.update(proof.chain_id.as_bytes());
        h.update(proof.address.as_bytes());
        h.update(proof.dormant_since_block.to_be_bytes());
        h.update(proof.current_block.to_be_bytes());
        format!("0x{}", hex::encode(h.finalize()))
    };

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

    OracleAttestation {
        baals_pubkey: hex::encode(vk.to_bytes()),
        baals_signature: hex::encode(sig.to_bytes()),
        attested_at_block,
        baals_block_hash: hex::encode(baals_block_hash),
        proof,
        attestation_id,
        claim_id,
        evm_tx_hash: None,
        baals_tx_hash: None,
        proof_hash: Some(proof_hash),
        status: "pending".to_string(),
        created_at: now,
        submitted_at: None,
        error: None,
        binding_digest: Some(binding_digest),
        baals_binding_signature: Some(hex::encode(binding_sig.to_bytes())),
        pq_scheme: None,
        pq_pubkey: None,
        pq_signature: None,
    }
}

// ── Post-quantum co-signing (ML-DSA-65, FIPS 204) ────────────────────────────

/// BaaLS ML-DSA-65 attestation key, derived deterministically from a 32-byte seed.
pub struct PqAttestKey {
    sk: ml_dsa_65::PrivateKey,
    pk_bytes: Vec<u8>,
}

impl PqAttestKey {
    /// Derives the key pair from a 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal`).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self { sk, pk_bytes: pk.into_bytes().to_vec() }
    }

    /// Reads a hex seed from the named env var. `Ok(None)` when the name is empty
    /// or the variable is unset; an error when it is set but malformed.
    pub fn from_env(var_name: &str) -> Result<Option<Self>, String> {
        if var_name.is_empty() {
            return Ok(None);
        }
        let Ok(raw) = std::env::var(var_name) else {
            return Ok(None);
        };
        let mut bytes = hex::decode(raw.trim().trim_start_matches("0x"))
            .map_err(|_| format!("{} is not hex", var_name))?;
        if bytes.len() != 32 {
            bytes.zeroize();
            return Err(format!("{} must be a 32-byte hex seed", var_name));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        bytes.zeroize();
        let key = Self::from_seed(&seed);
        seed.zeroize();
        Ok(Some(key))
    }

    /// The ML-DSA-65 public key, hex.
    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.pk_bytes)
    }

    /// Signs `msg` under the BaaLS attestation context string.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        let sig = self.sk.try_sign(msg, PQ_CONTEXT).map_err(|e| e.to_string())?;
        Ok(sig.to_vec())
    }
}

/// Verifies an ML-DSA-65 signature made with [`PqAttestKey::sign`].
pub fn verify_pq_signature(pubkey_hex: &str, msg: &[u8], sig_hex: &str) -> Result<(), String> {
    let pk_bytes = hex::decode(pubkey_hex.trim_start_matches("0x"))
        .map_err(|_| "pq_pubkey is not hex".to_string())?;
    let pk_arr: [u8; ml_dsa_65::PK_LEN] =
        pk_bytes.as_slice().try_into().map_err(|_| "pq_pubkey has the wrong length".to_string())?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| format!("bad pq_pubkey: {}", e))?;
    let sig_bytes = hex::decode(sig_hex.trim_start_matches("0x"))
        .map_err(|_| "pq_signature is not hex".to_string())?;
    let sig: [u8; ml_dsa_65::SIG_LEN] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "pq_signature has the wrong length".to_string())?;
    if pk.verify(msg, &sig, PQ_CONTEXT) {
        Ok(())
    } else {
        Err("ML-DSA-65 signature verification failed".to_string())
    }
}

// ── Attestation policy ───────────────────────────────────────────────────────

/// What BaaLS will counter-sign, and what the EVM submitter will put on chain.
///
/// - Only ChronoNode keys listed in `oracle.trusted_chrononode_pubkeys` are accepted.
///   An empty list refuses every proof.
/// - v1 proofs (whose ChronoNode signature leaves the recipient wallet and claim type
///   unsigned) are refused unless `oracle.allow_unbound_v1_proofs` is set.
/// - With a PQ seed configured, every attestation carries an ML-DSA-65 co-signature
///   over the same binding message as the ed25519 binding signature.
pub struct AttestPolicy {
    trusted_signers: Vec<[u8; 32]>,
    allow_unbound_v1: bool,
    pq_key: Option<PqAttestKey>,
    require_pq: bool,
}

impl AttestPolicy {
    /// Builds a policy from explicit parts.
    pub fn new(
        trusted_pubkeys_hex: &[String],
        allow_unbound_v1: bool,
        pq_key: Option<PqAttestKey>,
        require_pq: bool,
    ) -> Result<Self, String> {
        let mut trusted_signers = Vec::with_capacity(trusted_pubkeys_hex.len());
        for key in trusted_pubkeys_hex {
            let bytes = hex::decode(key.trim().trim_start_matches("0x"))
                .map_err(|_| format!("trusted ChronoNode key is not hex: {}", key))?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("trusted ChronoNode key must be 32 bytes: {}", key))?;
            VerifyingKey::from_bytes(&arr).map_err(|_| {
                format!("trusted ChronoNode key is not a valid ed25519 key: {}", key)
            })?;
            trusted_signers.push(arr);
        }
        if require_pq && pq_key.is_none() {
            return Err(
                "require_pq_attestation is set but no ML-DSA-65 seed is configured".to_string()
            );
        }
        Ok(Self { trusted_signers, allow_unbound_v1, pq_key, require_pq })
    }

    /// Builds the policy from `[oracle]` config, reading the PQ seed from its env var.
    pub fn from_config(cfg: &OracleConfig) -> Result<Self, String> {
        let pq_key = PqAttestKey::from_env(&cfg.pq_seed_env)?;
        let env_allowlist = std::env::var("BAALS_ORACLE_SIGNER_PUBKEYS").ok();
        Self::new(
            &pinned_signer_keys(cfg, env_allowlist.as_deref())?,
            cfg.allow_unbound_v1_proofs,
            pq_key,
            cfg.require_pq_attestation,
        )
    }

    /// The node's ML-DSA-65 key, if one is configured.
    pub fn pq_key(&self) -> Option<&PqAttestKey> {
        self.pq_key.as_ref()
    }

    /// Number of pinned ChronoNode keys.
    pub fn trusted_signer_count(&self) -> usize {
        self.trusted_signers.len()
    }

    /// Accepts a proof only if a pinned ChronoNode key signed the right message.
    pub fn verify_proof(&self, proof: &DormancyProof) -> Result<(), String> {
        if self.trusted_signers.is_empty() {
            return Err("no trusted ChronoNode keys are configured \
                 (oracle.trusted_chrononode_pubkeys); refusing all proofs"
                .to_string());
        }
        if !proof.is_v2() && !self.allow_unbound_v1 {
            return Err("v1 proof refused: its ChronoNode signature does not cover \
                 evm_wallet or claim_type. ChronoNode must sign v2 proofs \
                 (or set oracle.allow_unbound_v1_proofs while it catches up)"
                .to_string());
        }
        let pubkey_hex = proof.signer_pubkey.as_deref().ok_or("missing signer_pubkey")?;
        let pubkey = hex::decode(pubkey_hex.trim_start_matches("0x"))
            .map_err(|_| "signer_pubkey is not hex".to_string())?;
        if !self.trusted_signers.iter().any(|k| k.as_slice() == pubkey.as_slice()) {
            return Err("signer_pubkey is not a trusted ChronoNode key".to_string());
        }
        proof.verify_chrononode_signature().map_err(|e| e.to_string())
    }

    /// Counter-signs a proof that already passed [`Self::verify_proof`].
    pub fn sign(
        &self,
        proof: DormancyProof,
        signing_key: &SigningKey,
        attested_at_block: u64,
        baals_block_hash: [u8; 32],
    ) -> Result<OracleAttestation, String> {
        let mut attestation =
            sign_attestation(proof, signing_key, attested_at_block, baals_block_hash);
        if let Some(pq) = &self.pq_key {
            let sig = pq.sign(&attestation.proof.binding_message())?;
            attestation.pq_scheme = Some(PQ_SCHEME_ML_DSA_65.to_string());
            attestation.pq_pubkey = Some(pq.public_key_hex());
            attestation.pq_signature = Some(hex::encode(sig));
        } else if self.require_pq {
            return Err("ML-DSA-65 co-signature required but no key is configured".to_string());
        }
        Ok(attestation)
    }

    /// Re-checks a stored attestation end to end before the EVM key signs for it:
    /// pinned ChronoNode signature, this node's own ed25519 binding signature over
    /// every claim field, and (when configured) this node's ML-DSA-65 co-signature.
    pub fn verify_for_submit(
        &self,
        attestation: &OracleAttestation,
        expected_baals_pubkey: &[u8; 32],
    ) -> Result<(), String> {
        self.verify_proof(&attestation.proof)?;

        let baals_pk = hex::decode(attestation.baals_pubkey.trim_start_matches("0x"))
            .map_err(|_| "baals_pubkey is not hex".to_string())?;
        if baals_pk.as_slice() != expected_baals_pubkey.as_slice() {
            return Err("attestation was not signed by this node's key".to_string());
        }

        let digest = attestation.proof.binding_digest_hex();
        if attestation.binding_digest.as_deref() != Some(digest.as_str()) {
            return Err("binding digest does not match the proof".to_string());
        }

        let sig_hex = attestation
            .baals_binding_signature
            .as_deref()
            .ok_or("attestation has no binding signature (made before v2); re-attest it")?;
        let sig_bytes = hex::decode(sig_hex.trim_start_matches("0x"))
            .map_err(|_| "baals_binding_signature is not hex".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "baals_binding_signature must be 64 bytes".to_string())?;
        let vk = VerifyingKey::from_bytes(expected_baals_pubkey)
            .map_err(|e| format!("bad node key: {}", e))?;
        let message = attestation.proof.binding_message();
        vk.verify(&message, &Signature::from_bytes(&sig_arr))
            .map_err(|_| "BaaLS binding signature verification failed".to_string())?;

        if let Some(own) = &self.pq_key {
            match (&attestation.pq_signature, &attestation.pq_pubkey) {
                (Some(sig), Some(pk)) => {
                    if attestation.pq_scheme.as_deref() != Some(PQ_SCHEME_ML_DSA_65) {
                        return Err("unknown pq_scheme".to_string());
                    }
                    if !pk.eq_ignore_ascii_case(&own.public_key_hex()) {
                        return Err("pq_pubkey is not this node's ML-DSA-65 key".to_string());
                    }
                    verify_pq_signature(pk, &message, sig)?;
                }
                _ if self.require_pq => {
                    return Err("attestation has no ML-DSA-65 co-signature".to_string());
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Storage key for an oracle attestation within the oracle namespace.
/// Format: "oracle:attest:{chain_id}:{address}"
pub fn attestation_storage_key(chain_id: &str, address: &str) -> Vec<u8> {
    format!("oracle:attest:{}:{}", chain_id, address).into_bytes()
}

/// Storage key listing all attested addresses for a chain.
/// Format: "oracle:index:{chain_id}"
pub fn chain_index_key(chain_id: &str) -> Vec<u8> {
    format!("oracle:index:{}", chain_id).into_bytes()
}

/// Storage key listing all chain IDs that have at least one attestation.
/// Format: "oracle:chains"
pub fn chains_storage_key() -> Vec<u8> {
    b"oracle:chains".to_vec()
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    fn chrononode_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn baals_key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn proof(version: &str) -> DormancyProof {
        DormancyProof {
            version: version.to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            dormant_since_block: 500_000,
            current_block: 800_000,
            threshold_blocks: 262_800,
            signer_pubkey: None,
            signature: None,
            evm_wallet: Some("0x1111111111111111111111111111111111111111".to_string()),
            claim_type: 4,
            confidence_tier: 2,
            source_tx_hash: None,
            proof_type: String::new(),
            zk_proof: None,
            zk_proof_bincode: None,
            public_inputs: None,
            zk_proof_version: 0,
            checkpoint: None,
            checkpoint_signature: None,
            source_address_hash: None,
            proof_hash_v2: None,
            activity_proof: None,
        }
    }

    fn signed(version: &str) -> DormancyProof {
        let sk = chrononode_key();
        let mut p = proof(version);
        p.signer_pubkey = Some(hex::encode(sk.verifying_key().to_bytes()));
        let sig = sk.sign(&p.chrononode_signed_message());
        p.signature = Some(hex::encode(sig.to_bytes()));
        p
    }

    fn trusted() -> Vec<String> {
        vec![hex::encode(chrononode_key().verifying_key().to_bytes())]
    }

    fn policy(allow_v1: bool, pq: Option<PqAttestKey>, require_pq: bool) -> AttestPolicy {
        AttestPolicy::new(&trusted(), allow_v1, pq, require_pq).unwrap()
    }

    #[test]
    fn binding_message_covers_payout_fields() {
        let base = proof("chrononode:dormancy:v2");
        let mut wallet = base.clone();
        wallet.evm_wallet = Some("0x2222222222222222222222222222222222222222".to_string());
        let mut claim = base.clone();
        claim.claim_type = 2;
        let mut tier = base.clone();
        tier.confidence_tier = 1;
        let mut tx = base.clone();
        tx.source_tx_hash = Some("0xab".to_string());
        for changed in [&wallet, &claim, &tier, &tx] {
            assert_ne!(base.binding_message(), changed.binding_message());
            // The legacy message does not see these fields; that is the gap v2 closes.
            assert_eq!(base.canonical_message(), changed.canonical_message());
        }
        // Address case is not significant for an EVM wallet.
        let mut upper = base.clone();
        upper.evm_wallet = Some("0X1111111111111111111111111111111111111111".to_string());
        assert_eq!(base.binding_message(), upper.binding_message());
    }

    #[test]
    fn v2_signature_breaks_when_wallet_is_swapped() {
        let mut p = signed("chrononode:dormancy:v2");
        assert!(p.verify_chrononode_signature().is_ok());
        p.evm_wallet = Some("0x2222222222222222222222222222222222222222".to_string());
        assert!(p.verify_chrononode_signature().is_err());
    }

    #[test]
    fn policy_requires_pinned_key() {
        let empty = AttestPolicy::new(&[], false, None, false).unwrap();
        assert!(empty.verify_proof(&signed("chrononode:dormancy:v2")).is_err());

        let stranger = SigningKey::from_bytes(&[3u8; 32]);
        let mut p = proof("chrononode:dormancy:v2");
        p.signer_pubkey = Some(hex::encode(stranger.verifying_key().to_bytes()));
        p.signature = Some(hex::encode(stranger.sign(&p.binding_message()).to_bytes()));
        assert!(p.verify_chrononode_signature().is_ok(), "signature itself is valid");
        assert!(
            policy(false, None, false).verify_proof(&p).is_err(),
            "but the key is not pinned"
        );

        assert!(policy(false, None, false).verify_proof(&signed("chrononode:dormancy:v2")).is_ok());
    }

    #[test]
    fn policy_refuses_v1_unless_allowed() {
        let v1 = signed("chrononode:dormancy:v1");
        assert!(policy(false, None, false).verify_proof(&v1).is_err());
        assert!(policy(true, None, false).verify_proof(&v1).is_ok());
    }

    #[test]
    fn policy_rejects_bad_trusted_key_config() {
        assert!(AttestPolicy::new(&["zz".to_string()], false, None, false).is_err());
        assert!(AttestPolicy::new(&["ab".repeat(31)], false, None, false).is_err());
        assert!(AttestPolicy::new(&trusted(), false, None, true).is_err(), "PQ required, no key");
    }

    #[test]
    fn pinned_keys_merge_trusted_list_and_operator_allowlist() {
        let a = "11".repeat(32);
        let b = "22".repeat(32);
        let cfg = OracleConfig {
            trusted_chrononode_pubkeys: vec![a.clone()],
            oracle_signer_pubkeys: vec![format!("0x{}", b.to_uppercase()), a.clone()],
            ..Default::default()
        };
        assert_eq!(pinned_signer_keys(&cfg, None).unwrap(), vec![a.clone(), b.clone()]);
        // The env allowlist replaces oracle_signer_pubkeys, not trusted_chrononode_pubkeys.
        let c = "33".repeat(32);
        assert_eq!(pinned_signer_keys(&cfg, Some(&format!(" {} ,", c))).unwrap(), vec![a, c]);
        assert!(pinned_signer_keys(&cfg, Some("zz")).is_err());
    }

    #[test]
    fn submit_check_passes_for_own_attestation() {
        let pol = policy(false, None, false);
        let att = pol.sign(signed("chrononode:dormancy:v2"), &baals_key(), 10, [1u8; 32]).unwrap();
        let own = baals_key().verifying_key().to_bytes();
        assert!(pol.verify_for_submit(&att, &own).is_ok());
    }

    #[test]
    fn submit_check_catches_tampering() {
        let pol = policy(false, None, false);
        let own = baals_key().verifying_key().to_bytes();
        let att = pol.sign(signed("chrononode:dormancy:v2"), &baals_key(), 10, [1u8; 32]).unwrap();

        let mut wallet = att.clone();
        wallet.proof.evm_wallet = Some("0x2222222222222222222222222222222222222222".to_string());
        assert!(pol.verify_for_submit(&wallet, &own).is_err());

        let mut claim = att.clone();
        claim.proof.claim_type = 2;
        assert!(pol.verify_for_submit(&claim, &own).is_err());

        let mut old = att.clone();
        old.baals_binding_signature = None;
        assert!(pol.verify_for_submit(&old, &own).is_err());

        let other = SigningKey::from_bytes(&[5u8; 32]).verifying_key().to_bytes();
        assert!(pol.verify_for_submit(&att, &other).is_err(), "not this node's key");
    }

    #[test]
    fn v1_attestation_with_binding_signature_still_blocks_wallet_swap() {
        // Even while v1 proofs are allowed, BaaLS's own binding signature fixes the
        // wallet at attest time, so a later edit to stored data is caught at submit.
        let pol = policy(true, None, false);
        let own = baals_key().verifying_key().to_bytes();
        let att = pol.sign(signed("chrononode:dormancy:v1"), &baals_key(), 10, [1u8; 32]).unwrap();
        assert!(pol.verify_for_submit(&att, &own).is_ok());
        let mut swapped = att.clone();
        swapped.proof.evm_wallet = Some("0x2222222222222222222222222222222222222222".to_string());
        assert!(pol.verify_for_submit(&swapped, &own).is_err());
    }

    #[test]
    fn pq_key_is_deterministic_and_round_trips() {
        let a = PqAttestKey::from_seed(&[42u8; 32]);
        let b = PqAttestKey::from_seed(&[42u8; 32]);
        assert_eq!(a.public_key_hex(), b.public_key_hex());
        assert_eq!(a.public_key_hex().len(), ml_dsa_65::PK_LEN * 2);
        let sig = a.sign(b"hello").unwrap();
        assert_eq!(sig.len(), ml_dsa_65::SIG_LEN);
        assert!(verify_pq_signature(&a.public_key_hex(), b"hello", &hex::encode(&sig)).is_ok());
        assert!(verify_pq_signature(&a.public_key_hex(), b"hellp", &hex::encode(&sig)).is_err());
    }

    #[test]
    fn hybrid_attestation_verifies_and_rejects_bad_pq_signature() {
        let pol = policy(false, Some(PqAttestKey::from_seed(&[42u8; 32])), true);
        let own = baals_key().verifying_key().to_bytes();
        let att = pol.sign(signed("chrononode:dormancy:v2"), &baals_key(), 10, [1u8; 32]).unwrap();
        assert_eq!(att.pq_scheme.as_deref(), Some(PQ_SCHEME_ML_DSA_65));
        assert!(pol.verify_for_submit(&att, &own).is_ok());

        let mut bad = att.clone();
        let mut sig = hex::decode(bad.pq_signature.as_deref().unwrap()).unwrap();
        sig[0] ^= 1;
        bad.pq_signature = Some(hex::encode(sig));
        assert!(pol.verify_for_submit(&bad, &own).is_err());

        let mut missing = att.clone();
        missing.pq_signature = None;
        assert!(pol.verify_for_submit(&missing, &own).is_err(), "PQ is required");

        let other = PqAttestKey::from_seed(&[43u8; 32]);
        let mut foreign = att.clone();
        foreign.pq_pubkey = Some(other.public_key_hex());
        foreign.pq_signature = Some(hex::encode(other.sign(&att.proof.binding_message()).unwrap()));
        assert!(pol.verify_for_submit(&foreign, &own).is_err(), "not this node's PQ key");
    }
}
