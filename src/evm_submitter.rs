/// Phase K.5 — EVM Submitter for Resurgence Protocol oracle integration.
///
/// Reads finalized BaaLS oracle attestations and submits them to the
/// Resurgence RewardDistributor on Arbitrum Sepolia via eth_sendRawTransaction.
///
/// Each attestation must have `evm_wallet` set (the EVM address to receive RESURGE).
/// Attestations without `evm_wallet` are skipped with a warning.
///
/// Transaction signing uses the secp256k1 key from the `evm_private_key_env` env var.
/// The corresponding address must hold DORMANCY_ORACLE_ROLE on RewardDistributor.
use crate::config::{OracleConfig, RelayConfig};
use crate::oracle::{AttestPolicy, DormancyProof, OracleAttestation};
use crate::storage::Storage;
use crate::submit_guard::{SpendLimiter, SubmitLimits};
use crate::ContractId;
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{RecoveryId, Signature as K256Signature, SigningKey as K256SigningKey};
use log::{debug, error, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_keccak::{Hasher, Keccak};

// ── ABI / selector ────────────────────────────────────────────────────────────

/// Compute keccak256 of a byte slice.
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// Canonicalize a wallet string the same way ChronoNode does before it builds an SMT key.
/// Bitcoin bech32/bech32m is lowercased and mixed case is rejected; base58 stays case-sensitive.
fn canonicalize_wallet(
    chain_id: &str,
    address: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err("wallet address is empty".into());
    }
    if trimmed.len() > 128 {
        return Err("wallet address is longer than 128 bytes".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err("wallet address contains whitespace".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if chain_id.eq_ignore_ascii_case("bitcoin") && lower.starts_with("bc1") {
        let has_lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
        let has_upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
        if has_lower && has_upper {
            return Err("mixed-case bech32 address is not canonical".into());
        }
        return Ok(lower);
    }
    Ok(trimmed.to_string())
}

/// Chain name as a right-padded Solidity bytes32.
fn chain_id_slot(chain_id: &str) -> [u8; 32] {
    let mut slot = [0u8; 32];
    let bytes = chain_id.as_bytes();
    let n = bytes.len().min(32);
    slot[..n].copy_from_slice(&bytes[..n]);
    slot
}

/// Canonical `sourceAddressHash = keccak256(bytes(canonicalWallet))`.
fn source_address_hash(wallet: &str) -> [u8; 32] {
    keccak256(wallet.as_bytes())
}

fn u64_word(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

/// v1 proof hash: `keccak256(abi.encodePacked(bytes32 chain, string wallet, uint64 dormant,
/// uint64 current, uint64 threshold))`. This is what `DormancyRewardController.verifyZkProof`
/// checks for the v1 entrypoint.
fn v1_proof_hash(
    chain_id: &str,
    wallet: &str,
    dormant_since: u64,
    current: u64,
    threshold: u64,
) -> [u8; 32] {
    let mut packed = Vec::new();
    packed.extend_from_slice(&chain_id_slot(chain_id));
    packed.extend_from_slice(wallet.as_bytes());
    packed.extend_from_slice(&dormant_since.to_be_bytes());
    packed.extend_from_slice(&current.to_be_bytes());
    packed.extend_from_slice(&threshold.to_be_bytes());
    keccak256(&packed)
}

/// v2 proof hash: `keccak256(abi.encode(bytes32 chain, string wallet, uint64 dormant,
/// uint64 current, uint64 threshold, bytes32 tipHash, bytes32 activityRoot))`.
fn v2_proof_hash(
    chain_id: &str,
    wallet: &str,
    dormant_since: u64,
    current: u64,
    threshold: u64,
    tip_hash: &[u8; 32],
    activity_root: &[u8; 32],
) -> [u8; 32] {
    let wallet_bytes = wallet.as_bytes();
    let padded = wallet_bytes.len().div_ceil(32) * 32;
    let mut encoded = Vec::with_capacity(224 + padded + 32);
    encoded.extend_from_slice(&chain_id_slot(chain_id));
    encoded.extend_from_slice(&u64_word(224)); // offset of the string tail (7 head words)
    encoded.extend_from_slice(&u64_word(dormant_since));
    encoded.extend_from_slice(&u64_word(current));
    encoded.extend_from_slice(&u64_word(threshold));
    encoded.extend_from_slice(tip_hash);
    encoded.extend_from_slice(activity_root);
    encoded.extend_from_slice(&u64_word(wallet_bytes.len() as u64));
    encoded.extend_from_slice(wallet_bytes);
    encoded.resize(224 + padded + 32, 0);
    keccak256(&encoded)
}

/// Selector for LegacyClaimRegistry.zkRewardPerClaim(bytes32).
fn zk_reward_per_claim_selector() -> [u8; 4] {
    let h = keccak256(b"zkRewardPerClaim(bytes32)");
    [h[0], h[1], h[2], h[3]]
}

/// Read the governance-set fixed zk reward from the registry (no local reward formula).
fn read_zk_reward(
    rpc_url: &str,
    registry: &str,
    chain_id: &str,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&zk_reward_per_claim_selector());
    data.extend_from_slice(&chain_id_slot(chain_id));
    let result = rpc_call(
        rpc_url,
        "eth_call",
        serde_json::json!([
            {"to": registry, "data": format!("0x{}", hex::encode(data))},
            "latest"
        ]),
    )?;
    let hex_str = result.as_str().ok_or("zkRewardPerClaim result not a string")?;
    let bytes = hex::decode(hex_str.trim_start_matches("0x"))?;
    if bytes.len() != 32 {
        return Err(format!("zkRewardPerClaim returned {} bytes", bytes.len()).into());
    }
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&bytes);
    if slot == [0u8; 32] {
        return Err("zkRewardPerClaim is zero; refusing to submit".into());
    }
    Ok(slot)
}

/// The registry's zk reward slot as wei. Amounts that do not fit in 128 bits are refused:
/// no spend limit could cover them.
fn reward_slot_wei(slot: &[u8; 32]) -> Result<u128, String> {
    if slot[..16].iter().any(|b| *b != 0) {
        return Err("zkRewardPerClaim does not fit in 128 bits; refusing to submit".to_string());
    }
    let mut low = [0u8; 16];
    low.copy_from_slice(&slot[16..]);
    Ok(u128::from_be_bytes(low))
}

/// 4-byte selector for submitLegacyClaim
fn submit_legacy_claim_selector() -> [u8; 4] {
    let sig = b"submitLegacyClaim((bytes32,bytes32,address,bytes32,bytes32,uint8,uint8,uint256,uint256,uint256,uint256),bytes)";
    let h = keccak256(sig);
    [h[0], h[1], h[2], h[3]]
}

/// 4-byte selector for submitZkDormancyClaim
fn submit_zk_dormancy_selector() -> [u8; 4] {
    let sig = b"submitZkDormancyClaim(bytes,bytes,string,uint64,uint64,uint64,(bytes32,bytes32,address,bytes32,bytes32,uint8,uint8,uint256,uint256,uint256,uint256))";
    let h = keccak256(sig);
    [h[0], h[1], h[2], h[3]]
}

/// Dormancy window of a claim in seconds, from its block range and chain.
fn claim_dormancy_seconds(proof: &DormancyProof) -> u64 {
    let blocks = proof.current_block.saturating_sub(proof.dormant_since_block);
    // Bitcoin targets 600 s blocks; Dogecoin and every other chain use 60 s.
    let chain = proof.chain_id.to_lowercase();
    let block_time = if chain.contains("bitcoin") || chain.contains("btc") { 600 } else { 60 };
    blocks.saturating_mul(block_time)
}

/// Reward (wei) the submitter asks the registry to mint for a claim. This is the
/// amount the off-chain signing limits are charged with.
fn claim_reward_wei(proof: &DormancyProof) -> u128 {
    let dormancy_seconds = claim_dormancy_seconds(proof);
    let base_reward: u64 = 1000;
    let conf_mult = match proof.claim_type {
        2 => 1.10, // BurnProof
        3 => 0.90, // LockProof
        8 => 1.00, // ZkDormancyProof
        1 => 1.00, // TransferToVault
        4 => 0.80, // SignatureDormancyProof
        5 => 0.60, // PublicRpcEvidenceProof
        6 => 0.40, // ExplorerEvidenceProof
        _ => 1.00,
    };
    let dorm_mult = if dormancy_seconds >= 315_360_000 {
        3.0
    } else if dormancy_seconds >= 157_680_000 {
        2.0
    } else if dormancy_seconds >= 94_608_000 {
        1.5
    } else if dormancy_seconds >= 31_536_000 {
        1.0
    } else {
        0.5
    };
    let reward_tokens = (base_reward as f64 * conf_mult * dorm_mult) as u128;
    reward_tokens * crate::submit_guard::WEI_PER_TOKEN
}

/// ABI-encode a call to LegacyClaimRegistry.submitLegacyClaim. Returns selector + encoded args.
fn encode_submit_legacy_claim(
    attestation: &OracleAttestation,
    evm_wallet_hex: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let proof = &attestation.proof;

    // 1. sourceChainId: left-aligned bytes32
    let chain_id_bytes = proof.chain_id.as_bytes();
    let mut chain_id_slot = [0u8; 32];
    let copy_len = chain_id_bytes.len().min(32);
    chain_id_slot[..copy_len].copy_from_slice(&chain_id_bytes[..copy_len]);

    // 2. sourceAddressHash: keccak256(bytes(canonical wallet)), the value the controller checks.
    let canonical_address = canonicalize_wallet(&proof.chain_id, &proof.address)?;
    let address_hash_slot = source_address_hash(&canonical_address);

    // 3. evmWallet: address (20 bytes, left-padded with 12 zeros)
    let wallet_hex = evm_wallet_hex.trim_start_matches("0x");
    let wallet_bytes = hex::decode(wallet_hex)?;
    if wallet_bytes.len() != 20 {
        return Err(format!("evm_wallet must be 20 bytes, got {}", wallet_bytes.len()).into());
    }
    let mut wallet_slot = [0u8; 32];
    wallet_slot[12..].copy_from_slice(&wallet_bytes);

    // 4. proofHash: canonical v1 packed hash, including threshold_blocks.
    let proof_hash_slot = v1_proof_hash(
        &proof.chain_id,
        &canonical_address,
        proof.dormant_since_block,
        proof.current_block,
        proof.threshold_blocks,
    );

    // 5. sourceTxHash: bytes32
    let mut source_tx_hash_slot = [0u8; 32];
    if let Some(tx_str) = &proof.source_tx_hash {
        let tx_bytes = hex::decode(tx_str.trim_start_matches("0x"))?;
        let tx_copy = tx_bytes.len().min(32);
        source_tx_hash_slot[..tx_copy].copy_from_slice(&tx_bytes[..tx_copy]);
    }

    // 6. claimType: uint8 -> uint256
    let mut claim_type_slot = [0u8; 32];
    claim_type_slot[31] = proof.claim_type;

    // 7. confidenceTier: uint8 -> uint256
    let mut confidence_tier_slot = [0u8; 32];
    confidence_tier_slot[31] = proof.confidence_tier;

    // 8. lastSeenTimestamp: uint256
    let mut timestamp_slot = [0u8; 32];
    timestamp_slot[24..].copy_from_slice(&attestation.created_at.to_be_bytes());

    // 9. dormancySeconds: uint256
    let dormancy_seconds = claim_dormancy_seconds(proof);
    let mut dormancy_slot = [0u8; 32];
    dormancy_slot[24..].copy_from_slice(&dormancy_seconds.to_be_bytes());

    // 10. rewardAmount: uint256
    let reward_wei = claim_reward_wei(proof);
    let mut reward_slot = [0u8; 32];
    reward_slot[16..].copy_from_slice(&reward_wei.to_be_bytes());

    // 11. campaignId: uint256
    let campaign_id_slot = [0u8; 32];

    // 12. offset of baalsAttestation (bytes) = 384 (12 * 32)
    let mut offset_slot = [0u8; 32];
    offset_slot[30..32].copy_from_slice(&384u16.to_be_bytes());

    // 13. length of baalsAttestation (bytes)
    let att_sig_bytes = hex::decode(&attestation.baals_signature)?;
    let mut att_len_slot = [0u8; 32];
    att_len_slot[24..].copy_from_slice(&(att_sig_bytes.len() as u64).to_be_bytes());

    // 14. data of baalsAttestation (padded to 32-byte boundary)
    let padded_att_len = att_sig_bytes.len().div_ceil(32) * 32;
    let mut att_padded = vec![0u8; padded_att_len];
    att_padded[..att_sig_bytes.len()].copy_from_slice(&att_sig_bytes);

    let mut calldata = Vec::new();
    calldata.extend_from_slice(&submit_legacy_claim_selector());
    calldata.extend_from_slice(&chain_id_slot);
    calldata.extend_from_slice(&address_hash_slot);
    calldata.extend_from_slice(&wallet_slot);
    calldata.extend_from_slice(&proof_hash_slot);
    calldata.extend_from_slice(&source_tx_hash_slot);
    calldata.extend_from_slice(&claim_type_slot);
    calldata.extend_from_slice(&confidence_tier_slot);
    calldata.extend_from_slice(&timestamp_slot);
    calldata.extend_from_slice(&dormancy_slot);
    calldata.extend_from_slice(&reward_slot);
    calldata.extend_from_slice(&campaign_id_slot);
    calldata.extend_from_slice(&offset_slot);
    calldata.extend_from_slice(&att_len_slot);
    calldata.extend_from_slice(&att_padded);

    Ok(calldata)
}

/// ABI-encode a call to submitZkDormancyClaim.
#[allow(clippy::too_many_arguments)] // one argument per ABI field
fn encode_submit_zk_dormancy(
    groth16_proof: &[u8],
    public_inputs: &[u8],
    wallet_address: &str,
    dormant_since_block: u64,
    current_block: u64,
    threshold_blocks: u64,
    reward_slot: [u8; 32],
    attestation: &OracleAttestation,
    evm_wallet_hex: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let proof = &attestation.proof;

    // 1. sourceChainId: left-aligned bytes32
    let chain_id_bytes = proof.chain_id.as_bytes();
    let mut chain_id_slot = [0u8; 32];
    let copy_len = chain_id_bytes.len().min(32);
    chain_id_slot[..copy_len].copy_from_slice(&chain_id_bytes[..copy_len]);

    // 2. sourceAddressHash: keccak256(bytes(canonical wallet)), not SHA-256.
    let canonical_address = canonicalize_wallet(&proof.chain_id, wallet_address)?;
    let address_hash_slot = source_address_hash(&canonical_address);

    // 3. evmWallet: address (20 bytes, left-padded with 12 zeros)
    let wallet_hex = evm_wallet_hex.trim_start_matches("0x");
    let wallet_bytes = hex::decode(wallet_hex)?;
    if wallet_bytes.len() != 20 {
        return Err(format!("evm_wallet must be 20 bytes, got {}", wallet_bytes.len()).into());
    }
    let mut wallet_slot = [0u8; 32];
    wallet_slot[12..].copy_from_slice(&wallet_bytes);

    // 4. proofHash: canonical v1 packed hash, including threshold_blocks.
    let proof_hash_slot = v1_proof_hash(
        &proof.chain_id,
        &canonical_address,
        dormant_since_block,
        current_block,
        threshold_blocks,
    );

    // 5. sourceTxHash: bytes32
    let mut source_tx_hash_slot = [0u8; 32];
    if let Some(tx_str) = &proof.source_tx_hash {
        let tx_bytes = hex::decode(tx_str.trim_start_matches("0x"))?;
        let tx_copy = tx_bytes.len().min(32);
        source_tx_hash_slot[..tx_copy].copy_from_slice(&tx_bytes[..tx_copy]);
    }

    // 6. claimType: uint8 -> uint256
    let mut claim_type_slot = [0u8; 32];
    claim_type_slot[31] = proof.claim_type;

    // 7. confidenceTier: uint8 -> uint256
    let mut confidence_tier_slot = [0u8; 32];
    confidence_tier_slot[31] = proof.confidence_tier;

    // 8. lastSeenTimestamp: uint256
    let mut timestamp_slot = [0u8; 32];
    timestamp_slot[24..].copy_from_slice(&attestation.created_at.to_be_bytes());

    // 9. dormancySeconds: uint256
    let dormancy_seconds = claim_dormancy_seconds(proof);
    let mut dormancy_slot = [0u8; 32];
    dormancy_slot[24..].copy_from_slice(&dormancy_seconds.to_be_bytes());

    // 10. rewardAmount: read from the registry, never a local multiplier table.

    // 11. campaignId: uint256
    let campaign_id_slot = [0u8; 32];

    // Static integers for function arguments (dormantSinceBlock, currentBlock, thresholdBlocks)
    let mut dormant_since_slot = [0u8; 32];
    dormant_since_slot[24..].copy_from_slice(&dormant_since_block.to_be_bytes());
    let mut current_block_slot = [0u8; 32];
    current_block_slot[24..].copy_from_slice(&current_block.to_be_bytes());
    let mut threshold_blocks_slot = [0u8; 32];
    threshold_blocks_slot[24..].copy_from_slice(&threshold_blocks.to_be_bytes());

    // Dynamic arguments offsets:
    let static_head_len: u64 = 17 * 32;

    let groth16_offset = static_head_len;
    let public_inputs_offset =
        groth16_offset + 32 + ((groth16_proof.len() as u64).div_ceil(32) * 32);
    let wallet_address_bytes = canonical_address.as_bytes();
    let wallet_address_offset =
        public_inputs_offset + 32 + ((public_inputs.len() as u64).div_ceil(32) * 32);

    let mut groth16_offset_slot = [0u8; 32];
    groth16_offset_slot[24..].copy_from_slice(&groth16_offset.to_be_bytes());
    let mut public_inputs_offset_slot = [0u8; 32];
    public_inputs_offset_slot[24..].copy_from_slice(&public_inputs_offset.to_be_bytes());
    let mut wallet_address_offset_slot = [0u8; 32];
    wallet_address_offset_slot[24..].copy_from_slice(&wallet_address_offset.to_be_bytes());

    // Tails
    let mut groth16_len_slot = [0u8; 32];
    groth16_len_slot[24..].copy_from_slice(&(groth16_proof.len() as u64).to_be_bytes());
    let groth16_padded_len = groth16_proof.len().div_ceil(32) * 32;
    let mut groth16_padded = vec![0u8; groth16_padded_len];
    groth16_padded[..groth16_proof.len()].copy_from_slice(groth16_proof);

    let mut pi_len_slot = [0u8; 32];
    pi_len_slot[24..].copy_from_slice(&(public_inputs.len() as u64).to_be_bytes());
    let pi_padded_len = public_inputs.len().div_ceil(32) * 32;
    let mut pi_padded = vec![0u8; pi_padded_len];
    pi_padded[..public_inputs.len()].copy_from_slice(public_inputs);

    let mut wallet_addr_len_slot = [0u8; 32];
    wallet_addr_len_slot[24..].copy_from_slice(&(wallet_address_bytes.len() as u64).to_be_bytes());
    let wallet_addr_padded_len = wallet_address_bytes.len().div_ceil(32) * 32;
    let mut wallet_addr_padded = vec![0u8; wallet_addr_padded_len];
    wallet_addr_padded[..wallet_address_bytes.len()].copy_from_slice(wallet_address_bytes);

    let mut calldata = Vec::new();
    calldata.extend_from_slice(&submit_zk_dormancy_selector());

    calldata.extend_from_slice(&groth16_offset_slot);
    calldata.extend_from_slice(&public_inputs_offset_slot);
    calldata.extend_from_slice(&wallet_address_offset_slot);
    calldata.extend_from_slice(&dormant_since_slot);
    calldata.extend_from_slice(&current_block_slot);
    calldata.extend_from_slice(&threshold_blocks_slot);

    calldata.extend_from_slice(&chain_id_slot);
    calldata.extend_from_slice(&address_hash_slot);
    calldata.extend_from_slice(&wallet_slot);
    calldata.extend_from_slice(&proof_hash_slot);
    calldata.extend_from_slice(&source_tx_hash_slot);
    calldata.extend_from_slice(&claim_type_slot);
    calldata.extend_from_slice(&confidence_tier_slot);
    calldata.extend_from_slice(&timestamp_slot);
    calldata.extend_from_slice(&dormancy_slot);
    calldata.extend_from_slice(&reward_slot);
    calldata.extend_from_slice(&campaign_id_slot);

    calldata.extend_from_slice(&groth16_len_slot);
    calldata.extend_from_slice(&groth16_padded);
    calldata.extend_from_slice(&pi_len_slot);
    calldata.extend_from_slice(&pi_padded);
    calldata.extend_from_slice(&wallet_addr_len_slot);
    calldata.extend_from_slice(&wallet_addr_padded);

    Ok(calldata)
}

/// Fields of the v2 `ZkClaimV2` tuple passed to LegacyClaimRegistry.
#[derive(Debug, Clone)]
pub struct ZkClaimV2Data {
    pub chain_id: String,
    pub wallet: String,
    pub dormant_since: u64,
    pub current: u64,
    pub threshold: u64,
    pub recipient: String,
    pub last_activity: u64,
    pub first_seen: u64,
}

/// Fields of the signed `ZkCheckpoint` tuple passed to LegacyClaimRegistry.
#[derive(Debug, Clone)]
pub struct ZkCheckpointData {
    pub tip_height: u64,
    pub tip_hash: [u8; 32],
    pub indexed_from_height: u64,
    pub indexed_height: u64,
    pub activity_root: [u8; 32],
    pub checkpoint_time: u64,
    pub nonce: u64,
}

/// 4-byte selector for submitZkDormancyClaimV2.
fn submit_zk_dormancy_v2_selector() -> [u8; 4] {
    let sig = b"submitZkDormancyClaimV2(bytes,bytes,(bytes32,string,uint64,uint64,uint64,address,uint64,uint64),(bytes32,uint64,bytes32,uint64,uint64,bytes32,uint64,uint64),bytes,(bytes32,bytes32,address,bytes32,bytes32,uint8,uint8,uint256,uint256,uint256,uint256))";
    let h = keccak256(sig);
    [h[0], h[1], h[2], h[3]]
}

fn padded_len(n: usize) -> usize {
    n.div_ceil(32) * 32
}

fn push_tail(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u64_word(data.len() as u64));
    out.extend_from_slice(data);
    out.resize(out.len() + (padded_len(data.len()) - data.len()), 0);
}

fn evm_address_slot(address: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(address.trim_start_matches("0x"))?;
    if bytes.len() != 20 {
        return Err(format!("EVM address must be 20 bytes, got {}", bytes.len()).into());
    }
    if bytes.iter().all(|b| *b == 0) {
        return Err("EVM address must not be zero".into());
    }
    let mut slot = [0u8; 32];
    slot[12..].copy_from_slice(&bytes);
    Ok(slot)
}

/// ABI-encode a call to `LegacyClaimRegistry.submitZkDormancyClaimV2`.
///
/// The registry's v2 entrypoint takes `(bytes proof, bytes publicInputs, ZkClaimV2, ZkCheckpoint,
/// bytes checkpointSignature, LegacyClaim)`. `ZkClaimV2` is dynamic because of its wallet string;
/// `ZkCheckpoint` and `LegacyClaim` are static tuples inlined in the head.
/// `reward_slot` must come from the registry's `zkRewardPerClaim(chain)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_submit_zk_dormancy_v2(
    groth16_proof: &[u8],
    public_inputs: &[u8],
    claim: &ZkClaimV2Data,
    checkpoint: &ZkCheckpointData,
    checkpoint_signature: &[u8],
    reward_slot: [u8; 32],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let wallet = canonicalize_wallet(&claim.chain_id, &claim.wallet)?;
    let chain_slot = chain_id_slot(&claim.chain_id);
    let source_hash = source_address_hash(&wallet);
    let recipient_slot = evm_address_slot(&claim.recipient)?;
    let proof_hash = v2_proof_hash(
        &claim.chain_id,
        &wallet,
        claim.dormant_since,
        claim.current,
        claim.threshold,
        &checkpoint.tip_hash,
        &checkpoint.activity_root,
    );

    // Head: 3 dynamic offsets + 8 checkpoint words + 1 signature offset + 11 legacy-claim words.
    let head_words: usize = 3 + 8 + 1 + 11;
    let head_len = head_words * 32;
    let proof_offset = head_len;
    let public_inputs_offset = proof_offset + 32 + padded_len(groth16_proof.len());
    let zk_claim_offset = public_inputs_offset + 32 + padded_len(public_inputs.len());

    // ZkClaimV2: 8 head words + string tail.
    let wallet_bytes = wallet.as_bytes();
    let zk_claim_size = 8 * 32 + 32 + padded_len(wallet_bytes.len());
    let checkpoint_signature_offset = zk_claim_offset + zk_claim_size;

    let mut out = Vec::new();
    out.extend_from_slice(&submit_zk_dormancy_v2_selector());

    // Head.
    out.extend_from_slice(&u64_word(proof_offset as u64));
    out.extend_from_slice(&u64_word(public_inputs_offset as u64));
    out.extend_from_slice(&u64_word(zk_claim_offset as u64));

    // ZkCheckpoint tuple (8 static words), including its sourceChainId.
    out.extend_from_slice(&chain_slot);
    out.extend_from_slice(&u64_word(checkpoint.tip_height));
    out.extend_from_slice(&checkpoint.tip_hash);
    out.extend_from_slice(&u64_word(checkpoint.indexed_from_height));
    out.extend_from_slice(&u64_word(checkpoint.indexed_height));
    out.extend_from_slice(&checkpoint.activity_root);
    out.extend_from_slice(&u64_word(checkpoint.checkpoint_time));
    out.extend_from_slice(&u64_word(checkpoint.nonce));

    out.extend_from_slice(&u64_word(checkpoint_signature_offset as u64));

    // LegacyClaim tuple (11 static words).
    out.extend_from_slice(&chain_slot);
    out.extend_from_slice(&source_hash);
    out.extend_from_slice(&recipient_slot);
    out.extend_from_slice(&proof_hash);
    out.extend_from_slice(&[0u8; 32]); // sourceTxHash: zk claims have none
    let mut claim_type = [0u8; 32];
    claim_type[31] = 8; // ZkDormancyProof
    out.extend_from_slice(&claim_type);
    let mut confidence = [0u8; 32];
    confidence[31] = 1; // informational in v2
    out.extend_from_slice(&confidence);
    let mut last_seen = [0u8; 32];
    last_seen[24..].copy_from_slice(&checkpoint.checkpoint_time.to_be_bytes());
    out.extend_from_slice(&last_seen);
    out.extend_from_slice(&[0u8; 32]); // dormancySeconds must be 0 in v2
    out.extend_from_slice(&reward_slot);
    out.extend_from_slice(&[0u8; 32]); // campaignId

    // Tails in parameter order.
    push_tail(&mut out, groth16_proof);
    push_tail(&mut out, public_inputs);

    // ZkClaimV2 tail (head words then string tail; offset 256).
    out.extend_from_slice(&chain_slot);
    out.extend_from_slice(&u64_word(8 * 32));
    out.extend_from_slice(&u64_word(claim.dormant_since));
    out.extend_from_slice(&u64_word(claim.current));
    out.extend_from_slice(&u64_word(claim.threshold));
    out.extend_from_slice(&recipient_slot);
    out.extend_from_slice(&u64_word(claim.last_activity));
    out.extend_from_slice(&u64_word(claim.first_seen));
    push_tail(&mut out, wallet_bytes);

    push_tail(&mut out, checkpoint_signature);
    Ok(out)
}

/// Claim fields decoded from the 416-byte v2 public-values blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedV2PublicValues {
    pub chain_id: String,
    pub wallet: String,
    pub dormant_since: u64,
    pub current: u64,
    pub threshold: u64,
    pub recipient: String,
    pub tip_hash: [u8; 32],
    pub activity_root: [u8; 32],
    pub last_activity: u64,
    pub first_seen: u64,
}

fn read_u64_word(word: &[u8], name: &str) -> Result<u64, Box<dyn std::error::Error>> {
    if word.len() != 32 || word[..24].iter().any(|b| *b != 0) {
        return Err(format!("{name} is not a canonical uint64 word").into());
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&word[24..]);
    Ok(u64::from_be_bytes(out))
}

/// Decode the ABI blob the v2 guest commits:
/// `abi.encode(bytes32 chainId, string wallet, uint64 dormant, uint64 current, uint64 threshold,
/// address recipient, bytes32 tipHash, bytes32 activityRoot, uint64 lastActivity, uint64 firstSeen)`.
/// The submitter uses this to build `ZkClaimV2` without trusting a second copy of the fields.
pub fn decode_v2_public_values(
    public_values: &[u8],
) -> Result<DecodedV2PublicValues, Box<dyn std::error::Error>> {
    // 10 head words + string length word + at least one padded wallet word.
    if public_values.len() < 352 || !public_values.len().is_multiple_of(32) {
        return Err(format!(
            "v2 public values must be 32-byte aligned and >= 352 bytes, got {}",
            public_values.len()
        )
        .into());
    }
    let word = |i: usize| &public_values[i * 32..(i + 1) * 32];

    let offset = read_u64_word(word(1), "wallet offset")?;
    if offset != 320 {
        return Err(format!("wallet offset must be 320, got {offset}").into());
    }

    let chain_raw = word(0);
    let chain_len = chain_raw.iter().position(|b| *b == 0).unwrap_or(32);
    if chain_raw[chain_len..].iter().any(|b| *b != 0) {
        return Err("chain id has non-zero bytes after the terminator".into());
    }
    let chain_id = std::str::from_utf8(&chain_raw[..chain_len])?.to_string();
    if chain_id.is_empty() {
        return Err("chain id is empty".into());
    }

    let dormant_since = read_u64_word(word(2), "dormantSince")?;
    let current = read_u64_word(word(3), "current")?;
    let threshold = read_u64_word(word(4), "threshold")?;
    if current < dormant_since || current - dormant_since < threshold || threshold == 0 {
        return Err("invalid dormancy window in public values".into());
    }

    let recipient_word = word(5);
    if recipient_word[..12].iter().any(|b| *b != 0) {
        return Err("recipient word has non-zero high bytes".into());
    }
    if recipient_word[12..].iter().all(|b| *b == 0) {
        return Err("recipient is the zero address".into());
    }
    let recipient = format!("0x{}", hex::encode(&recipient_word[12..]));

    let mut tip_hash = [0u8; 32];
    tip_hash.copy_from_slice(word(6));
    let mut activity_root = [0u8; 32];
    activity_root.copy_from_slice(word(7));
    if tip_hash == [0u8; 32] || activity_root == [0u8; 32] {
        return Err("tip hash and activity root must be non-zero".into());
    }

    let last_activity = read_u64_word(word(8), "lastActivity")?;
    let first_seen = read_u64_word(word(9), "firstSeen")?;
    if first_seen == 0 || first_seen > last_activity || last_activity > dormant_since {
        return Err("invalid activity fields in public values".into());
    }

    let wallet_len = read_u64_word(word(10), "wallet length")? as usize;
    if wallet_len == 0 || wallet_len > 128 {
        return Err(format!("wallet length must be 1..=128, got {wallet_len}").into());
    }
    let padded = wallet_len.div_ceil(32) * 32;
    let expected_len = 352 + padded;
    if public_values.len() != expected_len {
        return Err(format!(
            "public values length {expected_len} expected, got {}",
            public_values.len()
        )
        .into());
    }
    let wallet = std::str::from_utf8(&public_values[352..352 + wallet_len])?.to_string();
    if public_values[352 + wallet_len..].iter().any(|b| *b != 0) {
        return Err("wallet tail has non-zero padding".into());
    }

    Ok(DecodedV2PublicValues {
        chain_id,
        wallet,
        dormant_since,
        current,
        threshold,
        recipient,
        tip_hash,
        activity_root,
        last_activity,
        first_seen,
    })
}

fn parse_hex32(value: &str, name: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(value.trim_start_matches("0x"))?;
    if bytes.len() != 32 {
        return Err(format!("{name} must be 32 bytes, got {}", bytes.len()).into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    if out == [0u8; 32] {
        return Err(format!("{name} must not be zero").into());
    }
    Ok(out)
}

/// Build `submitZkDormancyClaimV2` calldata from the proof's committed public values and the
/// BaaLS-signed checkpoint. This is the single binding point: the decoded blob, the attestation
/// fields, and the checkpoint must all agree before a transaction is signed.
#[allow(clippy::too_many_arguments)]
pub fn build_sp1_v2_calldata(
    groth16_proof: &[u8],
    public_inputs: &[u8],
    proof: &crate::oracle::DormancyProof,
    evm_wallet: &str,
    checkpoint: &crate::checkpoint::ZkCheckpoint,
    checkpoint_signature: &[u8],
    reward_slot: [u8; 32],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let decoded = decode_v2_public_values(public_inputs)?;
    let wallet = canonicalize_wallet(&proof.chain_id, &proof.address)?;

    if decoded.chain_id != proof.chain_id {
        return Err("public-values chain differs from the attestation".into());
    }
    if canonicalize_wallet(&proof.chain_id, &decoded.wallet)? != wallet {
        return Err("public-values wallet differs from the attestation".into());
    }
    if decoded.dormant_since != proof.dormant_since_block
        || decoded.current != proof.current_block
        || decoded.threshold != proof.threshold_blocks
    {
        return Err("public-values window differs from the attestation".into());
    }
    if !decoded.recipient.eq_ignore_ascii_case(evm_wallet) {
        return Err("public-values recipient differs from the EVM wallet".into());
    }

    if checkpoint.source_chain_id != proof.chain_id {
        return Err("checkpoint chain differs from the attestation".into());
    }
    if checkpoint.tip_height != checkpoint.indexed_height {
        return Err("checkpoint tipHeight must equal indexedHeight".into());
    }
    if checkpoint.indexed_height < decoded.current
        || checkpoint.indexed_from_height > decoded.dormant_since
    {
        return Err("checkpoint does not cover the claimed window".into());
    }
    if parse_hex32(&checkpoint.tip_hash, "checkpoint tip hash")? != decoded.tip_hash {
        return Err("checkpoint tip hash differs from the public values".into());
    }
    if parse_hex32(&checkpoint.activity_root, "checkpoint activity root")? != decoded.activity_root
    {
        return Err("checkpoint activity root differs from the public values".into());
    }

    let claim = ZkClaimV2Data {
        chain_id: proof.chain_id.clone(),
        wallet,
        dormant_since: decoded.dormant_since,
        current: decoded.current,
        threshold: decoded.threshold,
        recipient: decoded.recipient,
        last_activity: decoded.last_activity,
        first_seen: decoded.first_seen,
    };
    let checkpoint_data = ZkCheckpointData {
        tip_height: checkpoint.tip_height,
        tip_hash: decoded.tip_hash,
        indexed_from_height: checkpoint.indexed_from_height,
        indexed_height: checkpoint.indexed_height,
        activity_root: decoded.activity_root,
        checkpoint_time: checkpoint.checkpoint_time,
        nonce: checkpoint.nonce,
    };
    encode_submit_zk_dormancy_v2(
        groth16_proof,
        public_inputs,
        &claim,
        &checkpoint_data,
        checkpoint_signature,
        reward_slot,
    )
}

// ── RLP encoding ──────────────────────────────────────────────────────────────

fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return vec![0x80];
    }
    if data.len() == 1 && data[0] < 0x80 {
        return data.to_vec();
    }
    let mut out = Vec::new();
    if data.len() <= 55 {
        out.push(0x80 + data.len() as u8);
    } else {
        let len_bytes = encode_length_be(data.len());
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(data);
    out
}

fn rlp_encode_uint(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0x80];
    }
    let be = value.to_be_bytes();
    let bytes = strip_leading_zeros(&be);
    rlp_encode_bytes(bytes)
}

fn rlp_encode_bigint_bytes(data: &[u8]) -> Vec<u8> {
    let stripped = strip_leading_zeros(data);
    rlp_encode_bytes(stripped)
}

fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
    let mut out = Vec::new();
    if payload.len() <= 55 {
        out.push(0xc0 + payload.len() as u8);
    } else {
        let len_bytes = encode_length_be(payload.len());
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(&payload);
    out
}

fn encode_length_be(n: usize) -> Vec<u8> {
    let bytes = (n as u64).to_be_bytes();
    let stripped = strip_leading_zeros(&bytes);
    stripped.to_vec()
}

fn strip_leading_zeros(data: &[u8]) -> &[u8] {
    let first_nonzero = data.iter().position(|&b| b != 0).unwrap_or(data.len());
    &data[first_nonzero..]
}

// ── Transaction signing ───────────────────────────────────────────────────────

/// Build and sign an EIP-155 legacy transaction.
/// Returns the hex-encoded raw transaction (0x-prefixed).
fn sign_legacy_tx(
    sk: &K256SigningKey,
    nonce: u64,
    gas_price_wei: u64,
    gas_limit: u64,
    to: &str, // 20-byte hex address, 0x-prefixed
    calldata: &[u8],
    chain_id: u64,
) -> Result<String, Box<dyn std::error::Error>> {
    let to_bytes = hex::decode(to.trim_start_matches("0x"))?;
    if to_bytes.len() != 20 {
        return Err("to address must be 20 bytes".into());
    }

    // Build the pre-image for EIP-155 signing:
    // RLP([nonce, gasPrice, gasLimit, to, value=0, data, chainId, 0, 0])
    let pre_image = rlp_encode_list(&[
        rlp_encode_uint(nonce),
        rlp_encode_uint(gas_price_wei),
        rlp_encode_uint(gas_limit),
        rlp_encode_bytes(&to_bytes),
        rlp_encode_uint(0), // value = 0
        rlp_encode_bytes(calldata),
        rlp_encode_uint(chain_id),
        rlp_encode_uint(0),
        rlp_encode_uint(0),
    ]);

    // Hash the RLP pre-image with keccak256, then sign the 32-byte hash
    let tx_hash = keccak256(&pre_image);
    let (sig, recid): (K256Signature, RecoveryId) =
        sk.sign_prehash(&tx_hash).map_err(|e| format!("signing failed: {}", e))?;

    let r_bytes: [u8; 32] = sig.r().to_bytes().into();
    let s_bytes: [u8; 32] = sig.s().to_bytes().into();
    let recovery = recid.to_byte() as u64;
    let v = chain_id * 2 + 35 + recovery;

    // Encode signed transaction:
    // RLP([nonce, gasPrice, gasLimit, to, value, data, v, r, s])
    let signed = rlp_encode_list(&[
        rlp_encode_uint(nonce),
        rlp_encode_uint(gas_price_wei),
        rlp_encode_uint(gas_limit),
        rlp_encode_bytes(&to_bytes),
        rlp_encode_uint(0),
        rlp_encode_bytes(calldata),
        rlp_encode_uint(v),
        rlp_encode_bigint_bytes(&r_bytes),
        rlp_encode_bigint_bytes(&s_bytes),
    ]);

    Ok(format!("0x{}", hex::encode(&signed)))
}

// ── JSON-RPC helpers ──────────────────────────────────────────────────────────

fn rpc_call(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1,
    });
    let resp: serde_json::Value = ureq::post(rpc_url)
        .set("Content-Type", "application/json")
        .send_json(&body)?
        .into_json()?;
    if let Some(err) = resp.get("error") {
        return Err(format!("RPC error: {}", err).into());
    }
    Ok(resp["result"].clone())
}

fn get_nonce(rpc_url: &str, address: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let result =
        rpc_call(rpc_url, "eth_getTransactionCount", serde_json::json!([address, "pending"]))?;
    let hex_str = result.as_str().ok_or("nonce not a string")?;
    let n = u64::from_str_radix(hex_str.trim_start_matches("0x"), 16)?;
    Ok(n)
}

fn get_gas_price(rpc_url: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let result = rpc_call(rpc_url, "eth_gasPrice", serde_json::json!([]))?;
    let hex_str = result.as_str().ok_or("gasPrice not a string")?;
    let gp = u64::from_str_radix(hex_str.trim_start_matches("0x"), 16)?;
    // Add 20% buffer to avoid stuck transactions
    Ok(gp * 12 / 10)
}

fn send_raw_tx(rpc_url: &str, raw_tx_hex: &str) -> Result<String, Box<dyn std::error::Error>> {
    let result = rpc_call(rpc_url, "eth_sendRawTransaction", serde_json::json!([raw_tx_hex]))?;
    let tx_hash = result.as_str().ok_or("tx hash not a string")?.to_string();
    Ok(tx_hash)
}

/// Poll for tx receipt and return true if status=1 (success), false if reverted, None if not yet mined.
fn check_tx_success(rpc_url: &str, tx_hash: &str) -> Option<bool> {
    let result =
        rpc_call(rpc_url, "eth_getTransactionReceipt", serde_json::json!([tx_hash])).ok()?;
    if result.is_null() {
        return None; // not yet mined
    }
    let status = result["status"].as_str()?;
    Some(status == "0x1")
}

/// Derive the EVM address (checksummed hex) from a secp256k1 signing key.
fn evm_address(sk: &K256SigningKey) -> String {
    let vk = sk.verifying_key();
    // Uncompressed public key: 0x04 ++ x ++ y (65 bytes); hash without the 04 prefix
    let point = vk.to_sec1_point(false);
    let pubkey_bytes = &point.as_bytes()[1..]; // strip 0x04 prefix
    let hash = keccak256(pubkey_bytes);
    format!("0x{}", hex::encode(&hash[12..]))
}

// ── Submission state ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionState {
    pub chain_id: String,
    pub address: String,
    pub submitted_at_block: u64,
    pub evm_tx_hash: Option<String>,
    /// "pending" | "confirmed" | "failed"
    pub status: String,
    pub attempts: u32,
    pub last_attempt_time: u64,
}

impl SubmissionState {
    /// A newer proof for the same chain/address replaces the stored attestation;
    /// its `evm_tx_hash` is empty until the submitter writes one.
    fn is_replaced_by(&self, attestation: &OracleAttestation) -> bool {
        self.evm_tx_hash.is_some() && attestation.evm_tx_hash.is_none()
    }

    fn is_eligible_for_retry(&self) -> bool {
        if self.status == "confirmed" {
            return false;
        }
        if self.attempts == 0 {
            return true;
        }
        if self.attempts >= 5 {
            return false;
        }
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_sub(self.last_attempt_time);
        let backoff_secs = (2_u64).saturating_pow(self.attempts) * 60;
        elapsed >= backoff_secs
    }
}

// ── EVMSubmitter ──────────────────────────────────────────────────────────────

pub struct EVMSubmitter {
    config: OracleConfig,
    signing_key: K256SigningKey,
    evm_address: String,
    submission_states: Arc<tokio::sync::Mutex<HashMap<String, SubmissionState>>>,
    /// Re-checks every stored attestation before the key signs a claim for it.
    policy: AttestPolicy,
    /// This node's ed25519 attestation key. Claims are only signed for attestations
    /// that this key produced; unset means nothing is submitted.
    baals_pubkey: Option<[u8; 32]>,
    /// Off-chain ceiling on what this key may ask the registry to mint.
    limiter: std::sync::Mutex<SpendLimiter>,
}

/// Default ledger paths for the signing limits, beside the relay state file.
pub const DEFAULT_ORACLE_SPEND_STATE: &str = "/var/lib/baals/oracle_spend_state.json";
pub const DEFAULT_RELAY_SPEND_STATE: &str = "/var/lib/baals/relay_spend_state.json";

/// Builds a spend limiter from config, logging why if it can't (callers then refuse to start).
fn build_limiter(label: &str, limits: &SubmitLimits, default_path: &str) -> Option<SpendLimiter> {
    let path = if limits.state_path.trim().is_empty() {
        default_path.to_string()
    } else {
        limits.state_path.clone()
    };
    match SpendLimiter::new(limits.clone(), Some(std::path::Path::new(&path))) {
        Ok(l) => {
            info!(
                "[{}] Signing limits: {} tokens/tx, {} tokens and {} txs per {}s window (ledger {})",
                label,
                limits.max_tokens_per_tx,
                limits.max_tokens_per_window,
                limits.max_txs_per_window,
                limits.window_secs,
                path
            );
            Some(l)
        }
        Err(e) => {
            error!(
                "[{}] Signing limits invalid or ledger unreadable: {} — worker disabled",
                label, e
            );
            None
        }
    }
}

/// Reads a secp256k1 key from an env var, logging (not printing) failures.
fn load_evm_key(label: &str, env_name: &str) -> Option<K256SigningKey> {
    let key_hex = match std::env::var(env_name) {
        Ok(k) => k,
        Err(_) => {
            warn!("[{}] Env var '{}' not set — worker disabled", label, env_name);
            return None;
        }
    };
    let key_bytes = match hex::decode(key_hex.trim().trim_start_matches("0x")) {
        Ok(b) => b,
        Err(_) => {
            error!("[{}] Env var '{}' is not hex — worker disabled", label, env_name);
            return None;
        }
    };
    match K256SigningKey::from_slice(&key_bytes) {
        Ok(k) => Some(k),
        Err(_) => {
            error!(
                "[{}] Env var '{}' is not a valid secp256k1 key — worker disabled",
                label, env_name
            );
            None
        }
    }
}

/// Stable id for one claim, used so retries of the same proof are not charged twice.
/// It includes the proof's binding digest, so a replacement proof for the same
/// address (a new claim type or wallet, which mints again) is charged as a new claim.
fn claim_spend_id(proof: &DormancyProof) -> String {
    format!("claim:{}:{}:{}", proof.chain_id, proof.address, proof.binding_digest_hex())
}

impl EVMSubmitter {
    /// Create an EVMSubmitter, reading the secp256k1 key from the env var named in config.
    /// Returns `None` if oracle is disabled or the key env var is unset/invalid.
    pub fn new(config: OracleConfig) -> Option<Self> {
        if !config.enabled {
            return None;
        }
        let policy = match AttestPolicy::from_config(&config) {
            Ok(p) => p,
            Err(e) => {
                error!("[EVM] Attestation policy invalid: {} — submitter disabled", e);
                return None;
            }
        };
        let limiter = build_limiter("EVM", &config.limits, DEFAULT_ORACLE_SPEND_STATE)?;
        let sk = load_evm_key("EVM", &config.evm_private_key_env)?;
        let addr = evm_address(&sk);
        info!(
            "[EVM] Submitter initialized. Signing address: {} ({} pinned ChronoNode key(s))",
            addr,
            policy.trusted_signer_count()
        );
        Some(Self {
            config,
            signing_key: sk,
            evm_address: addr,
            submission_states: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            policy,
            baals_pubkey: None,
            limiter: std::sync::Mutex::new(limiter),
        })
    }

    /// Sets the ed25519 key whose attestations this submitter may act on.
    pub fn with_attestation_key(mut self, baals_pubkey: [u8; 32]) -> Self {
        self.baals_pubkey = Some(baals_pubkey);
        self
    }

    /// Every check that must pass before the EVM key signs a claim: the attestation
    /// is ours and untampered, the ChronoNode signer is pinned, and the reward fits
    /// inside the signing limits. Charges the limiter on success.
    fn guard_claim(&self, attestation: &OracleAttestation) -> Result<(), String> {
        self.guard_claim_amount(attestation, claim_reward_wei(&attestation.proof))
    }

    /// Check the attestation and charge `reward` (wei) to the spend limits.
    fn guard_claim_amount(
        &self,
        attestation: &OracleAttestation,
        reward: u128,
    ) -> Result<(), String> {
        let expected =
            self.baals_pubkey.ok_or("no BaaLS attestation key set; refusing to submit")?;
        self.policy.verify_for_submit(attestation, &expected)?;
        let mut limiter =
            self.limiter.lock().map_err(|_| "spend limiter lock poisoned".to_string())?;
        limiter.try_consume_for(&claim_spend_id(&attestation.proof), reward, unix_now())
    }

    /// Background loop — polls every 30 s.
    pub async fn run(&self, storage: &dyn Storage) {
        if self.config.evm_rpc.is_empty() || self.config.legacy_claim_registry.is_empty() {
            error!("[EVM] Missing evm_rpc or legacy_claim_registry config — submitter disabled");
            return;
        }
        loop {
            if let Err(e) = self.poll_and_submit(storage).await {
                error!("[EVM] Poll/submit error: {}", e);
            }
            tokio::time::sleep(tokio::time::Duration::from_secs(30)).await;
        }
    }

    async fn poll_and_submit(
        &self,
        storage: &dyn Storage,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let oracle_ns = ContractId::from_bytes(&crate::oracle::oracle_namespace_id());

        fn persist_attestation(
            storage: &dyn Storage,
            oracle_ns: &ContractId,
            chain_id: &str,
            address: &str,
            attestation: &OracleAttestation,
        ) -> Result<(), Box<dyn std::error::Error>> {
            let key = crate::oracle::attestation_storage_key(chain_id, address);
            storage.contract_storage_write(oracle_ns, &key, &serde_json::to_vec(attestation)?)?;
            Ok(())
        }

        let chains_raw =
            storage.contract_storage_read(&oracle_ns, &crate::oracle::chains_storage_key())?;
        let chain_ids: Vec<String> =
            chains_raw.map(|r| serde_json::from_slice(&r).unwrap_or_default()).unwrap_or_default();

        let mut states = self.submission_states.lock().await;

        for chain_id in chain_ids {
            let index_raw = storage
                .contract_storage_read(&oracle_ns, &crate::oracle::chain_index_key(&chain_id))?;
            let addresses: Vec<String> = index_raw
                .map(|r| serde_json::from_slice(&r).unwrap_or_default())
                .unwrap_or_default();

            for address in addresses {
                let state_key = format!("evm:submission:{}:{}", chain_id, address);

                let mut state = states.get(&state_key).cloned().unwrap_or(SubmissionState {
                    chain_id: chain_id.clone(),
                    address: address.clone(),
                    submitted_at_block: 0,
                    evm_tx_hash: None,
                    status: "pending".to_string(),
                    attempts: 0,
                    last_attempt_time: 0,
                });

                let attest_key = crate::oracle::attestation_storage_key(&chain_id, &address);
                let attest_raw = storage.contract_storage_read(&oracle_ns, &attest_key)?;
                let attestation: OracleAttestation = match attest_raw {
                    Some(raw) => serde_json::from_slice(&raw)?,
                    None => continue,
                };

                // A new proof for the same address replaces the stored attestation. The
                // in-memory state still points at the previous tx (often already confirmed),
                // so reset it instead of skipping the replacement forever.
                if state.is_replaced_by(&attestation) {
                    state = SubmissionState {
                        chain_id: chain_id.clone(),
                        address: address.clone(),
                        submitted_at_block: 0,
                        evm_tx_hash: None,
                        status: "pending".to_string(),
                        attempts: 0,
                        last_attempt_time: 0,
                    };
                }

                if state.status == "confirmed" {
                    continue;
                }
                if state.attempts > 0 && !state.is_eligible_for_retry() {
                    continue;
                }

                // If a tx was already submitted (persisted in attestation), check receipt before retrying.
                if let Some(ref existing_tx) = attestation.evm_tx_hash {
                    if let Some(success) = check_tx_success(&self.config.evm_rpc, existing_tx) {
                        let status = if success { "confirmed" } else { "failed" };
                        let mut updated = attestation.clone();
                        updated.status = status.to_string();
                        persist_attestation(storage, &oracle_ns, &chain_id, &address, &updated)?;
                        let confirmed_state = SubmissionState {
                            evm_tx_hash: Some(existing_tx.clone()),
                            status: status.to_string(),
                            ..state.clone()
                        };
                        states.insert(state_key, confirmed_state);
                        continue;
                    }
                    // Receipt not yet available — skip this poll cycle
                    continue;
                }

                if !attestation.proof.meets_dormancy_threshold() {
                    debug!(
                        "[EVM] Skipping attestation chain={} addr={}: dormancy threshold not met",
                        chain_id, address
                    );
                    continue;
                }

                let evm_wallet = match &attestation.proof.evm_wallet {
                    Some(w) => w.clone(),
                    None => {
                        debug!(
                            "[EVM] Skipping attestation chain={} addr={}: no evm_wallet set",
                            chain_id, address
                        );
                        continue;
                    }
                };

                let is_zk = attestation.proof.claim_type == 8
                    && attestation.proof.zk_proof.is_some()
                    && attestation.proof.public_inputs.is_some();

                let is_zk_v2 = attestation.proof.zk_proof_version == 2;
                let new_state = if is_zk {
                    let proof_bytes =
                        hex::decode(attestation.proof.zk_proof.as_deref().unwrap_or(""))?;
                    let public_inputs =
                        hex::decode(attestation.proof.public_inputs.as_deref().unwrap_or(""))?;
                    let submit_result = if is_zk_v2 {
                        self.submit_sp1_attestation_v2(
                            &attestation,
                            &evm_wallet,
                            &proof_bytes,
                            &public_inputs,
                        )
                    } else {
                        self.submit_sp1_attestation(
                            &attestation,
                            &evm_wallet,
                            &proof_bytes,
                            &public_inputs,
                        )
                    };
                    match submit_result {
                        Ok(tx_hash) => {
                            info!(
                                "[EVM] Submitted SP1 v{}: chain={} addr={} evm={} tx={}",
                                if is_zk_v2 { 2 } else { 1 },
                                chain_id,
                                address,
                                evm_wallet,
                                tx_hash
                            );
                            let mut updated = attestation.clone();
                            updated.evm_tx_hash = Some(tx_hash.clone());
                            updated.status = "submitted".to_string();
                            updated.submitted_at = Some(unix_now());
                            persist_attestation(
                                storage, &oracle_ns, &chain_id, &address, &updated,
                            )?;
                            SubmissionState {
                                evm_tx_hash: Some(tx_hash),
                                status: "pending".to_string(),
                                attempts: state.attempts + 1,
                                last_attempt_time: unix_now(),
                                ..state
                            }
                        }
                        Err(e) => {
                            warn!(
                                "[EVM] SP1 submit failed (attempt {}): chain={} addr={} err={}",
                                state.attempts + 1,
                                chain_id,
                                address,
                                e
                            );
                            SubmissionState {
                                status: if state.attempts >= 4 {
                                    "failed".to_string()
                                } else {
                                    "pending".to_string()
                                },
                                attempts: state.attempts + 1,
                                last_attempt_time: unix_now(),
                                ..state
                            }
                        }
                    }
                } else {
                    match self.submit_attestation(&attestation, &evm_wallet) {
                        Ok(tx_hash) => {
                            info!(
                                "[EVM] Submitted: chain={} addr={} evm={} tx={}",
                                chain_id, address, evm_wallet, tx_hash
                            );
                            let mut updated = attestation.clone();
                            updated.evm_tx_hash = Some(tx_hash.clone());
                            updated.status = "submitted".to_string();
                            updated.submitted_at = Some(unix_now());
                            persist_attestation(
                                storage, &oracle_ns, &chain_id, &address, &updated,
                            )?;
                            SubmissionState {
                                evm_tx_hash: Some(tx_hash),
                                status: "pending".to_string(),
                                attempts: state.attempts + 1,
                                last_attempt_time: unix_now(),
                                ..state
                            }
                        }
                        Err(e) => {
                            let err_str = e.to_string();
                            // nonce too low means a prior tx at this nonce was already accepted —
                            // treat as a previous submission we lost track of; mark failed so we stop retrying
                            if err_str.contains("nonce too low") {
                                warn!(
                                    "[EVM] Nonce too low for chain={} addr={}: prior tx already submitted. Marking failed.",
                                    chain_id, address
                                );
                                SubmissionState {
                                    status: "failed".to_string(),
                                    attempts: 5,
                                    last_attempt_time: unix_now(),
                                    ..state
                                }
                            } else {
                                warn!(
                                    "[EVM] Submit failed (attempt {}): chain={} addr={} err={}",
                                    state.attempts + 1,
                                    chain_id,
                                    address,
                                    e
                                );
                                SubmissionState {
                                    status: if state.attempts >= 4 {
                                        "failed".to_string()
                                    } else {
                                        "pending".to_string()
                                    },
                                    attempts: state.attempts + 1,
                                    last_attempt_time: unix_now(),
                                    ..state
                                }
                            }
                        }
                    }
                };

                states.insert(state_key, new_state);
            }
        }

        Ok(())
    }

    /// Build, sign, and send a submitLegacyClaim transaction.
    fn submit_attestation(
        &self,
        attestation: &OracleAttestation,
        evm_wallet: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        self.guard_claim(attestation)?;
        let calldata = encode_submit_legacy_claim(attestation, evm_wallet)?;

        let nonce = get_nonce(&self.config.evm_rpc, &self.evm_address)?;
        let gas_price = get_gas_price(&self.config.evm_rpc)?;

        debug!(
            "[EVM] Building tx: nonce={} gasPrice={} to={}",
            nonce, gas_price, self.config.legacy_claim_registry
        );

        let raw_tx = sign_legacy_tx(
            &self.signing_key,
            nonce,
            gas_price,
            // 500k was below the fresh registry's measured 486,532 gas plus margin;
            // give the claim path room for policy/epoch accounting and the mint.
            1_500_000,
            &self.config.legacy_claim_registry,
            &calldata,
            self.config.evm_chain_id,
        )?;

        let tx_hash = send_raw_tx(&self.config.evm_rpc, &raw_tx)?;
        Ok(tx_hash)
    }

    /// Build, sign, and send a submitZkDormancyClaim transaction for SP1 zkVM proofs.
    fn submit_sp1_attestation(
        &self,
        attestation: &OracleAttestation,
        evm_wallet: &str,
        groth16_proof: &[u8],
        public_inputs: &[u8],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let proof = &attestation.proof;
        let reward_slot = read_zk_reward(
            &self.config.evm_rpc,
            &self.config.legacy_claim_registry,
            &proof.chain_id,
        )?;
        // Charge the spend limits with the amount the registry will actually mint.
        self.guard_claim_amount(attestation, reward_slot_wei(&reward_slot)?)?;

        let calldata = encode_submit_zk_dormancy(
            groth16_proof,
            public_inputs,
            &proof.address,
            proof.dormant_since_block,
            proof.current_block,
            proof.threshold_blocks,
            reward_slot,
            attestation,
            evm_wallet,
        )?;

        let nonce = get_nonce(&self.config.evm_rpc, &self.evm_address)?;
        let gas_price = get_gas_price(&self.config.evm_rpc)?;

        debug!(
            "[EVM] Building SP1 tx: nonce={} gasPrice={} to={}",
            nonce, gas_price, self.config.legacy_claim_registry
        );

        let raw_tx = sign_legacy_tx(
            &self.signing_key,
            nonce,
            gas_price,
            1_500_000,
            &self.config.legacy_claim_registry,
            &calldata,
            self.config.evm_chain_id,
        )?;

        let tx_hash = send_raw_tx(&self.config.evm_rpc, &raw_tx)?;
        Ok(tx_hash)
    }

    /// Build, sign, and send `submitZkDormancyClaimV2` for a checkpoint-anchored proof.
    ///
    /// The signed checkpoint and its signature travel with the ChronoNode proof JSON and are
    /// persisted in the BaaLS oracle attestation. The reward is read from the registry, and
    /// `build_sp1_v2_calldata` cross-checks the decoded public values, attestation fields, and
    /// checkpoint tip/root before the transaction is signed.
    fn submit_sp1_attestation_v2(
        &self,
        attestation: &OracleAttestation,
        evm_wallet: &str,
        groth16_proof: &[u8],
        public_inputs: &[u8],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let proof = &attestation.proof;
        let checkpoint =
            proof.checkpoint.as_ref().ok_or("v2 zk attestation is missing its checkpoint")?;
        let signature_hex = proof
            .checkpoint_signature
            .as_deref()
            .ok_or("v2 zk attestation is missing checkpoint_signature")?;
        let sig_hex = signature_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
        if sig_hex.is_empty()
            || sig_hex.len() % 2 != 0
            || sig_hex.len() > 8192
            || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(
                "checkpoint signature must be non-empty hex up to 4096 bytes (65-byte EOA or EIP-1271 blob)"
                    .into(),
            );
        }
        let checkpoint_signature = hex::decode(sig_hex)?;
        let reward_slot = read_zk_reward(
            &self.config.evm_rpc,
            &self.config.legacy_claim_registry,
            &proof.chain_id,
        )?;
        // Same gate as v1: pinned ChronoNode signer, this node's binding signature, and the
        // spend limits charged with the reward the registry will mint.
        self.guard_claim_amount(attestation, reward_slot_wei(&reward_slot)?)?;
        let calldata = build_sp1_v2_calldata(
            groth16_proof,
            public_inputs,
            proof,
            evm_wallet,
            checkpoint,
            &checkpoint_signature,
            reward_slot,
        )?;

        let nonce = get_nonce(&self.config.evm_rpc, &self.evm_address)?;
        let gas_price = get_gas_price(&self.config.evm_rpc)?;

        debug!(
            "[EVM] Building SP1 v2 tx: nonce={} gasPrice={} to={}",
            nonce, gas_price, self.config.legacy_claim_registry
        );

        let raw_tx = sign_legacy_tx(
            &self.signing_key,
            nonce,
            gas_price,
            // v2 checks the EIP-712 checkpoint, 416-byte public values and SMT proof, then
            // runs the SP1 verifier; give ample headroom over v1's measured ~500k.
            3_000_000,
            &self.config.legacy_claim_registry,
            &calldata,
            self.config.evm_chain_id,
        )?;

        let tx_hash = send_raw_tx(&self.config.evm_rpc, &raw_tx)?;
        Ok(tx_hash)
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ── Phase L: BaaLS Relay Bridge Watcher ──────────────────────────────────────
//
// Watches spoke chains for BridgeClaimRequested(address,uint256,uint256) events
// emitted by CrossChainSender.bridgeClaimRelay(). For each new event, calls
// RewardDistributor.mintForRelay(user, amount, sourceChainId, crossChainSender, nonce)
// on the hub.
//
// Deduplication: (sourceChainId, crossChainSender_lower, nonce_hex) triples are stored
// in a JSON state file that also tracks the last-scanned block per spoke so restarts
// resume from where they left off rather than rescanning from genesis. Keys written by
// earlier versions (sender:nonce, no chain ID) are still honoured.

fn bridge_claim_requested_topic() -> [u8; 32] {
    keccak256(b"BridgeClaimRequested(address,uint256,uint256)")
}

/// Function signature of RewardDistributor.mintForRelay on the hub.
const MINT_FOR_RELAY_SIGNATURE: &[u8] = b"mintForRelay(address,uint256,uint256,address,uint256)";
/// Gas limit for the relay `mintForRelay` transaction. The hub distributor's role/limit/replay
/// checks plus the mint cost ~228k gas on Arbitrum Sepolia, so the old 200k fixed limit
/// reverted out-of-gas on every relay claim.
const MINT_FOR_RELAY_GAS_LIMIT: u64 = 400_000;

fn mint_for_relay_selector() -> [u8; 4] {
    let h = keccak256(MINT_FOR_RELAY_SIGNATURE);
    [h[0], h[1], h[2], h[3]]
}

/// ABI-encode mintForRelay(address user, uint256 amount, uint256 sourceChainId,
/// address crossChainSender, uint256 nonce).
/// All args are fixed-size, so calldata = 4 (selector) + 5×32 = 164 bytes.
fn encode_mint_for_relay(
    user: &str,
    amount_slot: &[u8; 32],
    source_chain_id: u64,
    cross_chain_sender: &str,
    nonce_slot: &[u8; 32],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if source_chain_id == 0 {
        return Err("sourceChainId must be non-zero".into());
    }
    let user_raw = hex::decode(user.trim_start_matches("0x"))?;
    if user_raw.len() != 20 {
        return Err(format!("user must be 20 bytes, got {}", user_raw.len()).into());
    }
    let sender_raw = hex::decode(cross_chain_sender.trim_start_matches("0x"))?;
    if sender_raw.len() != 20 {
        return Err(format!("crossChainSender must be 20 bytes, got {}", sender_raw.len()).into());
    }

    let mut user_slot = [0u8; 32];
    user_slot[12..].copy_from_slice(&user_raw);
    let mut sender_slot = [0u8; 32];
    sender_slot[12..].copy_from_slice(&sender_raw);
    let mut chain_slot = [0u8; 32];
    chain_slot[24..].copy_from_slice(&source_chain_id.to_be_bytes());

    let mut calldata = Vec::with_capacity(164);
    calldata.extend_from_slice(&mint_for_relay_selector());
    calldata.extend_from_slice(&user_slot);
    calldata.extend_from_slice(amount_slot);
    calldata.extend_from_slice(&chain_slot);
    calldata.extend_from_slice(&sender_slot);
    calldata.extend_from_slice(nonce_slot);
    Ok(calldata)
}

/// Pick the `sourceChainId` to send for a spoke. A configured value must agree with
/// the chain ID the spoke RPC reports, so a mislabelled RPC cannot relay under the
/// wrong source chain; with nothing configured, the RPC's value is used.
fn resolve_spoke_chain_id(configured: u64, reported: u64) -> Result<u64, String> {
    if reported == 0 {
        return Err("spoke RPC reported chain ID 0".to_string());
    }
    if configured != 0 && configured != reported {
        return Err(format!(
            "configured chain_id {} does not match RPC chain ID {}",
            configured, reported
        ));
    }
    Ok(reported)
}

/// Dedup key for a relayed event; mirrors the hub's (sourceChainId, sender, nonce) key.
fn relay_dedup_key(source_chain_id: u64, sender_address: &str, nonce_hex: &str) -> String {
    format!("{}:{}:{}", source_chain_id, sender_address.to_lowercase(), nonce_hex)
}

/// Dedup key format written before the chain ID was part of the key.
fn legacy_relay_dedup_key(sender_address: &str, nonce_hex: &str) -> String {
    format!("{}:{}", sender_address.to_lowercase(), nonce_hex)
}

/// On-disk state for the relay watcher (JSON).
#[derive(Debug, Serialize, Deserialize, Default)]
struct RelayPersist {
    /// Last block scanned per spoke label — resume point on restart.
    #[serde(default)]
    last_scanned_block: HashMap<String, u64>,
    /// Processed dedup keys: "<chain_id>:<sender_lower>:<nonce_hex>".
    /// Older entries without the chain ID ("<sender_lower>:<nonce_hex>") are still honoured.
    #[serde(default)]
    processed: HashSet<String>,
}

pub struct RelayWatcher {
    relay_cfg: RelayConfig,
    oracle_cfg: OracleConfig,
    signing_key: K256SigningKey,
    evm_address: String,
    /// Off-chain ceiling on what this key may ask mintForRelay to mint.
    limiter: std::sync::Mutex<SpendLimiter>,
}

impl RelayWatcher {
    /// Create a RelayWatcher. Returns `None` if relay is disabled, misconfigured, or
    /// the signing key env var is absent/invalid.
    pub fn new(relay_cfg: RelayConfig, oracle_cfg: OracleConfig) -> Option<Self> {
        if !relay_cfg.enabled {
            return None;
        }
        if relay_cfg.spokes.is_empty() {
            warn!("[Relay] relay.enabled=true but no spokes configured — watcher disabled");
            return None;
        }
        if oracle_cfg.reward_distributor.is_empty() || oracle_cfg.evm_rpc.is_empty() {
            warn!("[Relay] relay.enabled=true but oracle.reward_distributor or oracle.evm_rpc is empty — watcher disabled");
            return None;
        }
        let limiter = build_limiter("Relay", &relay_cfg.limits, DEFAULT_RELAY_SPEND_STATE)?;

        // The relay key should not be the claim-submitter key: each holds a different
        // hub role, and one leaked key should not open both mint paths.
        let relay_env =
            relay_cfg.evm_private_key_env.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let sk = match relay_env {
            Some(env) => load_evm_key("Relay", env)?,
            None => {
                if oracle_cfg.require_split_keys {
                    error!(
                        "[Relay] oracle.require_split_keys is set but relay.evm_private_key_env is not — watcher disabled"
                    );
                    return None;
                }
                warn!(
                    "[Relay] relay.evm_private_key_env not set; falling back to the oracle key '{}'. \
                     One key then holds both RELAY_MINTER_ROLE and DORMANCY_ORACLE_ROLE — set a separate relay key.",
                    oracle_cfg.evm_private_key_env
                );
                load_evm_key("Relay", &oracle_cfg.evm_private_key_env)?
            }
        };
        let addr = evm_address(&sk);
        if oracle_cfg.require_split_keys {
            if let Ok(oracle_key) = std::env::var(&oracle_cfg.evm_private_key_env) {
                let same = hex::decode(oracle_key.trim().trim_start_matches("0x"))
                    .ok()
                    .and_then(|b| K256SigningKey::from_slice(&b).ok())
                    .map(|k| evm_address(&k) == addr)
                    .unwrap_or(false);
                if same {
                    error!(
                        "[Relay] oracle.require_split_keys is set but the relay key is the oracle key ({}) — watcher disabled",
                        addr
                    );
                    return None;
                }
            }
        }
        info!(
            "[Relay] Watcher initialized. Signing address: {} — {} spoke(s): {}",
            addr,
            relay_cfg.spokes.len(),
            relay_cfg.spokes.iter().map(|s| s.label.as_str()).collect::<Vec<_>>().join(", ")
        );
        Some(Self {
            relay_cfg,
            oracle_cfg,
            signing_key: sk,
            evm_address: addr,
            limiter: std::sync::Mutex::new(limiter),
        })
    }

    /// Background poll loop — runs indefinitely.
    pub async fn run(&self) {
        let poll_secs = self.relay_cfg.poll_interval_secs.max(10);
        loop {
            if let Err(e) = self.poll_all_spokes() {
                error!("[Relay] Poll error: {}", e);
            }
            tokio::time::sleep(tokio::time::Duration::from_secs(poll_secs)).await;
        }
    }

    fn load_state(&self) -> RelayPersist {
        match std::fs::read_to_string(&self.relay_cfg.state_path) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
            Err(_) => RelayPersist::default(),
        }
    }

    fn save_state(&self, state: &RelayPersist) {
        if let Ok(s) = serde_json::to_string_pretty(state) {
            if let Err(e) = std::fs::write(&self.relay_cfg.state_path, s) {
                warn!("[Relay] Failed to save state to {}: {}", self.relay_cfg.state_path, e);
            }
        }
    }

    fn poll_all_spokes(&self) -> Result<(), Box<dyn std::error::Error>> {
        let mut state = self.load_state();
        let topic0 = bridge_claim_requested_topic();
        let topic0_hex = format!("0x{}", hex::encode(topic0));

        for spoke in &self.relay_cfg.spokes {
            if let Err(e) = self.poll_spoke(spoke, &topic0_hex, &mut state) {
                warn!("[Relay] {} error: {}", spoke.label, e);
            }
        }

        Ok(())
    }

    fn poll_spoke(
        &self,
        spoke: &crate::config::RelaySpoke,
        topic0_hex: &str,
        state: &mut RelayPersist,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let from_block =
            state.last_scanned_block.get(&spoke.label).copied().unwrap_or(spoke.start_block);

        let reported_hex = rpc_call(&spoke.rpc, "eth_chainId", serde_json::json!([]))?;
        let reported_str = reported_hex.as_str().ok_or("chainId not a string")?;
        let reported_chain_id = u64::from_str_radix(reported_str.trim_start_matches("0x"), 16)?;
        let source_chain_id = resolve_spoke_chain_id(spoke.chain_id, reported_chain_id)
            .map_err(|e| format!("{}: {}", spoke.label, e))?;

        let latest_hex = rpc_call(&spoke.rpc, "eth_blockNumber", serde_json::json!([]))?;
        let latest_str = latest_hex.as_str().ok_or("blockNumber not a string")?;
        let latest_block = u64::from_str_radix(latest_str.trim_start_matches("0x"), 16)?;

        if from_block >= latest_block {
            debug!("[Relay] {} at block {} — nothing new", spoke.label, from_block);
            return Ok(());
        }

        // Use per-spoke log_chunk_size (default 100) to stay within public-RPC limits.
        let chunk = spoke.log_chunk_size.max(1);
        let to_block = (from_block + chunk).min(latest_block);

        let logs = rpc_call(
            &spoke.rpc,
            "eth_getLogs",
            serde_json::json!([{
                "fromBlock": format!("0x{:x}", from_block),
                "toBlock":   format!("0x{:x}", to_block),
                "address":   spoke.sender_address,
                "topics":    [topic0_hex],
            }]),
        )?;

        let log_arr = logs.as_array().cloned().unwrap_or_default();

        let mut any_failed = false;
        for log in &log_arr {
            if let Err(e) = self.process_log(log, source_chain_id, &spoke.sender_address, state) {
                warn!("[Relay] {} log processing error: {}", spoke.label, e);
                any_failed = true;
            }
        }

        // Only advance scan position if all events in this chunk succeeded.
        // If any failed (e.g. mintForRelay reverted), keep last_scanned_block at from_block
        // so the failed event is retried on the next poll. Already-processed events are
        // skipped by the dedup_key check so they won't be double-submitted.
        if !any_failed {
            state.last_scanned_block.insert(spoke.label.clone(), to_block);
            self.save_state(state);
        }

        if !log_arr.is_empty() {
            info!(
                "[Relay] {} blocks {}-{}: {} BridgeClaimRequested event(s) processed{}",
                spoke.label,
                from_block,
                to_block,
                log_arr.len(),
                if any_failed { " (some failed — will retry)" } else { "" }
            );
        }

        Ok(())
    }

    fn process_log(
        &self,
        log: &serde_json::Value,
        source_chain_id: u64,
        sender_address: &str,
        state: &mut RelayPersist,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // topics[1]: indexed staker address — bytes32, last 20 bytes are the address
        let topics = log["topics"].as_array().ok_or("no topics array")?;
        if topics.len() < 2 {
            return Err("expected ≥2 topics (topic0 + indexed staker)".into());
        }
        let staker_topic = topics[1].as_str().ok_or("topics[1] not a string")?;
        let staker_raw = hex::decode(staker_topic.trim_start_matches("0x"))?;
        if staker_raw.len() != 32 {
            return Err(format!("topics[1] expected 32 bytes, got {}", staker_raw.len()).into());
        }
        let staker = format!("0x{}", hex::encode(&staker_raw[12..]));

        // data: amount (uint256, 32 bytes) ++ nonce (uint256, 32 bytes)
        let data_hex = log["data"].as_str().ok_or("no data field")?;
        let data_raw = hex::decode(data_hex.trim_start_matches("0x"))?;
        if data_raw.len() < 64 {
            return Err(format!("data too short: {} bytes", data_raw.len()).into());
        }
        let amount_slot: [u8; 32] = data_raw[0..32].try_into()?;
        let nonce_slot: [u8; 32] = data_raw[32..64].try_into()?;
        let nonce_hex = hex::encode(nonce_slot);

        let dedup_key = relay_dedup_key(source_chain_id, sender_address, &nonce_hex);
        if state.processed.contains(&dedup_key)
            || state.processed.contains(&legacy_relay_dedup_key(sender_address, &nonce_hex))
        {
            debug!("[Relay] Already processed: {}", dedup_key);
            return Ok(());
        }

        info!(
            "[Relay] Relay claim: staker={} nonce={} sender={} source_chain={}",
            staker, nonce_hex, sender_address, source_chain_id
        );

        // Charge the off-chain limits before the key signs anything. A resend of the
        // same event (same dedup key, same amount) is not charged twice.
        let amount_wei = crate::submit_guard::u256_to_u128(&amount_slot)?;
        {
            let mut limiter =
                self.limiter.lock().map_err(|_| "relay spend limiter lock poisoned")?;
            if let Err(e) = limiter.try_consume_for(&dedup_key, amount_wei, unix_now()) {
                warn!(
                    "[Relay] Not signing mintForRelay for staker={} nonce={}: {}",
                    staker, nonce_hex, e
                );
                return Err(e.into());
            }
        }

        let calldata = encode_mint_for_relay(
            &staker,
            &amount_slot,
            source_chain_id,
            sender_address,
            &nonce_slot,
        )?;
        let evm_nonce = get_nonce(&self.oracle_cfg.evm_rpc, &self.evm_address)?;
        let gas_price = get_gas_price(&self.oracle_cfg.evm_rpc)?;
        let raw_tx = sign_legacy_tx(
            &self.signing_key,
            evm_nonce,
            gas_price,
            MINT_FOR_RELAY_GAS_LIMIT,
            &self.oracle_cfg.reward_distributor,
            &calldata,
            self.oracle_cfg.evm_chain_id,
        )?;
        let tx_hash = send_raw_tx(&self.oracle_cfg.evm_rpc, &raw_tx)?;
        info!(
            "[Relay] mintForRelay submitted: tx={} staker={} nonce={}",
            tx_hash, staker, nonce_hex
        );

        // Wait up to ~15s for receipt to confirm success before marking processed.
        let mut confirmed = false;
        for _ in 0..5 {
            std::thread::sleep(std::time::Duration::from_secs(3));
            match check_tx_success(&self.oracle_cfg.evm_rpc, &tx_hash) {
                Some(true) => {
                    confirmed = true;
                    break;
                }
                Some(false) => {
                    warn!(
                        "[Relay] mintForRelay tx reverted: {} — will retry on next poll",
                        tx_hash
                    );
                    return Err(format!("mintForRelay reverted: {}", tx_hash).into());
                }
                None => continue, // not yet mined
            }
        }

        if confirmed {
            state.processed.insert(dedup_key);
            self.save_state(state);
        } else {
            // Not confirmed within timeout — treat as unprocessed so next poll retries.
            warn!("[Relay] mintForRelay tx not confirmed in time: {} — will retry", tx_hash);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_function_selector() {
        let sel = submit_legacy_claim_selector();
        assert_ne!(sel, [0x12, 0x34, 0x56, 0x78], "selector must not be placeholder");
        assert_eq!(sel.len(), 4);
    }

    #[test]
    fn test_relay_mint_gas_limit_covers_distributor_checks() {
        // The live RewardDistributor mintForRelay estimate is ~228k gas; keep headroom for
        // cold storage/role checks so the relay watcher does not submit out-of-gas txs.
        let limit = std::hint::black_box(MINT_FOR_RELAY_GAS_LIMIT);
        assert!(limit >= 350_000);
    }

    #[test]
    fn test_abi_encoding_length() {
        let proof = crate::oracle::DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            dormant_since_block: 800_000,
            current_block: 850_000,
            threshold_blocks: 52_560,
            signer_pubkey: None,
            signature: None,
            evm_wallet: Some("0x201624cBa366250D08bCdA95e6eF64151687A447".to_string()),
            claim_type: 4,
            confidence_tier: 2,
            source_tx_hash: None,
            zk_proof: None,
            public_inputs: None,

            proof_type: String::new(),
            zk_proof_bincode: None,
            zk_proof_version: 0,
            checkpoint: None,
            checkpoint_signature: None,
            source_address_hash: None,
            proof_hash_v2: None,
            activity_proof: None,
        };
        let attestation = crate::oracle::OracleAttestation {
            proof,
            baals_pubkey: String::new(),
            baals_signature: "b".repeat(128),
            attested_at_block: 100,
            baals_block_hash: String::new(),
            attestation_id: String::new(),
            claim_id: None,
            evm_tx_hash: None,
            baals_tx_hash: None,
            proof_hash: Some("0x".to_string() + &"a".repeat(64)),
            status: "pending".to_string(),
            created_at: 1716600000,
            submitted_at: None,
            error: None,
            binding_digest: None,
            baals_binding_signature: None,
            pq_scheme: None,
            pq_pubkey: None,
            pq_signature: None,
        };
        let calldata =
            encode_submit_legacy_claim(&attestation, "0x201624cBa366250D08bCdA95e6eF64151687A447")
                .unwrap();
        // 4 (selector) + 11*32 (struct) + 32 (offset) + 32 (length) + 64 (sig) = 484
        assert_eq!(calldata.len(), 484, "unexpected calldata length: {}", calldata.len());
    }

    fn reward_test_proof(claim_type: u8, dormant_blocks: u64) -> DormancyProof {
        DormancyProof {
            version: "chrononode:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1abc".to_string(),
            dormant_since_block: 1_000,
            current_block: 1_000 + dormant_blocks,
            threshold_blocks: 1,
            signer_pubkey: None,
            signature: None,
            evm_wallet: None,
            claim_type,
            confidence_tier: 1,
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

    #[test]
    fn reward_matches_registry_schedule() {
        // 10 years of 600 s blocks → 3x; BurnProof → 1.1x; 1000 * 1.1 * 3 = 3300 tokens.
        let p = reward_test_proof(2, 525_600);
        assert_eq!(claim_reward_wei(&p), 3_300 * crate::submit_guard::WEI_PER_TOKEN);
        // Under a year → 0.5x; ExplorerEvidence → 0.4x; 1000 * 0.4 * 0.5 = 200 tokens.
        let p = reward_test_proof(6, 100);
        assert_eq!(claim_reward_wei(&p), 200 * crate::submit_guard::WEI_PER_TOKEN);
    }

    #[test]
    fn submitter_refuses_without_attestation_key_and_charges_limits() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("spend.json");
        let cfg = OracleConfig {
            enabled: true,
            limits: SubmitLimits {
                max_tokens_per_tx: 5_000,
                max_tokens_per_window: 5_000,
                max_txs_per_window: 10,
                window_secs: 3_600,
                state_path: ledger.to_string_lossy().to_string(),
            },
            ..Default::default()
        };
        let policy = AttestPolicy::from_config(&cfg).unwrap();
        let limiter = build_limiter("test", &cfg.limits, "/nonexistent").unwrap();
        let sk = K256SigningKey::from_slice(
            &hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap(),
        )
        .unwrap();
        let submitter = EVMSubmitter {
            evm_address: evm_address(&sk),
            config: cfg,
            signing_key: sk,
            submission_states: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            policy,
            baals_pubkey: None,
            limiter: std::sync::Mutex::new(limiter),
        };
        let att = OracleAttestation {
            proof: reward_test_proof(2, 525_600),
            baals_pubkey: String::new(),
            baals_signature: String::new(),
            attested_at_block: 1,
            baals_block_hash: String::new(),
            attestation_id: String::new(),
            claim_id: None,
            evm_tx_hash: None,
            baals_tx_hash: None,
            proof_hash: None,
            status: "pending".to_string(),
            created_at: 0,
            submitted_at: None,
            error: None,
            binding_digest: None,
            baals_binding_signature: None,
            pq_scheme: None,
            pq_pubkey: None,
            pq_signature: None,
        };
        // No BaaLS key configured: refused before any limit is charged.
        assert!(submitter.guard_claim(&att).is_err());
        assert_eq!(submitter.limiter.lock().unwrap().window_usage(unix_now()), (0, 0));
        // With a key but an unsigned attestation: still refused (no pinned signer, bad sigs).
        let submitter = submitter.with_attestation_key([7u8; 32]);
        assert!(submitter.guard_claim(&att).is_err());
        assert_eq!(submitter.limiter.lock().unwrap().window_usage(unix_now()), (0, 0));
    }

    #[test]
    fn zk_reward_slot_is_charged_as_wei() {
        let mut slot = [0u8; 32];
        slot[16..].copy_from_slice(&(5 * crate::submit_guard::WEI_PER_TOKEN).to_be_bytes());
        assert_eq!(reward_slot_wei(&slot).unwrap(), 5 * crate::submit_guard::WEI_PER_TOKEN);
        slot[0] = 1;
        assert!(reward_slot_wei(&slot).is_err());
    }

    #[test]
    fn replacement_proof_gets_its_own_spend_id() {
        let first = reward_test_proof(0, 525_600);
        let mut retry = first.clone();
        retry.signature = Some("different transport signature".to_string());
        // A resend of the same proof maps to the same id, so it is charged once.
        assert_eq!(claim_spend_id(&first), claim_spend_id(&retry));
        // A replacement proof for the same address mints again, so it is a new id.
        let replacement = reward_test_proof(5, 525_600);
        assert_ne!(claim_spend_id(&first), claim_spend_id(&replacement));
    }

    #[test]
    fn test_rlp_uint() {
        assert_eq!(rlp_encode_uint(0), vec![0x80]);
        assert_eq!(rlp_encode_uint(1), vec![0x01]);
        assert_eq!(rlp_encode_uint(0x7f), vec![0x7f]);
        assert_eq!(rlp_encode_uint(0x80), vec![0x81, 0x80]);
        assert_eq!(rlp_encode_uint(256), vec![0x82, 0x01, 0x00]);
    }

    #[test]
    fn test_replaced_attestation_resets_submission_state() {
        let mut state = SubmissionState {
            chain_id: "bitcoin".to_string(),
            address: "1Enjoy1C4bYBr3tN4sMKxvvJDqG8NkdR4Z".to_string(),
            submitted_at_block: 0,
            evm_tx_hash: Some("0xold".to_string()),
            status: "confirmed".to_string(),
            attempts: 1,
            last_attempt_time: 0,
        };
        let proof = crate::oracle::DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: state.address.clone(),
            dormant_since_block: 507_152,
            current_block: 980_054,
            threshold_blocks: 262_800,
            signer_pubkey: None,
            signature: None,
            evm_wallet: Some("0x99220419A29220ab0A2CDE25bF2C9ACBEddeEB1E".to_string()),
            claim_type: 5,
            confidence_tier: 2,
            source_tx_hash: None,
            zk_proof: None,
            public_inputs: None,

            proof_type: String::new(),
            zk_proof_bincode: None,
            zk_proof_version: 0,
            checkpoint: None,
            checkpoint_signature: None,
            source_address_hash: None,
            proof_hash_v2: None,
            activity_proof: None,
        };
        let attestation = crate::oracle::OracleAttestation {
            proof,
            baals_pubkey: String::new(),
            baals_signature: "b".repeat(128),
            attested_at_block: 0,
            baals_block_hash: String::new(),
            attestation_id: String::new(),
            claim_id: None,
            evm_tx_hash: None,
            baals_tx_hash: None,
            proof_hash: None,
            status: "pending".to_string(),
            created_at: 0,
            submitted_at: None,
            error: None,
            binding_digest: None,
            baals_binding_signature: None,
            pq_scheme: None,
            pq_pubkey: None,
            pq_signature: None,
        };
        assert!(state.is_replaced_by(&attestation));
        state.evm_tx_hash = None;
        assert!(!state.is_replaced_by(&attestation));
    }

    #[test]
    fn test_submission_state_retry() {
        let mut state = SubmissionState {
            chain_id: "bitcoin".to_string(),
            address: "1abc".to_string(),
            submitted_at_block: 100,
            evm_tx_hash: None,
            status: "pending".to_string(),
            attempts: 0,
            last_attempt_time: unix_now(),
        };
        assert!(state.is_eligible_for_retry());

        state.attempts = 1;
        // just submitted, backoff 2 min
        assert!(!state.is_eligible_for_retry());

        state.status = "confirmed".to_string();
        assert!(!state.is_eligible_for_retry());
    }

    #[test]
    fn test_evm_address_derivation() {
        // Dummy test key (never funded, never granted a role) → known address
        let key_bytes =
            hex::decode("0000000000000000000000000000000000000000000000000000000000000001")
                .unwrap();
        let sk = K256SigningKey::from_slice(&key_bytes).unwrap();
        let addr = evm_address(&sk);
        // Expected: 0x201624cBa366250D08bCdA95e6eF64151687A447 (lowercase comparison)
        assert_eq!(addr.to_lowercase(), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    }

    // ── Phase L relay tests ───────────────────────────────────────────────────

    #[test]
    fn test_bridge_claim_requested_topic() {
        let topic = bridge_claim_requested_topic();
        let hex = format!("0x{}", hex::encode(topic));
        println!("BridgeClaimRequested topic: {}", hex);
        // Verify against on-chain confirmed value
        assert_eq!(hex, "0x093b86e9ff45f8c6748611e4f8d284abde89dc7f4c010451d9138d319c4fd9d5");
    }

    #[test]
    fn test_mint_for_relay_selector() {
        let sel = mint_for_relay_selector();
        assert_eq!(sel.len(), 4);
        assert_ne!(sel, [0u8; 4]);
        // Must differ from submitLegacyClaim selector
        assert_ne!(sel, submit_legacy_claim_selector());
    }

    #[test]
    fn test_mint_for_relay_selector_matches_hub_signature() {
        // Hub: RewardDistributor.mintForRelay(address user, uint256 amount,
        //      uint256 sourceChainId, address crossChainSender, uint256 nonce)
        let h = keccak256(b"mintForRelay(address,uint256,uint256,address,uint256)");
        assert_eq!(mint_for_relay_selector(), [h[0], h[1], h[2], h[3]]);
        let old = keccak256(b"mintForRelay(address,uint256,address,uint256)");
        assert_ne!(mint_for_relay_selector(), [old[0], old[1], old[2], old[3]]);
    }

    #[test]
    fn test_encode_mint_for_relay_length() {
        let mut amount = [0u8; 32];
        amount[24..].copy_from_slice(&500u64.to_be_bytes());
        let nonce = [0u8; 32];

        let calldata = encode_mint_for_relay(
            "0x201624cBa366250D08bCdA95e6eF64151687A447",
            &amount,
            84532,
            "0x3F1E0400fb8f19FeFA8aA6B8d23468949E73a7B5",
            &nonce,
        )
        .unwrap();
        // 4 (selector) + 5 × 32 (fixed args) = 164 bytes
        assert_eq!(calldata.len(), 164, "unexpected calldata length: {}", calldata.len());
        assert_eq!(&calldata[..4], &mint_for_relay_selector());
    }

    #[test]
    fn test_encode_mint_for_relay_argument_order() {
        let mut amount = [0u8; 32];
        amount[31] = 7;
        let mut nonce = [0u8; 32];
        nonce[31] = 9;
        let user = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF";
        let sender = "0x1234567890123456789012345678901234567890";

        let calldata = encode_mint_for_relay(user, &amount, 84532, sender, &nonce).unwrap();
        let word = |i: usize| &calldata[4 + 32 * i..4 + 32 * (i + 1)];

        // 0: user (left-padded address)
        assert_eq!(&word(0)[..12], &[0u8; 12]);
        assert_eq!(&word(0)[12..], hex::decode(&user[2..]).unwrap().as_slice());
        // 1: amount
        assert_eq!(word(1), &amount);
        // 2: sourceChainId
        let mut chain = [0u8; 32];
        chain[24..].copy_from_slice(&84532u64.to_be_bytes());
        assert_eq!(word(2), &chain);
        // 3: crossChainSender
        assert_eq!(&word(3)[..12], &[0u8; 12]);
        assert_eq!(&word(3)[12..], hex::decode(&sender[2..]).unwrap().as_slice());
        // 4: nonce
        assert_eq!(word(4), &nonce);
    }

    #[test]
    fn test_encode_mint_for_relay_rejects_zero_chain_id() {
        let zero = [0u8; 32];
        let err = encode_mint_for_relay(
            "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF",
            &zero,
            0,
            "0x1234567890123456789012345678901234567890",
            &zero,
        );
        assert!(err.is_err());
    }

    #[test]
    fn test_resolve_spoke_chain_id() {
        assert_eq!(resolve_spoke_chain_id(0, 84532), Ok(84532));
        assert_eq!(resolve_spoke_chain_id(84532, 84532), Ok(84532));
        assert!(resolve_spoke_chain_id(80002, 84532).is_err());
        assert!(resolve_spoke_chain_id(0, 0).is_err());
    }

    #[test]
    fn test_relay_dedup_key_includes_chain_id() {
        let sender = "0xABCDEF0000000000000000000000000000000001";
        let nonce = "00";
        let a = relay_dedup_key(84532, sender, nonce);
        let b = relay_dedup_key(80002, sender, nonce);
        assert_ne!(a, b, "same sender and nonce on two spokes must not collide");
        assert_eq!(a, "84532:0xabcdef0000000000000000000000000000000001:00");
        assert_eq!(
            legacy_relay_dedup_key(sender, nonce),
            "0xabcdef0000000000000000000000000000000001:00"
        );
    }

    #[test]
    fn test_relay_persist_dedup() {
        let mut state = RelayPersist::default();
        let key =
            "0xsender:0000000000000000000000000000000000000000000000000000000000000000".to_string();
        assert!(!state.processed.contains(&key));
        state.processed.insert(key.clone());
        assert!(state.processed.contains(&key));
        // Different nonce — not present
        let key2 =
            "0xsender:0000000000000000000000000000000000000000000000000000000000000001".to_string();
        assert!(!state.processed.contains(&key2));
    }
    fn vector_claim() -> ZkClaimV2Data {
        ZkClaimV2Data {
            chain_id: "bitcoin".into(),
            wallet: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into(),
            dormant_since: 800_000,
            current: 800_010,
            threshold: 10,
            recipient: "0x99220419A29220ab0A2CDE25bF2C9ACBEddeEB1E".into(),
            last_activity: 790_000,
            first_seen: 1_000,
        }
    }

    fn vector_checkpoint() -> ZkCheckpointData {
        ZkCheckpointData {
            tip_height: 800_010,
            tip_hash: [0x11u8; 32],
            indexed_from_height: 0,
            indexed_height: 800_010,
            activity_root: [0x22u8; 32],
            checkpoint_time: 1_765_728_000,
            nonce: 7,
        }
    }

    #[test]
    fn canonical_hashes_match_solidity_and_chrononode_vectors() {
        let wallet = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
        let source = source_address_hash(wallet);
        assert_eq!(
            hex::encode(source),
            "664749bc041993bf56b9e8b233b9ddcc8abc7742f5a82f015a0d2256e0869a91"
        );
        let v1 = v1_proof_hash("bitcoin", wallet, 800_000, 800_010, 10);
        assert_eq!(
            hex::encode(v1),
            "4a7cf0e411502a45ff7ad8ce213d54e9a2dbf565832ab95fc85efd89b90dbc90"
        );
        let v2 =
            v2_proof_hash("bitcoin", wallet, 800_000, 800_010, 10, &[0x11u8; 32], &[0x22u8; 32]);
        assert_eq!(
            hex::encode(v2),
            "8afcef3b6c6875bd40e0ec2687ec94eb26f3ec7de52b345c252f984cb6410dcc"
        );
        assert_eq!(hex::encode(zk_reward_per_claim_selector()), "c39644f5");
        assert_eq!(hex::encode(submit_zk_dormancy_v2_selector()), "22122b81");
    }

    #[test]
    fn wallet_canonicalization_matches_chrononode() {
        let lower =
            canonicalize_wallet("bitcoin", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").unwrap();
        let upper =
            canonicalize_wallet("bitcoin", "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ").unwrap();
        assert_eq!(lower, upper);
        assert!(
            canonicalize_wallet("bitcoin", "Bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").is_err()
        );
        assert_eq!(
            canonicalize_wallet("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap(),
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
        );
        assert!(canonicalize_wallet("bitcoin", "  ").is_err());
        assert!(canonicalize_wallet("bitcoin", &"x".repeat(129)).is_err());
    }

    #[test]
    fn v2_attestation_validation_rejects_missing_checkpoint_and_bad_coverage() {
        let mut proof = crate::oracle::DormancyProof {
            version: "chrononode:dormancy:v2".into(),
            chain_id: "bitcoin".into(),
            address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into(),
            dormant_since_block: 800_000,
            current_block: 800_010,
            threshold_blocks: 10,
            signer_pubkey: None,
            signature: None,
            evm_wallet: Some("0x99220419A29220ab0A2CDE25bF2C9ACBEddeEB1E".into()),
            claim_type: 8,
            confidence_tier: 1,
            source_tx_hash: None,
            proof_type: "sp1_groth16_v2".into(),
            zk_proof: Some("0x1234".into()),
            zk_proof_bincode: None,
            public_inputs: Some("0x1234".into()),
            zk_proof_version: 2,
            checkpoint: None,
            checkpoint_signature: None,
            source_address_hash: None,
            proof_hash_v2: None,
            activity_proof: None,
        };
        assert!(proof.validate_zk_v2().is_err());
        proof.checkpoint = Some(crate::checkpoint::ZkCheckpoint {
            source_chain_id: "bitcoin".into(),
            tip_height: 800_010,
            tip_hash: format!("0x{}", "11".repeat(32)),
            indexed_from_height: 0,
            indexed_height: 800_010,
            activity_root: format!("0x{}", "22".repeat(32)),
            checkpoint_time: 1_765_728_000,
            nonce: 1,
        });
        proof.checkpoint_signature = Some(format!("0x{}", "33".repeat(65)));
        assert!(proof.validate_zk_v2().is_ok());
        // EIP-1271 Safe blobs are multi-signature and longer than 65 bytes.
        proof.checkpoint_signature = Some(format!("0x{}", "33".repeat(130)));
        assert!(proof.validate_zk_v2().is_ok());
        proof.checkpoint_signature = Some("0x333".to_string());
        assert!(proof.validate_zk_v2().is_err());
        proof.checkpoint_signature = Some("0x".to_string());
        assert!(proof.validate_zk_v2().is_err());
        proof.checkpoint_signature = Some(format!("0x{}", "33".repeat(65)));

        proof.checkpoint.as_mut().unwrap().indexed_height = 800_005;
        proof.checkpoint.as_mut().unwrap().tip_height = 800_005;
        assert!(proof.validate_zk_v2().is_err());
    }

    #[test]
    fn v2_calldata_matches_the_ethers_abi_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../test/vectors/zk-v2-calldata.json")).unwrap();
        let expected = vector["calldata"].as_str().unwrap();
        let reward = vector["args"]["reward_wei"].as_str().unwrap().parse::<u128>().unwrap();
        let mut reward_slot = [0u8; 32];
        reward_slot[16..].copy_from_slice(&reward.to_be_bytes());

        let calldata = encode_submit_zk_dormancy_v2(
            &hex::decode("1234").unwrap(),
            &hex::decode(
                vector["args"]["public_inputs"].as_str().unwrap().trim_start_matches("0x"),
            )
            .unwrap(),
            &vector_claim(),
            &vector_checkpoint(),
            &[0x33u8; 65],
            reward_slot,
        )
        .unwrap();
        assert_eq!(format!("0x{}", hex::encode(&calldata)), expected);
    }
    #[test]
    fn decodes_the_canonical_v2_public_values() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../test/vectors/zk-v2-calldata.json")).unwrap();
        let public_values = hex::decode(
            vector["args"]["public_values"]
                .as_str()
                .expect("public_values vector")
                .trim_start_matches("0x"),
        )
        .unwrap();
        let decoded = decode_v2_public_values(&public_values).unwrap();
        assert_eq!(decoded.chain_id, "bitcoin");
        assert_eq!(decoded.wallet, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        assert_eq!(decoded.dormant_since, 800_000);
        assert_eq!(decoded.current, 800_010);
        assert_eq!(decoded.threshold, 10);
        assert_eq!(decoded.recipient.to_lowercase(), "0x99220419a29220ab0a2cde25bf2c9acbeddeeb1e");
        assert_eq!(decoded.tip_hash, [0x11u8; 32]);
        assert_eq!(decoded.activity_root, [0x22u8; 32]);
        assert_eq!(decoded.last_activity, 790_000);
        assert_eq!(decoded.first_seen, 1_000);

        assert!(decode_v2_public_values(&public_values[..320]).is_err());
        let mut truncated = public_values.clone();
        truncated.truncate(public_values.len() - 32);
        assert!(decode_v2_public_values(&truncated).is_err());
        let mut bad = public_values.clone();
        bad[320 + 31] = 1; // wallet length word
        assert!(decode_v2_public_values(&bad).is_err());
    }
    #[test]
    fn v2_builder_binds_public_values_and_checkpoint_to_the_ethers_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../test/vectors/zk-v2-calldata.json")).unwrap();
        let public_values =
            hex::decode(vector["args"]["public_values"].as_str().unwrap().trim_start_matches("0x"))
                .unwrap();
        let proof = crate::oracle::DormancyProof {
            version: "chrononode:dormancy:v2".into(),
            chain_id: "bitcoin".into(),
            address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into(),
            dormant_since_block: 800_000,
            current_block: 800_010,
            threshold_blocks: 10,
            signer_pubkey: None,
            signature: None,
            evm_wallet: Some("0x99220419A29220ab0A2CDE25bF2C9ACBEddeEB1E".into()),
            claim_type: 8,
            confidence_tier: 1,
            source_tx_hash: None,
            zk_proof: Some("0x1234".into()),
            public_inputs: Some(format!("0x{}", hex::encode(&public_values))),

            proof_type: String::new(),
            zk_proof_bincode: None,
            zk_proof_version: 0,
            checkpoint: None,
            checkpoint_signature: None,
            source_address_hash: None,
            proof_hash_v2: None,
            activity_proof: None,
        };
        let checkpoint = crate::checkpoint::ZkCheckpoint {
            source_chain_id: "bitcoin".into(),
            tip_height: 800_010,
            tip_hash: format!("0x{}", "11".repeat(32)),
            indexed_from_height: 0,
            indexed_height: 800_010,
            activity_root: format!("0x{}", "22".repeat(32)),
            checkpoint_time: 1_765_728_000,
            nonce: 7,
        };
        let reward = vector["args"]["reward_wei"].as_str().unwrap().parse::<u128>().unwrap();
        let mut reward_slot = [0u8; 32];
        reward_slot[16..].copy_from_slice(&reward.to_be_bytes());

        let calldata = build_sp1_v2_calldata(
            &[0x12, 0x34],
            &public_values,
            &proof,
            "0x99220419A29220ab0A2CDE25bF2C9ACBEddeEB1E",
            &checkpoint,
            &[0x33u8; 65],
            reward_slot,
        )
        .unwrap();
        assert_eq!(format!("0x{}", hex::encode(&calldata)), vector["calldata"].as_str().unwrap());

        // A checkpoint with a different root cannot be substituted.
        let mut wrong = checkpoint.clone();
        wrong.activity_root = format!("0x{}", "44".repeat(32));
        assert!(build_sp1_v2_calldata(
            &[0x12, 0x34],
            &public_values,
            &proof,
            "0x99220419A29220ab0A2CDE25bF2C9ACBEddeEB1E",
            &wrong,
            &[0x33u8; 65],
            reward_slot,
        )
        .is_err());
    }
}
