//! BaaLS-signed zk v2 activity checkpoints.
//!
//! The checkpoint signer is deliberately separate from the claim-submitter key. The digest and
//! field order match `SP1DormancyVerifierV2` exactly:
//!
//! ```text
//! EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
//!   name="BaaLSCheckpoint", version="1"
//! ZkCheckpoint(bytes32 sourceChainId,uint64 tipHeight,bytes32 tipHash,uint64 indexedFromHeight,
//!              uint64 indexedHeight,bytes32 activityRoot,uint64 checkpointTime,uint64 nonce)
//! ```
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{RecoveryId, Signature as K256Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

pub const CHECKPOINT_DOMAIN_NAME: &str = "BaaLSCheckpoint";
pub const CHECKPOINT_DOMAIN_VERSION: &str = "1";

/// Signed activity checkpoint. Field order is the EIP-712 struct order and the Solidity tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkCheckpoint {
    /// Chain name as a right-padded bytes32 (e.g. "bitcoin").
    pub source_chain_id: String,
    pub tip_height: u64,
    /// 32-byte block hash, `0x`-prefixed hex.
    pub tip_hash: String,
    pub indexed_from_height: u64,
    pub indexed_height: u64,
    /// 32-byte SMT root, `0x`-prefixed hex.
    pub activity_root: String,
    pub checkpoint_time: u64,
    pub nonce: u64,
}

/// EIP-712 domain for the checkpoint signer.
#[derive(Debug, Clone)]
pub struct CheckpointDomain {
    pub chain_id: u64,
    /// 20-byte verifier address.
    pub verifying_contract: [u8; 20],
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn u64_word(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn u256_word(value: u64) -> [u8; 32] {
    u64_word(value)
}

fn chain_id_word(chain_id: &str) -> Result<[u8; 32], &'static str> {
    let bytes = chain_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || !chain_id.is_ascii() {
        return Err("source_chain_id must be 1..=32 ASCII bytes");
    }
    let mut word = [0u8; 32];
    word[..bytes.len()].copy_from_slice(bytes);
    Ok(word)
}

fn bytes32_word(value: &str) -> Result<[u8; 32], &'static str> {
    let hex_part = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or("32-byte value must start with 0x")?;
    if hex_part.len() != 64 {
        return Err("32-byte value must have 64 hex characters");
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out).map_err(|_| "32-byte value is not valid hex")?;
    if out == [0u8; 32] {
        return Err("32-byte value must not be zero");
    }
    Ok(out)
}

fn address_word(address: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

/// EIP-712 domain separator.
pub fn domain_separator(domain: &CheckpointDomain) -> [u8; 32] {
    let domain_typehash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(CHECKPOINT_DOMAIN_NAME.as_bytes());
    let version_hash = keccak256(CHECKPOINT_DOMAIN_VERSION.as_bytes());

    let mut encoded = Vec::with_capacity(5 * 32);
    encoded.extend_from_slice(&domain_typehash);
    encoded.extend_from_slice(&name_hash);
    encoded.extend_from_slice(&version_hash);
    encoded.extend_from_slice(&u256_word(domain.chain_id));
    encoded.extend_from_slice(&address_word(&domain.verifying_contract));
    keccak256(&encoded)
}

/// EIP-712 digest the checkpoint signer signs.
pub fn checkpoint_digest(
    domain: &CheckpointDomain,
    checkpoint: &ZkCheckpoint,
) -> Result<[u8; 32], &'static str> {
    let typehash = keccak256(
        b"ZkCheckpoint(bytes32 sourceChainId,uint64 tipHeight,bytes32 tipHash,uint64 indexedFromHeight,uint64 indexedHeight,bytes32 activityRoot,uint64 checkpointTime,uint64 nonce)",
    );
    let mut encoded = Vec::with_capacity(9 * 32);
    encoded.extend_from_slice(&typehash);
    encoded.extend_from_slice(&chain_id_word(&checkpoint.source_chain_id)?);
    encoded.extend_from_slice(&u64_word(checkpoint.tip_height));
    encoded.extend_from_slice(&bytes32_word(&checkpoint.tip_hash)?);
    encoded.extend_from_slice(&u64_word(checkpoint.indexed_from_height));
    encoded.extend_from_slice(&u64_word(checkpoint.indexed_height));
    encoded.extend_from_slice(&bytes32_word(&checkpoint.activity_root)?);
    encoded.extend_from_slice(&u64_word(checkpoint.checkpoint_time));
    encoded.extend_from_slice(&u64_word(checkpoint.nonce));

    let struct_hash = keccak256(&encoded);
    let mut digest_input = Vec::with_capacity(66);
    digest_input.extend_from_slice(&[0x19, 0x01]);
    digest_input.extend_from_slice(&domain_separator(domain));
    digest_input.extend_from_slice(&struct_hash);
    Ok(keccak256(&digest_input))
}

/// Sign a checkpoint digest with secp256k1, returning a 65-byte `r || s || v` signature.
/// `v` is 27/28, the format `ECDSA.tryRecover` and `ecrecover` expect.
pub fn sign_checkpoint(
    signing_key: &SigningKey,
    digest: &[u8; 32],
) -> Result<[u8; 65], Box<dyn std::error::Error>> {
    let (signature, recovery_id): (K256Signature, RecoveryId) = signing_key.sign_prehash(digest)?;
    let mut out = [0u8; 65];
    out[..32].copy_from_slice(&signature.r().to_bytes());
    out[32..64].copy_from_slice(&signature.s().to_bytes());
    out[64] = 27 + recovery_id.to_byte();
    Ok(out)
}

/// Recover the checkpoint signer address from a 65-byte signature.
pub fn recover_checkpoint_signer(
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<[u8; 20], Box<dyn std::error::Error>> {
    if signature.len() != 65 {
        return Err(
            format!("checkpoint signature must be 65 bytes, got {}", signature.len()).into()
        );
    }
    if signature[64] != 27 && signature[64] != 28 {
        return Err(format!("checkpoint signature v must be 27/28, got {}", signature[64]).into());
    }
    let recid = RecoveryId::from_byte(signature[64] - 27).ok_or("invalid recovery id")?;
    let sig = K256Signature::from_slice(&signature[..64])?;
    let key = VerifyingKey::recover_from_prehash(digest, &sig, recid)?;
    let point = key.to_sec1_point(false);
    let bytes = point.as_bytes();
    let mut address = [0u8; 20];
    address.copy_from_slice(&keccak256(&bytes[1..])[12..]);
    Ok(address)
}

/// Persisted checkpoint feed entry returned by `POST /api/v1/oracle/checkpoint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCheckpoint {
    pub checkpoint: ZkCheckpoint,
    /// 65-byte `r || s || v` signature hex (`0x`-prefixed).
    pub signature: String,
    /// Signer EVM address (checksum-agnostic lowercase hex, `0x`-prefixed).
    pub signer: String,
    /// EIP-712 digest that was signed.
    pub digest: String,
}

/// Env var holding the checkpoint signer key. Must be separate from the claim submitter key.
pub const CHECKPOINT_PRIVATE_KEY_ENV: &str = "BAALS_CHECKPOINT_PRIVATE_KEY";
/// Env var holding the V2 verifier address used as the EIP-712 verifying contract.
pub const CHECKPOINT_VERIFIER_ENV: &str = "BAALS_CHECKPOINT_VERIFIER";
/// Env var holding the hub chain id (defaults to Arbitrum Sepolia 421614).
pub const CHECKPOINT_CHAIN_ID_ENV: &str = "BAALS_CHECKPOINT_CHAIN_ID";

/// Load the checkpoint signing key from the environment. Rejects the EVM submitter key.
pub fn checkpoint_signing_key_from_env() -> Result<SigningKey, Box<dyn std::error::Error>> {
    let key_hex = std::env::var(CHECKPOINT_PRIVATE_KEY_ENV)
        .map_err(|_| format!("{CHECKPOINT_PRIVATE_KEY_ENV} is not set"))?;
    let key_bytes = hex::decode(key_hex.trim().trim_start_matches("0x"))?;
    if key_bytes.len() != 32 {
        return Err(format!("checkpoint key must be 32 bytes, got {}", key_bytes.len()).into());
    }
    if let Ok(submitter) = std::env::var("BAALS_EVM_PRIVATE_KEY") {
        let submitter = submitter.trim().trim_start_matches("0x");
        if submitter.eq_ignore_ascii_case(key_hex.trim().trim_start_matches("0x")) {
            return Err("checkpoint key must differ from the EVM submitter key".into());
        }
    }
    Ok(SigningKey::from_slice(&key_bytes)?)
}

/// Lowercase `0x`-prefixed EVM address for a signing key.
pub fn signer_address(signing_key: &SigningKey) -> String {
    let key = *signing_key.verifying_key();
    let point = key.to_sec1_point(false);
    let bytes = point.as_bytes();
    format!("0x{}", hex::encode(&keccak256(&bytes[1..])[12..]))
}

/// Domain from the environment: hub chain id and the deployed V2 verifier address.
pub fn checkpoint_domain_from_env() -> Result<CheckpointDomain, Box<dyn std::error::Error>> {
    let chain_id = std::env::var(CHECKPOINT_CHAIN_ID_ENV)
        .ok()
        .map(|s| s.parse::<u64>())
        .transpose()?
        .unwrap_or(421_614);
    let verifier = std::env::var(CHECKPOINT_VERIFIER_ENV)
        .map_err(|_| format!("{CHECKPOINT_VERIFIER_ENV} is not set"))?;
    let bytes = hex::decode(verifier.trim().trim_start_matches("0x"))?;
    if bytes.len() != 20 {
        return Err(format!("checkpoint verifier must be 20 bytes, got {}", bytes.len()).into());
    }
    let mut verifying_contract = [0u8; 20];
    verifying_contract.copy_from_slice(&bytes);
    Ok(CheckpointDomain { chain_id, verifying_contract })
}

/// Storage key for a checkpoint entry inside the oracle namespace.
pub fn checkpoint_storage_key(chain_id: &str, nonce: u64) -> Vec<u8> {
    format!("oracle:checkpoint:{chain_id}:{nonce}").into_bytes()
}

/// Storage key for the latest checkpoint of a chain.
pub fn latest_checkpoint_storage_key(chain_id: &str) -> Vec<u8> {
    format!("oracle:checkpoint:latest:{chain_id}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector_checkpoint() -> ZkCheckpoint {
        ZkCheckpoint {
            source_chain_id: "bitcoin".into(),
            tip_height: 800_010,
            tip_hash: format!("0x{}", "11".repeat(32)),
            indexed_from_height: 0,
            indexed_height: 800_010,
            activity_root: format!("0x{}", "22".repeat(32)),
            checkpoint_time: 1_765_728_000,
            nonce: 7,
        }
    }

    fn vector_domain() -> CheckpointDomain {
        let mut verifying_contract = [0u8; 20];
        verifying_contract[19] = 0xA2;
        CheckpointDomain { chain_id: 421_614, verifying_contract }
    }

    #[test]
    fn digest_matches_the_typescript_vector() {
        let digest = checkpoint_digest(&vector_domain(), &vector_checkpoint()).unwrap();
        assert_eq!(
            hex::encode(digest),
            "f8cc1ddb77badb82cd247a693ea7a4bc2eaf6a072f72fc976ea4b0e2fdcbb310"
        );
    }

    #[test]
    fn signature_matches_the_typescript_vector_and_recovers() {
        let key_bytes =
            hex::decode("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
                .unwrap();
        let signing_key = SigningKey::from_slice(&key_bytes).unwrap();
        let digest = checkpoint_digest(&vector_domain(), &vector_checkpoint()).unwrap();
        let signature = sign_checkpoint(&signing_key, &digest).unwrap();
        assert_eq!(
            hex::encode(signature),
            "3ed9a4404335d1009f2132b63d2a95c316ecae2a673db4e32b8934c62b54e7ee\
             11368ace1eed0a577431cf48b0a23555de85fcf2ebfe07696349cda83fb601dc1b"
        );
        let expected = "70997970c51812dc3a010c7d01b50e0d17dc79c8";
        assert_eq!(hex::encode(recover_checkpoint_signer(&digest, &signature).unwrap()), expected);
    }

    #[test]
    fn wrong_domain_or_zero_hashes_are_rejected() {
        let mut domain = vector_domain();
        domain.chain_id = 1;
        assert_ne!(
            checkpoint_digest(&domain, &vector_checkpoint()).unwrap(),
            checkpoint_digest(&vector_domain(), &vector_checkpoint()).unwrap()
        );

        let mut checkpoint = vector_checkpoint();
        checkpoint.activity_root = format!("0x{}", "00".repeat(32));
        assert!(checkpoint_digest(&vector_domain(), &checkpoint).is_err());

        let mut checkpoint = vector_checkpoint();
        checkpoint.source_chain_id = "x".repeat(33);
        assert!(checkpoint_digest(&vector_domain(), &checkpoint).is_err());
    }
    #[test]
    fn checkpoint_key_must_differ_from_the_submitter_key() {
        std::env::set_var(CHECKPOINT_PRIVATE_KEY_ENV, format!("0x{}", "11".repeat(32)));
        std::env::set_var("BAALS_EVM_PRIVATE_KEY", format!("0x{}", "11".repeat(32)));
        assert!(checkpoint_signing_key_from_env().is_err());
        std::env::set_var("BAALS_EVM_PRIVATE_KEY", format!("0x{}", "22".repeat(32)));
        assert!(checkpoint_signing_key_from_env().is_ok());
        std::env::remove_var(CHECKPOINT_PRIVATE_KEY_ENV);
        std::env::remove_var("BAALS_EVM_PRIVATE_KEY");
    }

    #[test]
    fn storage_keys_are_chain_and_nonce_scoped() {
        assert_eq!(
            String::from_utf8(checkpoint_storage_key("bitcoin", 7)).unwrap(),
            "oracle:checkpoint:bitcoin:7"
        );
        assert_eq!(
            String::from_utf8(latest_checkpoint_storage_key("bitcoin")).unwrap(),
            "oracle:checkpoint:latest:bitcoin"
        );
    }
}
