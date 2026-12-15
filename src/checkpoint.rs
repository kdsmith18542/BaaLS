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

/// EIP-712 digest owners sign for a Safe EIP-1271 message wrapping a checkpoint digest.
///
/// Safe's `CompatibilityFallbackHandler.isValidSignature(bytes32,bytes)` wraps the 32-byte
/// checkpoint digest as `SafeMessage(bytes message)` under Safe's domain
/// `EIP712Domain(uint256 chainId,address verifyingContract)`, so owners sign this hash rather
/// than the raw checkpoint digest.
pub fn safe_message_hash(
    chain_id: u64,
    safe_address: &[u8; 20],
    checkpoint_digest: &[u8; 32],
) -> [u8; 32] {
    let domain_typehash = keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)");
    let mut domain_enc = Vec::with_capacity(3 * 32);
    domain_enc.extend_from_slice(&domain_typehash);
    domain_enc.extend_from_slice(&u256_word(chain_id));
    domain_enc.extend_from_slice(&address_word(safe_address));
    let domain_separator = keccak256(&domain_enc);

    let message_typehash = keccak256(b"SafeMessage(bytes message)");
    let mut struct_enc = Vec::with_capacity(2 * 32);
    struct_enc.extend_from_slice(&message_typehash);
    struct_enc.extend_from_slice(&keccak256(checkpoint_digest));
    let struct_hash = keccak256(&struct_enc);

    let mut digest_input = Vec::with_capacity(66);
    digest_input.extend_from_slice(&[0x19, 0x01]);
    digest_input.extend_from_slice(&domain_separator);
    digest_input.extend_from_slice(&struct_hash);
    keccak256(&digest_input)
}

/// Parsed Safe checkpoint signer configuration: the Safe address plus at least two sorted
/// owner signing keys. Owner keys must never include the EVM submitter key.
#[derive(Clone)]
pub struct SafeCheckpointSigner {
    pub address: [u8; 20],
    pub owner_keys: Vec<SigningKey>,
}

impl SafeCheckpointSigner {
    pub fn address_hex(&self) -> String {
        format!("0x{}", hex::encode(self.address))
    }
}

/// Lowercase 0x-prefixed EVM address for a signing key.
pub fn key_address(signing_key: &SigningKey) -> [u8; 20] {
    let key = *signing_key.verifying_key();
    let point = key.to_sec1_point(false);
    let bytes = point.as_bytes();
    let hash = keccak256(&bytes[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

/// Parse a 20-byte hex address (checksum-agnostic, optional `0x` prefix).
pub fn parse_address_hex(value: &str) -> Result<[u8; 20], Box<dyn std::error::Error>> {
    let clean = value.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.len() != 40 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("safe address must be 20-byte hex, got {}", value.trim()).into());
    }
    let mut out = [0u8; 20];
    hex::decode_to_slice(clean, &mut out)?;
    Ok(out)
}

/// Parse comma/whitespace-separated owner private keys, reject duplicates and the submitter key,
/// require at least two keys, and sort them by owner address ascending (Safe's signature order).
pub fn parse_safe_owner_keys(
    raw: &str,
    submitter_key: Option<&str>,
) -> Result<Vec<SigningKey>, Box<dyn std::error::Error>> {
    let submitter_clean = submitter_key
        .map(|s| s.trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase());
    let mut parsed: Vec<([u8; 20], SigningKey)> = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        if part.is_empty() {
            continue;
        }
        let key_hex = part.trim().trim_start_matches("0x").trim_start_matches("0X");
        if key_hex.len() != 64 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("each Safe checkpoint owner key must be 32-byte hex".into());
        }
        if let Some(sub) = &submitter_clean {
            if key_hex.eq_ignore_ascii_case(sub) {
                return Err(
                    "Safe checkpoint owner key must differ from the EVM submitter key".into()
                );
            }
        }
        let key_bytes = hex::decode(key_hex)?;
        let signing_key = SigningKey::from_slice(&key_bytes)?;
        let address = key_address(&signing_key);
        if parsed.iter().any(|(existing, _)| *existing == address) {
            return Err("duplicate Safe checkpoint owner key".into());
        }
        parsed.push((address, signing_key));
    }
    if parsed.len() < 2 {
        return Err("Safe checkpoint signing requires at least two owner keys".into());
    }
    parsed.sort_by_key(|(a, _)| *a);
    Ok(parsed.into_iter().map(|(_, key)| key).collect())
}

/// Build a Safe EIP-1271 signature blob: ECDSA signatures over the Safe message hash, sorted by
/// owner address ascending and concatenated as 65-byte `r || s || v` entries. Safe's
/// `checkNSignatures` evaluates the first `threshold` entries in strict ascending owner order.
pub fn sign_checkpoint_safe(
    signer: &SafeCheckpointSigner,
    chain_id: u64,
    checkpoint_digest: &[u8; 32],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let message_hash = safe_message_hash(chain_id, &signer.address, checkpoint_digest);
    let mut out = Vec::with_capacity(signer.owner_keys.len() * 65);
    for key in &signer.owner_keys {
        let sig = sign_checkpoint(key, &message_hash)?;
        out.extend_from_slice(&sig);
    }
    Ok(out)
}

/// Load the optional Safe checkpoint signer configuration from the environment.
/// `BAALS_CHECKPOINT_SAFE_ADDRESS` + `BAALS_CHECKPOINT_SAFE_OWNER_KEYS` are mutually exclusive
/// with the single-EOA `BAALS_CHECKPOINT_PRIVATE_KEY` mode.
pub fn checkpoint_safe_signer_from_env(
) -> Result<Option<SafeCheckpointSigner>, Box<dyn std::error::Error>> {
    let address_raw = match std::env::var(CHECKPOINT_SAFE_ADDRESS_ENV) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return Ok(None),
    };
    if std::env::var(CHECKPOINT_PRIVATE_KEY_ENV).ok().map(|v| !v.trim().is_empty()).unwrap_or(false)
    {
        return Err(
            "BAALS_CHECKPOINT_SAFE_ADDRESS cannot be combined with BAALS_CHECKPOINT_PRIVATE_KEY"
                .into(),
        );
    }
    let keys_raw = std::env::var(CHECKPOINT_SAFE_OWNER_KEYS_ENV)
        .map_err(|_| format!("{CHECKPOINT_SAFE_OWNER_KEYS_ENV} is not set"))?;
    let submitter = std::env::var("BAALS_EVM_PRIVATE_KEY").ok();
    let owner_keys = parse_safe_owner_keys(&keys_raw, submitter.as_deref())?;
    Ok(Some(SafeCheckpointSigner {
        address: parse_address_hex(&address_raw)?,
        owner_keys,
    }))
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
    /// Signature hex (`0x`-prefixed): 65-byte `r || s || v` for an EOA signer, or a Safe
    /// EIP-1271 blob (concatenated owner signatures) when the checkpoint signer is a contract.
    pub signature: String,
    /// Signer EVM address (checksum-agnostic lowercase hex, `0x`-prefixed).
    pub signer: String,
    /// EIP-712 checkpoint digest that was signed (before any SafeMessage wrapper).
    pub digest: String,
}

/// Env var holding the checkpoint signer key. Must be separate from the claim submitter key.
pub const CHECKPOINT_PRIVATE_KEY_ENV: &str = "BAALS_CHECKPOINT_PRIVATE_KEY";
/// Env var holding a contract (Safe) checkpoint signer address; EIP-1271 mode.
pub const CHECKPOINT_SAFE_ADDRESS_ENV: &str = "BAALS_CHECKPOINT_SAFE_ADDRESS";
/// Env var holding comma/whitespace-separated Safe owner private keys (at least two).
pub const CHECKPOINT_SAFE_OWNER_KEYS_ENV: &str = "BAALS_CHECKPOINT_SAFE_OWNER_KEYS";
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
    format!("0x{}", hex::encode(key_address(signing_key)))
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

    #[test]
    fn safe_message_hash_matches_safe_fallback_handler_vector() {
        let safe = parse_address_hex("0x953d9Bbb499b1c63e8582c54fdF43286fB96D216").unwrap();
        let digest = [0xabu8; 32];
        let hash = safe_message_hash(421_614, &safe, &digest);
        assert_eq!(
            hex::encode(hash),
            "53a9c9a1dd831b104d0e798e68d32d348abde541097c9e5a42a574668e1e1c1f"
        );
    }

    #[test]
    fn safe_signatures_are_sorted_by_owner_and_recover() {
        let k1 = format!("0x{}", "11".repeat(32));
        let k2 = format!("0x{}", "22".repeat(32));
        let k3 = format!("0x{}", "33".repeat(32));
        let keys = parse_safe_owner_keys(&format!("{k1}, {k2} {k3}"), None).unwrap();
        assert_eq!(keys.len(), 3);
        let addresses: Vec<[u8; 20]> = keys.iter().map(key_address).collect();
        assert!(
            addresses.windows(2).all(|w| w[0] < w[1]),
            "owner keys must be sorted by address"
        );

        let safe = SafeCheckpointSigner {
            address: parse_address_hex("0x953d9Bbb499b1c63e8582c54fdF43286fB96D216").unwrap(),
            owner_keys: keys,
        };
        let digest = [0xcd; 32];
        let blob = sign_checkpoint_safe(&safe, 421_614, &digest).unwrap();
        assert_eq!(blob.len(), 3 * 65);
        let safe_hash = safe_message_hash(421_614, &safe.address, &digest);
        for (i, addr) in addresses.iter().enumerate() {
            let sig = &blob[i * 65..(i + 1) * 65];
            let recovered = recover_checkpoint_signer(&safe_hash, sig).unwrap();
            assert_eq!(&recovered, addr);
        }
    }

    #[test]
    fn safe_owner_key_parser_rejects_submitter_duplicates_and_short_lists() {
        let k1 = format!("0x{}", "11".repeat(32));
        let k2 = format!("0x{}", "22".repeat(32));
        assert!(parse_safe_owner_keys(&k1, None).is_err());
        assert!(parse_safe_owner_keys(&format!("{k1},{k1}"), None).is_err());
        assert!(parse_safe_owner_keys(&format!("{k1},{k2}"), Some(&k1)).is_err());
        assert!(parse_safe_owner_keys(
            &format!("{k1},{k2}"),
            Some(&format!("0x{}", "33".repeat(32)))
        )
        .is_ok());
        assert!(parse_address_hex("0x1234").is_err());
    }
}
