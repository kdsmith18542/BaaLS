//! Pure, deterministic functions behind the ChronoNode and JSON contract host
//! functions (`baals_chrono_verify_proof`, `baals_chrono_verify_range`,
//! `baals_json_query`).
//!
//! Contracts cannot fetch ChronoNode data during consensus: the caller passes
//! ChronoNode proofs in as call arguments and the contract verifies them here.
//! Verification on-chain always requires a checkpoint signature from a signer
//! key the contract pins, so a caller cannot forge a self-consistent proof.
//! Results depend only on the inputs, so every node computes the same answer.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const BLOCK_LEAF_TAG: &[u8] = b"chrononode:v1:block";
/// Most heights one `baals_chrono_verify_range` call may cover.
pub const MAX_RANGE_BLOCKS: u64 = 1000;

/// `chrononode-proof-v1` block proof (`chrononode_core::proof::ProofJson`).
#[derive(Debug, Clone, Deserialize)]
pub struct ChronoBlockProof {
    pub version: String,
    pub chain_id: String,
    pub height: u64,
    pub block_hash: String,
    pub storage_backend: String,
    pub storage_pointer: String,
    pub checkpoint: ChronoProofCheckpoint,
    pub proof: Vec<ChronoProofSibling>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChronoProofCheckpoint {
    pub root: String,
    #[serde(default)]
    pub signer_pubkey: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChronoProofSibling {
    pub position: String,
    pub hash: String,
}

/// Parses a proof object, accepting a one-key `{"proof": {...}}` envelope.
fn proof_from_value(value: serde_json::Value) -> Option<ChronoBlockProof> {
    let object = value.as_object()?;
    let value =
        if object.len() == 1 { object.get("proof").cloned().unwrap_or(value) } else { value };
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

/// A proof given as a JSON object or as a JSON string holding one.
fn proof_from_any(value: serde_json::Value) -> Option<ChronoBlockProof> {
    match value {
        serde_json::Value::String(text) => proof_from_value(serde_json::from_str(&text).ok()?),
        other => proof_from_value(other),
    }
}

impl ChronoBlockProof {
    fn leaf_hash(&self) -> Option<[u8; 32]> {
        let block_hash = hex::decode(&self.block_hash).ok()?;
        let chain_len = u16::try_from(self.chain_id.len()).ok()?;
        let backend_len = u16::try_from(self.storage_backend.len()).ok()?;
        let pointer_len = u16::try_from(self.storage_pointer.len()).ok()?;
        let tag_len = u16::try_from(BLOCK_LEAF_TAG.len()).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(tag_len.to_be_bytes());
        hasher.update(BLOCK_LEAF_TAG);
        hasher.update(chain_len.to_be_bytes());
        hasher.update(self.chain_id.as_bytes());
        hasher.update(self.height.to_be_bytes());
        hasher.update(&block_hash);
        hasher.update(backend_len.to_be_bytes());
        hasher.update(self.storage_backend.as_bytes());
        hasher.update(pointer_len.to_be_bytes());
        hasher.update(self.storage_pointer.as_bytes());
        Some(hasher.finalize().into())
    }

    /// Leaf hash, Merkle path to the checkpoint root, and a checkpoint
    /// signature over the root by exactly `signer`.
    pub fn verify_signed_by(&self, signer: &[u8; 32]) -> bool {
        if self.version != "chrononode-proof-v1" {
            return false;
        }
        let Some(mut current) = self.leaf_hash() else {
            return false;
        };
        let Some(root) = decode32(&self.checkpoint.root) else {
            return false;
        };
        for sibling in &self.proof {
            let Some(hash) = decode32(&sibling.hash) else {
                return false;
            };
            let mut hasher = Sha256::new();
            match sibling.position.as_str() {
                "left" => {
                    hasher.update(hash);
                    hasher.update(current);
                }
                "right" => {
                    hasher.update(current);
                    hasher.update(hash);
                }
                _ => return false,
            }
            current = hasher.finalize().into();
        }
        if current != root {
            return false;
        }
        let (Some(pubkey), Some(signature)) =
            (self.checkpoint.signer_pubkey.as_deref(), self.checkpoint.signature.as_deref())
        else {
            return false;
        };
        if decode32(pubkey) != Some(*signer) {
            return false;
        }
        let Ok(signature) = hex::decode(signature) else {
            return false;
        };
        let Ok(signature) = Signature::from_slice(&signature) else {
            return false;
        };
        let Ok(key) = VerifyingKey::from_bytes(signer) else {
            return false;
        };
        key.verify(&root, &signature).is_ok()
    }
}

fn decode32(text: &str) -> Option<[u8; 32]> {
    hex::decode(text).ok()?.as_slice().try_into().ok()
}

/// `data` names the proof's block: its raw hash bytes, or that hash as ASCII
/// hex (surrounding whitespace and a `0x` prefix allowed).
fn data_matches_block_hash(proof: &ChronoBlockProof, data: &[u8]) -> bool {
    let Ok(expected) = hex::decode(&proof.block_hash) else {
        return false;
    };
    if data == expected.as_slice() {
        return true;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let text = text.trim();
    let text = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    hex::decode(text).map(|bytes| bytes == expected).unwrap_or(false)
}

/// `baals_chrono_verify_proof`: the proof JSON is valid, signed by `signer`,
/// and `data` names its block.
pub fn verify_block_proof(proof_json: &[u8], data: &[u8], signer: &[u8; 32]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(proof_json) else {
        return false;
    };
    match proof_from_any(value) {
        Some(proof) => proof.verify_signed_by(signer) && data_matches_block_hash(&proof, data),
        None => false,
    }
}

/// `baals_chrono_verify_range`: `proofs_json` (an array, or one proof) holds
/// exactly one valid proof signed by `signer` for every height of
/// `from..=to` on `chain_id`, at most `MAX_RANGE_BLOCKS` heights.
pub fn verify_range(
    proofs_json: &[u8],
    chain_id: &str,
    from: u64,
    to: u64,
    signer: &[u8; 32],
) -> bool {
    if to < from || to - from + 1 > MAX_RANGE_BLOCKS {
        return false;
    }
    let span = to - from + 1;
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(proofs_json) else {
        return false;
    };
    let items = match value {
        serde_json::Value::Array(items) => items,
        other => vec![other],
    };
    if items.len() as u64 != span {
        return false;
    }
    let mut heights = std::collections::BTreeSet::new();
    for item in items {
        let Some(proof) = proof_from_any(item) else {
            return false;
        };
        if !proof.verify_signed_by(signer)
            || proof.chain_id != chain_id
            || proof.height < from
            || proof.height > to
            || !heights.insert(proof.height)
        {
            return false;
        }
    }
    heights.len() as u64 == span
}

/// Operations of `baals_json_query`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonOp {
    /// First event whose `event_type` (or `type`) equals the argument, from
    /// an events array or an object's `events` array; output: compact JSON.
    FindEvent = 0,
    /// Transactions whose `sender` (or `from`) equals the argument as
    /// lower-case hex without `0x`; output: compact JSON array.
    TxBySender = 1,
    /// Same, by `recipient` (or `to`).
    TxByRecipient = 2,
    /// Top-level string field named by the argument; output: its UTF-8 bytes.
    StringField = 3,
    /// Top-level unsigned integer field (fits u64); output: 8 bytes LE.
    U64Field = 4,
}

impl JsonOp {
    pub fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::FindEvent,
            1 => Self::TxBySender,
            2 => Self::TxByRecipient,
            3 => Self::StringField,
            4 => Self::U64Field,
            _ => return None,
        })
    }
}

fn normalize_hex_address(value: &str) -> String {
    let value = value.trim();
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value)
        .to_ascii_lowercase()
}

fn list_field(value: &serde_json::Value, field: &str) -> Option<Vec<serde_json::Value>> {
    match value {
        serde_json::Value::Array(items) => Some(items.clone()),
        serde_json::Value::Object(object) => object.get(field)?.as_array().cloned(),
        _ => None,
    }
}

/// `baals_json_query`; `None` when the input is not JSON of the expected
/// shape or nothing matches.
pub fn json_query(json: &[u8], op: JsonOp, arg: &[u8]) -> Option<Vec<u8>> {
    let value: serde_json::Value = serde_json::from_slice(json).ok()?;
    let arg = std::str::from_utf8(arg).ok()?;
    match op {
        JsonOp::FindEvent => {
            let event = list_field(&value, "events")?.into_iter().find(|event| {
                event.get("event_type").or_else(|| event.get("type")).and_then(|v| v.as_str())
                    == Some(arg)
            })?;
            serde_json::to_vec(&event).ok()
        }
        JsonOp::TxBySender | JsonOp::TxByRecipient => {
            let (primary, alias) =
                if op == JsonOp::TxBySender { ("sender", "from") } else { ("recipient", "to") };
            let wanted = normalize_hex_address(arg);
            let matched: Vec<serde_json::Value> = list_field(&value, "transactions")?
                .into_iter()
                .filter(|tx| {
                    tx.get(primary)
                        .or_else(|| tx.get(alias))
                        .and_then(|v| v.as_str())
                        .map(normalize_hex_address)
                        .as_deref()
                        == Some(wanted.as_str())
                })
                .collect();
            serde_json::to_vec(&matched).ok()
        }
        JsonOp::StringField => Some(value.as_object()?.get(arg)?.as_str()?.as_bytes().to_vec()),
        JsonOp::U64Field => Some(value.as_object()?.get(arg)?.as_u64()?.to_le_bytes().to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// A one-leaf proof (the leaf is the root) signed by `key`.
    fn signed_proof(key: &SigningKey, chain: &str, height: u64, block_hash: [u8; 32]) -> String {
        let mut proof = serde_json::json!({
            "version": "chrononode-proof-v1",
            "chain_id": chain,
            "height": height,
            "block_hash": hex::encode(block_hash),
            "storage_backend": "fs",
            "storage_pointer": format!("blocks/{height}"),
            "checkpoint": {"checkpoint_id": "c1", "start_height": 0, "end_height": 10,
                           "root": ""},
            "proof": [],
        });
        let parsed: ChronoBlockProof = serde_json::from_value(proof.clone()).unwrap();
        let root = parsed.leaf_hash().unwrap();
        proof["checkpoint"]["root"] = hex::encode(root).into();
        proof["checkpoint"]["signer_pubkey"] = hex::encode(key.verifying_key().to_bytes()).into();
        proof["checkpoint"]["signature"] = hex::encode(key.sign(&root).to_bytes()).into();
        proof.to_string()
    }

    #[test]
    fn block_proofs_need_the_pinned_signer_and_matching_data() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let signer = key.verifying_key().to_bytes();
        let hash = [0xab; 32];
        let proof = signed_proof(&key, "bitcoin", 5, hash);
        assert!(verify_block_proof(proof.as_bytes(), &hash, &signer));
        assert!(verify_block_proof(proof.as_bytes(), hex::encode(hash).as_bytes(), &signer));
        let prefixed = format!(" 0x{} ", hex::encode(hash));
        assert!(verify_block_proof(proof.as_bytes(), prefixed.as_bytes(), &signer));
        let enveloped = format!(r#"{{"proof":{proof}}}"#);
        assert!(verify_block_proof(enveloped.as_bytes(), &hash, &signer));

        assert!(!verify_block_proof(proof.as_bytes(), &[0xcd; 32], &signer), "wrong block");
        let other = SigningKey::from_bytes(&[2u8; 32]).verifying_key().to_bytes();
        assert!(!verify_block_proof(proof.as_bytes(), &hash, &other), "wrong signer");
        let forged = signed_proof(&SigningKey::from_bytes(&[2u8; 32]), "bitcoin", 5, hash);
        assert!(!verify_block_proof(forged.as_bytes(), &hash, &signer), "self-signed forgery");

        let mut unsigned: serde_json::Value = serde_json::from_str(&proof).unwrap();
        unsigned["checkpoint"]["signature"] = serde_json::Value::Null;
        unsigned["checkpoint"]["signer_pubkey"] = serde_json::Value::Null;
        assert!(!verify_block_proof(unsigned.to_string().as_bytes(), &hash, &signer));
        assert!(!verify_block_proof(b"not json", &hash, &signer));
    }

    #[test]
    fn ranges_need_every_height_exactly_once() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let signer = key.verifying_key().to_bytes();
        let proofs: Vec<serde_json::Value> = (10..=12)
            .map(|h| serde_json::from_str(&signed_proof(&key, "doge", h, [h as u8; 32])).unwrap())
            .collect();
        let all = serde_json::to_vec(&proofs).unwrap();
        assert!(verify_range(&all, "doge", 10, 12, &signer));
        assert!(!verify_range(&all, "doge", 10, 13, &signer), "missing height");
        assert!(!verify_range(&all, "bitcoin", 10, 12, &signer), "wrong chain");
        let dup = serde_json::to_vec(&[&proofs[0], &proofs[0], &proofs[2]]).unwrap();
        assert!(!verify_range(&dup, "doge", 10, 12, &signer), "duplicate height");
        assert!(!verify_range(&all, "doge", 12, 10, &signer));
        assert!(!verify_range(&all, "doge", 0, MAX_RANGE_BLOCKS, &signer));
    }

    #[test]
    fn json_queries_filter_and_read_fields() {
        let block = br#"{"events":[{"type":"Mint","n":1},{"event_type":"Burn","n":2}],
            "transactions":[{"from":"0xAB","to":"cd"},{"sender":"ab","recipient":"ef"}]}"#;
        assert_eq!(
            json_query(block, JsonOp::FindEvent, b"Burn").unwrap(),
            br#"{"event_type":"Burn","n":2}"#.to_vec()
        );
        assert_eq!(json_query(block, JsonOp::FindEvent, b"Swap"), None);
        let by_sender: serde_json::Value =
            serde_json::from_slice(&json_query(block, JsonOp::TxBySender, b"0xab").unwrap())
                .unwrap();
        assert_eq!(by_sender.as_array().unwrap().len(), 2);
        let by_recipient: serde_json::Value =
            serde_json::from_slice(&json_query(block, JsonOp::TxByRecipient, b"EF").unwrap())
                .unwrap();
        assert_eq!(by_recipient, serde_json::json!([{"sender":"ab","recipient":"ef"}]));

        let proof = br#"{"chain_id":"bitcoin","dormant_since_block":42,"neg":-1}"#;
        assert_eq!(json_query(proof, JsonOp::StringField, b"chain_id").unwrap(), b"bitcoin");
        assert_eq!(
            json_query(proof, JsonOp::U64Field, b"dormant_since_block").unwrap(),
            42u64.to_le_bytes()
        );
        assert_eq!(json_query(proof, JsonOp::U64Field, b"chain_id"), None, "typed");
        assert_eq!(json_query(proof, JsonOp::U64Field, b"neg"), None);
        assert_eq!(json_query(b"[1]", JsonOp::StringField, b"x"), None);
        assert_eq!(JsonOp::from_code(9), None);
    }
}
