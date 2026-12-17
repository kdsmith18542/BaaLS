//! Contracts calling the ChronoNode proof and JSON host functions.

use baals::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn wat_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

/// Runs `wat`'s `main` read-only and returns its output bytes.
fn run(wat: &str) -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let storage = SledStorage::new(dir.path()).unwrap();
    let engine = BaaLSContractEngine::new(storage.clone()).unwrap();
    let id = ContractId::from_bytes(&[0x42; 32]);
    storage.put_contract_code(&id, &wat::parse_str(wat).unwrap()).unwrap();
    engine.query_contract(&id, "main", &[], &storage, 1, 1).unwrap()
}

/// A one-leaf `chrononode-proof-v1` (leaf = root) signed by `key`.
fn signed_proof(key: &SigningKey, block_hash: [u8; 32]) -> String {
    let (chain, height, backend, pointer) = ("bitcoin", 7u64, "fs", "blocks/7");
    let tag = b"chrononode:v1:block";
    let mut h = Sha256::new();
    h.update((tag.len() as u16).to_be_bytes());
    h.update(tag);
    h.update((chain.len() as u16).to_be_bytes());
    h.update(chain);
    h.update(height.to_be_bytes());
    h.update(block_hash);
    h.update((backend.len() as u16).to_be_bytes());
    h.update(backend);
    h.update((pointer.len() as u16).to_be_bytes());
    h.update(pointer);
    let root: [u8; 32] = h.finalize().into();
    serde_json::json!({
        "version": "chrononode-proof-v1", "chain_id": chain, "height": height,
        "block_hash": hex::encode(block_hash), "storage_backend": backend,
        "storage_pointer": pointer, "proof": [],
        "checkpoint": {"checkpoint_id": "c", "start_height": 0, "end_height": 9,
            "root": hex::encode(root),
            "signer_pubkey": hex::encode(key.verifying_key().to_bytes()),
            "signature": hex::encode(key.sign(&root).to_bytes())},
    })
    .to_string()
}

#[test]
fn a_contract_verifies_a_signed_chrononode_proof() {
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let hash = [0x9a; 32];
    let proof = signed_proof(&key, hash);
    let verify = |signer: [u8; 32], data: &[u8]| {
        let wat = format!(
            r#"(module
  (import "env" "baals_chrono_verify_proof"
    (func $verify (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (data (i32.const 4096) "{proof}")
  (data (i32.const 1024) "{data}")
  (data (i32.const 2048) "{signer}")
  (func (export "main") (param i32 i32) (result i32)
    (i32.store8 (i32.const 0)
      (call $verify (i32.const 4096) (i32.const {proof_len})
                    (i32.const 1024) (i32.const {data_len}) (i32.const 2048)))
    (i32.const 1)))"#,
            proof = wat_bytes(proof.as_bytes()),
            proof_len = proof.len(),
            data = wat_bytes(data),
            data_len = data.len(),
            signer = wat_bytes(&signer),
        );
        run(&wat)[0]
    };
    let signer = key.verifying_key().to_bytes();
    assert_eq!(verify(signer, &hash), 1);
    assert_eq!(verify(signer, hex::encode(hash).as_bytes()), 1);
    assert_eq!(verify(signer, &[0u8; 32]), 0, "another block");
    let stranger = SigningKey::from_bytes(&[6u8; 32]).verifying_key().to_bytes();
    assert_eq!(verify(stranger, &hash), 0, "unpinned signer");
}

#[test]
fn a_contract_reads_json_fields() {
    let doc = br#"{"chain_id":"bitcoin","dormant_since_block":123456}"#;
    let query = |op: i32, arg: &str, cap: i32| {
        let wat = format!(
            r#"(module
  (import "env" "baals_json_query"
    (func $q (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 4096) "{doc}")
  (data (i32.const 2048) "{arg}")
  (func (export "main") (param i32 i32) (result i32)
    (local $n i32)
    (local.set $n (call $q (i32.const 4096) (i32.const {doc_len}) (i32.const {op})
                           (i32.const 2048) (i32.const {arg_len}) (i32.const 8) (i32.const {cap})))
    (i32.store (i32.const 0) (local.get $n))
    (if (result i32) (i32.gt_s (local.get $n) (i32.const 0))
      (then (i32.add (i32.const 8) (local.get $n)))
      (else (i32.const 4)))))"#,
            doc = wat_bytes(doc),
            doc_len = doc.len(),
            arg = wat_bytes(arg.as_bytes()),
            arg_len = arg.len(),
        );
        let out = run(&wat);
        let n = i32::from_le_bytes(out[..4].try_into().unwrap());
        (n, out.get(8..).map(<[u8]>::to_vec).unwrap_or_default())
    };
    assert_eq!(query(3, "chain_id", 64), (7, b"bitcoin".to_vec()));
    assert_eq!(query(4, "dormant_since_block", 64), (8, 123456u64.to_le_bytes().to_vec()));
    assert_eq!(query(4, "chain_id", 64).0, -1, "typed read");
    assert_eq!(query(3, "chain_id", 3).0, -2, "buffer too small");
    assert_eq!(query(42, "chain_id", 64).0, -1, "unknown op");
}
