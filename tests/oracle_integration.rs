//! Phase K — Oracle Integration Tests
//!
//! Test dormancy proof submission, attestation signing, storage, and retrieval.

#[cfg(test)]
mod phase_k_oracle_tests {
    use baals::config::OracleConfig;
    use baals::evm_submitter::EVMSubmitter;
    use baals::oracle::{
        attestation_storage_key, chain_index_key, chains_storage_key, oracle_namespace_id,
        sign_attestation, DormancyProof, OracleAttestation,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    /// Test that a DormancyProof can be verified with a valid signature.
    #[test]
    fn test_dormancy_proof_signature_verification() {
        // Generate a test signing key
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let vk = sk.verifying_key();

        // Create a dormancy proof
        let mut proof = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z7agoat7qcUeF".to_string(),
            dormant_since_block: 700000,
            current_block: 850000,
            threshold_blocks: 100000,
            signer_pubkey: Some(hex::encode(vk.to_bytes())),
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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

        // Sign it
        let canonical_msg = proof.canonical_message();
        let sig = sk.sign(&canonical_msg);
        proof.signature = Some(hex::encode(sig.to_bytes()));

        // Verify signature
        assert!(proof.verify_chrononode_signature().is_ok());

        // Tamper and verify it fails
        proof.chain_id = "ethereum".to_string();
        assert!(proof.verify_chrononode_signature().is_err());
    }

    #[test]
    fn test_operator_pubkey_allowlist_is_enforced() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = hex::encode(sk.verifying_key().to_bytes());
        let mut proof = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z7agoat7qcUeF".to_string(),
            dormant_since_block: 700000,
            current_block: 850000,
            threshold_blocks: 100000,
            signer_pubkey: Some(pk.clone()),
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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
        let sig = sk.sign(&proof.canonical_message());
        proof.signature = Some(hex::encode(sig.to_bytes()));

        assert!(proof.verify_chrononode_signature_with_allowlist(&[]).is_ok());
        assert!(proof
            .verify_chrononode_signature_with_allowlist(std::slice::from_ref(&pk))
            .is_ok());
        assert!(proof
            .verify_chrononode_signature_with_allowlist(&[format!("0x{}", pk.to_uppercase())])
            .is_ok());

        let other = SigningKey::from_bytes(&[8u8; 32]);
        let other_pk = hex::encode(other.verifying_key().to_bytes());
        assert!(proof.verify_chrononode_signature_with_allowlist(&[other_pk]).is_err());
        assert!(proof
            .verify_chrononode_signature_with_allowlist(&["not-a-key".to_string()])
            .is_err());
    }

    /// Test that DormancyProof with missing signature is rejected.
    #[test]
    fn test_dormancy_proof_missing_signature() {
        let proof = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z7agoat7qcUeF".to_string(),
            dormant_since_block: 700000,
            current_block: 850000,
            threshold_blocks: 100000,
            signer_pubkey: None,
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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

        assert!(proof.verify_chrononode_signature().is_err());
    }

    /// Test that OracleAttestation is created with correct BaaLS signature.
    #[test]
    fn test_oracle_attestation_signing() {
        let baals_sk = SigningKey::from_bytes(&[2u8; 32]);
        let chrononode_sk = SigningKey::from_bytes(&[3u8; 32]);
        let chrononode_vk = chrononode_sk.verifying_key();

        let mut proof = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z7agoat".to_string(),
            dormant_since_block: 700000,
            current_block: 850000,
            threshold_blocks: 100000,
            signer_pubkey: Some(hex::encode(chrononode_vk.to_bytes())),
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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

        let canonical_msg = proof.canonical_message();
        let chrononode_sig = chrononode_sk.sign(&canonical_msg);
        proof.signature = Some(hex::encode(chrononode_sig.to_bytes()));

        // Verify ChronoNode signature before BaaLS signs
        assert!(proof.verify_chrononode_signature().is_ok());

        let block_hash = [42u8; 32];
        let attestation = sign_attestation(proof.clone(), &baals_sk, 12345, block_hash);

        // Verify the attestation contains both signatures
        assert!(!attestation.baals_pubkey.is_empty());
        assert!(!attestation.baals_signature.is_empty());
        assert_eq!(attestation.attested_at_block, 12345);
        assert_eq!(attestation.baals_block_hash, hex::encode(block_hash));
        assert_eq!(attestation.proof.chain_id, "bitcoin");
    }

    /// Test storage key generation for attestations
    #[test]
    fn test_storage_key_generation() {
        let chain_id = "dogecoin";
        let address = "D6Z2Xp";

        let key = attestation_storage_key(chain_id, address);
        let key_str = String::from_utf8(key).unwrap();
        assert_eq!(key_str, "oracle:attest:dogecoin:D6Z2Xp");

        let index_key = chain_index_key(chain_id);
        let index_key_str = String::from_utf8(index_key).unwrap();
        assert_eq!(index_key_str, "oracle:index:dogecoin");

        let chains_key_str = String::from_utf8(chains_storage_key()).unwrap();
        assert_eq!(chains_key_str, "oracle:chains");
    }

    /// Test oracle namespace ID is deterministic
    #[test]
    fn test_oracle_namespace_id_deterministic() {
        let ns1 = oracle_namespace_id();
        let ns2 = oracle_namespace_id();
        assert_eq!(ns1, ns2);

        // Verify it's derived from SHA256
        let mut h = Sha256::new();
        h.update(b"baals:oracle:v1");
        let expected_hash = h.finalize();
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&expected_hash);
        assert_eq!(ns1, expected);
    }

    /// Test EVM submitter creation and configuration
    #[test]
    fn test_evm_submitter_init() {
        let config = OracleConfig {
            enabled: true,
            evm_rpc: "https://arb-sepolia.g.alchemy.com/v2/demo".to_string(),
            reward_distributor: "0xabcd1234567890abcd1234567890abcd12345678".to_string(),
            legacy_claim_registry: "0xa7FacCdA878b7C25e445f239d44411E33dDf2D3F".to_string(),
            amoy_rpc: "https://rpc-amoy.polygon.technology/".to_string(),
            evm_private_key_env: "BAALS_EVM_PRIVATE_KEY".to_string(),
            evm_chain_id: 421614,
            oracle_signer_pubkeys: Vec::new(),
        };

        // EVMSubmitter::new reads key from the env var; without it set, returns None
        let submitter = EVMSubmitter::new(config.clone());
        assert!(submitter.is_none(), "expected None when env var is not set");

        // Verify config is accessible (this is a basic sanity check)
        assert!(config.enabled);
        assert_eq!(config.evm_chain_id, 421614);
    }

    /// Test dormancy proof with various chain IDs
    #[test]
    fn test_dormancy_proof_multiple_chains() {
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let vk = sk.verifying_key();

        let chains = vec!["bitcoin", "dogecoin", "ethereum", "monero"];

        for chain in chains {
            let mut proof = DormancyProof {
                version: "chrononode:dormancy:v1".to_string(),
                chain_id: chain.to_string(),
                address: format!("addr_{}", chain),
                dormant_since_block: 700000,
                current_block: 850000,
                threshold_blocks: 100000,
                signer_pubkey: Some(hex::encode(vk.to_bytes())),
                signature: None,
                evm_wallet: None,
                claim_type: 0,
                confidence_tier: 0,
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

            let canonical_msg = proof.canonical_message();
            let sig = sk.sign(&canonical_msg);
            proof.signature = Some(hex::encode(sig.to_bytes()));

            // Should verify successfully for each chain
            assert!(
                proof.verify_chrononode_signature().is_ok(),
                "Failed to verify proof for chain: {}",
                chain
            );
        }
    }

    /// Test canonical message format consistency
    #[test]
    fn test_canonical_message_format() {
        let proof = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z".to_string(),
            dormant_since_block: 100,
            current_block: 200,
            threshold_blocks: 50,
            signer_pubkey: None,
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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

        let canonical = proof.canonical_message();

        // Verify format contains all components
        let canonical_str = String::from_utf8_lossy(&canonical);
        assert!(canonical_str.contains("chrononode:dormancy:v1"));
        assert!(canonical_str.contains("bitcoin"));
        assert!(canonical_str.contains("1A1z"));
    }

    /// Test that two identical proofs produce the same canonical message
    #[test]
    fn test_canonical_message_deterministic() {
        let proof1 = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z".to_string(),
            dormant_since_block: 100,
            current_block: 200,
            threshold_blocks: 50,
            signer_pubkey: None,
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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

        let proof2 = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z".to_string(),
            dormant_since_block: 100,
            current_block: 200,
            threshold_blocks: 50,
            signer_pubkey: None,
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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

        let msg1 = proof1.canonical_message();
        let msg2 = proof2.canonical_message();
        assert_eq!(msg1, msg2);
    }

    /// Test attestation serialization/deserialization
    #[test]
    fn test_attestation_serialization() {
        let baals_sk = SigningKey::from_bytes(&[2u8; 32]);
        let chrononode_sk = SigningKey::from_bytes(&[3u8; 32]);
        let chrononode_vk = chrononode_sk.verifying_key();

        let mut proof = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z7agoat".to_string(),
            dormant_since_block: 700000,
            current_block: 850000,
            threshold_blocks: 100000,
            signer_pubkey: Some(hex::encode(chrononode_vk.to_bytes())),
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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

        let canonical_msg = proof.canonical_message();
        let chrononode_sig = chrononode_sk.sign(&canonical_msg);
        proof.signature = Some(hex::encode(chrononode_sig.to_bytes()));

        let block_hash = [42u8; 32];
        let attestation = sign_attestation(proof, &baals_sk, 12345, block_hash);

        // Serialize
        let json = serde_json::to_string(&attestation).unwrap();
        assert!(!json.is_empty());

        // Deserialize
        let deserialized: OracleAttestation = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.attested_at_block, attestation.attested_at_block);
        assert_eq!(deserialized.baals_pubkey, attestation.baals_pubkey);
    }

    /// Test the BaaLS WASM Oracle Contract signature validation (Phase K.1)
    #[test]
    fn test_wasm_oracle_contract_signature_verification() {
        use baals::consensus::PoAConsensus;
        use baals::contracts::BaaLSContractEngine;
        use baals::runtime::Runtime;
        use baals::storage::SledStorage;
        use baals::sync::NoopSync;
        use baals::types::{
            Account, Address, PublicKey, Transaction, TransactionPayload, TransactionSignature,
        };
        use std::fs;
        use std::time::SystemTime;
        use tempfile::TempDir;

        // 1. Setup BaaLS runtime
        let temp_dir = TempDir::new().unwrap();
        let data_dir = temp_dir.path().to_path_buf();
        let storage = SledStorage::new(&data_dir).unwrap();
        let consensus_signing_key =
            Runtime::<SledStorage, PoAConsensus, NoopSync>::generate_signing_key().unwrap();
        let test_key = PublicKey::from(consensus_signing_key.verifying_key());
        let contract_engine = BaaLSContractEngine::new(storage.clone()).unwrap();
        let consensus = PoAConsensus::new(test_key, 1000).with_signing_key(consensus_signing_key);
        let runtime = Runtime::with_mempool_limit(
            storage.clone(),
            consensus,
            contract_engine,
            NoopSync,
            1000,
        )
        .unwrap();
        runtime.start().unwrap();

        let deployer_key =
            Runtime::<SledStorage, PoAConsensus, NoopSync>::generate_signing_key().unwrap();
        let deployer = PublicKey::from(deployer_key.verifying_key());
        runtime.create_account(&deployer, Account::Wallet { balance: 1000000, nonce: 0 }).unwrap();

        // 2. Read and deploy compiled WASM contract
        let wasm_path =
            "contracts/oracle-wasm/target/wasm32-unknown-unknown/release/baals_oracle_wasm.wasm";
        let wasm_bytes =
            fs::read(wasm_path).expect("Failed to read compiled baals_oracle_wasm.wasm.");
        let contract_id = runtime.deploy_contract(&deployer, &wasm_bytes, None, 1_000_000).unwrap();

        // 3. Create keypairs for ChronoNode and BaaLS Node
        let chrononode_sk = SigningKey::from_bytes(&[10u8; 32]);
        let chrononode_vk = chrononode_sk.verifying_key();
        let baals_sk = SigningKey::from_bytes(&[20u8; 32]);
        let _baals_vk = baals_sk.verifying_key();

        // 4. Create and sign valid dormancy proof (ChronoNode signature)
        let mut proof = DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin".to_string(),
            address: "1A1z7agoat7qcUeF".to_string(),
            dormant_since_block: 700000,
            current_block: 850000,
            threshold_blocks: 100000,
            signer_pubkey: Some(hex::encode(chrononode_vk.to_bytes())),
            signature: None,
            evm_wallet: None,
            claim_type: 0,
            confidence_tier: 0,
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
        let canonical_msg = proof.canonical_message();
        let chrononode_sig = chrononode_sk.sign(&canonical_msg);
        proof.signature = Some(hex::encode(chrononode_sig.to_bytes()));

        // 5. Create and counter-sign valid attestation (BaaLS signature)
        let block_hash = [99u8; 32];
        let attestation = sign_attestation(proof.clone(), &baals_sk, 123, block_hash);

        // 6. Test recording a VALID attestation JSON via a Transaction
        #[derive(serde::Serialize, serde::Deserialize)]
        struct RecordInput {
            chain_id: String,
            address: String,
            attestation_json: String,
        }
        let input_valid = RecordInput {
            chain_id: attestation.proof.chain_id.clone(),
            address: attestation.proof.address.clone(),
            attestation_json: serde_json::to_string(&attestation).unwrap(),
        };
        let input_valid_bytes = serde_json::to_vec(&input_valid).unwrap();

        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        let mut record_tx = Transaction {
            hash: [0u8; 32],
            sender: deployer,
            recipient: Address::Contract(contract_id.clone()),
            payload: TransactionPayload::ContractCall {
                method: "record".to_string(),
                args: vec![input_valid_bytes],
                value: None,
            },
            nonce: 1,
            timestamp: now,
            signature: TransactionSignature::from_bytes(&[0u8; 64]).unwrap(),
            gas_limit: 1_000_000,
            gas_price: 1,
            priority: 0,
            metadata: None,
            chain_id: 1,
        };
        record_tx.hash = record_tx.calculate_hash().unwrap();
        record_tx.sign(&deployer_key).unwrap();

        runtime.submit_transaction(record_tx).unwrap();

        let tokio_rt = tokio::runtime::Runtime::new().unwrap();
        tokio_rt.block_on(runtime.produce_block()).unwrap();

        // 7. Verify we can query the recorded attestation
        #[derive(serde::Serialize, serde::Deserialize)]
        struct QueryInput {
            chain_id: String,
            address: String,
        }
        let query_input = QueryInput {
            chain_id: attestation.proof.chain_id.clone(),
            address: attestation.proof.address.clone(),
        };
        let query_bytes = serde_json::to_vec(&query_input).unwrap();
        let query_res = runtime
            .call_contract(&deployer, &contract_id, "query", &[query_bytes], None, 1_000_000)
            .unwrap();
        let query_attestation: OracleAttestation = serde_json::from_slice(&query_res).unwrap();
        assert_eq!(query_attestation.attestation_id, attestation.attestation_id);

        // 8. Test recording with an INVALID BaaLS signature (tampered signature string)
        let mut attestation_bad_baals = attestation.clone();
        attestation_bad_baals.baals_signature = hex::encode([0u8; 64]);
        let input_bad_baals = RecordInput {
            chain_id: attestation.proof.chain_id.clone(),
            address: attestation.proof.address.clone(),
            attestation_json: serde_json::to_string(&attestation_bad_baals).unwrap(),
        };
        let input_bad_baals_bytes = serde_json::to_vec(&input_bad_baals).unwrap();
        let call_res_bad_baals = runtime
            .call_contract(
                &deployer,
                &contract_id,
                "record",
                &[input_bad_baals_bytes],
                None,
                1_000_000,
            )
            .unwrap();
        assert!(call_res_bad_baals.is_empty(), "recording with bad BaaLS signature must fail");

        // 9. Test recording with an INVALID ChronoNode signature (tampered signature string)
        let mut attestation_bad_chrono = attestation.clone();
        attestation_bad_chrono.proof.signature = Some(hex::encode([0u8; 64]));
        let input_bad_chrono = RecordInput {
            chain_id: attestation.proof.chain_id.clone(),
            address: attestation.proof.address.clone(),
            attestation_json: serde_json::to_string(&attestation_bad_chrono).unwrap(),
        };
        let input_bad_chrono_bytes = serde_json::to_vec(&input_bad_chrono).unwrap();
        let call_res_bad_chrono = runtime
            .call_contract(
                &deployer,
                &contract_id,
                "record",
                &[input_bad_chrono_bytes],
                None,
                1_000_000,
            )
            .unwrap();
        assert!(
            call_res_bad_chrono.is_empty(),
            "recording with bad ChronoNode signature must fail"
        );
    }
}
