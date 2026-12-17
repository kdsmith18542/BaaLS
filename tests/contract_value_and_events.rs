//! Native value moved by contract calls, and the contract events a block
//! records for broadcast.

use baals::*;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::TempDir;

type TestLedger = Ledger<SledStorage, BaaLSContractEngine<SledStorage>>;

struct Chain {
    _dir: TempDir,
    storage: Arc<SledStorage>,
    ledger: TestLedger,
    key: ed25519_dalek::SigningKey,
    sender: PublicKey,
    nonce: u64,
    height: u64,
}

impl Chain {
    fn new(balance: u64) -> Self {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(SledStorage::new(dir.path()).unwrap());
        let engine = Arc::new(BaaLSContractEngine::new((*storage).clone()).unwrap());
        let ledger = Ledger::new(Arc::clone(&storage), engine);
        ledger.initialize_chain().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let sender = PublicKey::from(key.verifying_key());
        storage.put_account(&sender, &Account::Wallet { balance, nonce: 0 }).unwrap();
        Chain { _dir: dir, storage, ledger, key, sender, nonce: 0, height: 0 }
    }

    fn tx(&mut self, recipient: Address, payload: TransactionPayload) -> Transaction {
        self.nonce += 1;
        let mut tx = Transaction {
            hash: [0u8; 32],
            sender: self.sender,
            nonce: self.nonce,
            timestamp: 1000,
            recipient,
            payload,
            signature: TransactionSignature::from_bytes(&[0u8; 64]).unwrap(),
            gas_limit: 5_000_000,
            gas_price: 0,
            priority: 0,
            metadata: None,
            chain_id: 1,
        };
        tx.hash = tx.calculate_hash().unwrap();
        tx.sign(&self.key).unwrap();
        tx
    }

    fn apply(&mut self, transactions: Vec<Transaction>) -> Vec<TransactionReceipt> {
        let state = self.storage.get_chain_state().unwrap().unwrap();
        self.height += 1;
        let mut block = Block {
            index: self.height,
            timestamp: 1000 + self.height,
            prev_hash: state.latest_block_hash,
            state_root: [0u8; 32],
            hash: [0u8; 32],
            transactions: transactions.clone(),
            nonce: 0,
            metadata: None,
            total_gas_used: 0,
            signer: None,
            signature: None,
            quorum_signatures: Vec::new(),
        };
        block.hash = block.calculate_hash().unwrap();
        self.ledger.apply_block(&block).unwrap();
        transactions.iter().map(|tx| self.storage.get_receipt(&tx.hash).unwrap().unwrap()).collect()
    }

    fn deploy(&mut self, wat: &str) -> ContractId {
        let wasm = wat::parse_str(wat).unwrap();
        let tx = self.tx(
            Address::Wallet(self.sender),
            TransactionPayload::ContractDeploy { wasm_bytes: wasm.clone(), init_payload: None },
        );
        let mut hasher = Sha256::new();
        hasher.update(self.sender.to_bytes());
        hasher.update(tx.nonce.to_be_bytes());
        hasher.update(&wasm);
        let id = ContractId::from_bytes(&hasher.finalize().into());
        let receipt = self.apply(vec![tx]).remove(0);
        assert!(receipt.success, "deploy failed: {:?}", receipt.error_message);
        id
    }

    fn call_tx(&mut self, contract: &ContractId, method: &str, value: Option<u64>) -> Transaction {
        self.tx(
            Address::Contract(contract.clone()),
            TransactionPayload::ContractCall { method: method.to_string(), args: vec![], value },
        )
    }

    fn balance(&self, pk: &PublicKey) -> u64 {
        self.storage.get_account(pk).unwrap().map(|a| a.balance()).unwrap_or(0)
    }

    fn contract_balance(&self, id: &ContractId) -> u64 {
        self.balance(&contract_account_public_key(id))
    }
}

fn wat_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

/// `deposit` emits ("dep", call value as 8 LE bytes). `pay` sends 300 to
/// `payee`. `pay_all` sends 1000. `pay_ignoring` attempts 10^9 and ignores
/// the failure. `pay_then_revert` sends 300 and then traps.
fn vault_wat(payee: &PublicKey) -> String {
    format!(
        r#"(module
  (import "env" "baals_get_call_value" (func $value (result i64)))
  (import "env" "baals_transfer_value" (func $transfer (param i32 i32 i64) (result i32)))
  (import "env" "baals_emit_event" (func $emit (param i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "{payee}")
  (data (i32.const 1100) "dep")
  (func (export "deposit") (param i32 i32) (result i32)
    (i64.store (i32.const 1200) (call $value))
    (call $emit (i32.const 1100) (i32.const 3) (i32.const 1200) (i32.const 8))
    (i32.const 0))
  (func (export "pay") (param i32 i32) (result i32)
    (if (i32.ne (call $transfer (i32.const 1024) (i32.const 32) (i64.const 300)) (i32.const 0))
      (then unreachable))
    (i32.const 0))
  (func (export "pay_all") (param i32 i32) (result i32)
    (if (i32.ne (call $transfer (i32.const 1024) (i32.const 32) (i64.const 1000)) (i32.const 0))
      (then unreachable))
    (i32.const 0))
  (func (export "pay_ignoring") (param i32 i32) (result i32)
    (drop (call $transfer (i32.const 1024) (i32.const 32) (i64.const 1000000000)))
    (i32.const 0))
  (func (export "pay_then_revert") (param i32 i32) (result i32)
    (drop (call $transfer (i32.const 1024) (i32.const 32) (i64.const 300)))
    unreachable))"#,
        payee = wat_bytes(&payee.to_bytes())
    )
}

/// `forward` calls `vault.deposit` carrying 50 of the value it received.
fn forwarder_wat(vault: &ContractId) -> String {
    format!(
        r#"(module
  (import "env" "baals_call_contract"
    (func $call (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "{vault}")
  (data (i32.const 1100) "deposit")
  (data (i32.const 1200) "\00\00\00\00\00\00\00\00")
  (func (export "forward") (param i32 i32) (result i32)
    (if (i32.lt_s
          (call $call (i32.const 1024) (i32.const 32) (i32.const 1100) (i32.const 7)
                      (i32.const 1200) (i32.const 8) (i64.const 50))
          (i32.const 0))
      (then unreachable))
    (i32.const 0)))"#,
        vault = wat_bytes(&vault.to_bytes())
    )
}

fn payee() -> PublicKey {
    PublicKey::from(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key())
}

#[test]
fn call_value_moves_to_the_contract_and_its_event_is_recorded() {
    let mut chain = Chain::new(10_000);
    let vault = chain.deploy(&vault_wat(&payee()));
    let _ = chain.ledger.take_block_events();

    let tx = chain.call_tx(&vault, "deposit", Some(1_000));
    let tx_hash = tx.hash;
    let receipt = chain.apply(vec![tx]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert_eq!(chain.contract_balance(&vault), 1_000);
    assert_eq!(chain.balance(&chain.sender), 9_000);

    let events = chain.ledger.take_block_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].contract_id, vault);
    assert_eq!(events[0].topic, b"dep");
    assert_eq!(events[0].data, 1_000u64.to_le_bytes());
    assert_eq!(events[0].tx_hash, tx_hash);
    assert_eq!(events[0].block_height, chain.height);
    assert!(chain.ledger.take_block_events().is_empty(), "events are taken once");
}

#[test]
fn contract_pays_a_wallet_from_its_balance() {
    let mut chain = Chain::new(10_000);
    let vault = chain.deploy(&vault_wat(&payee()));
    let deposit = chain.call_tx(&vault, "deposit", Some(1_000));
    chain.apply(vec![deposit]);

    let pay = chain.call_tx(&vault, "pay", None);
    let receipt = chain.apply(vec![pay]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert_eq!(chain.contract_balance(&vault), 700);
    assert_eq!(chain.balance(&payee()), 300);
    assert!(chain.ledger.take_block_events().is_empty());
}

#[test]
fn transfers_beyond_the_balance_are_refused_in_the_engine() {
    let mut chain = Chain::new(10_000);
    let vault = chain.deploy(&vault_wat(&payee()));
    let deposit = chain.call_tx(&vault, "deposit", Some(1_000));
    chain.apply(vec![deposit]);

    let pay = chain.call_tx(&vault, "pay_ignoring", None);
    let receipt = chain.apply(vec![pay]).remove(0);
    assert!(receipt.success, "the contract ignores the refusal: {:?}", receipt.error_message);
    assert_eq!(chain.contract_balance(&vault), 1_000);
    assert_eq!(chain.balance(&payee()), 0);
}

#[test]
fn a_reverted_call_moves_no_value() {
    let mut chain = Chain::new(10_000);
    let vault = chain.deploy(&vault_wat(&payee()));
    let deposit = chain.call_tx(&vault, "deposit", Some(1_000));
    chain.apply(vec![deposit]);

    let pay = chain.call_tx(&vault, "pay_then_revert", Some(500));
    let receipt = chain.apply(vec![pay]).remove(0);
    assert!(!receipt.success);
    assert_eq!(chain.contract_balance(&vault), 1_000);
    assert_eq!(chain.balance(&payee()), 0);
    assert_eq!(
        chain.balance(&chain.sender),
        9_000,
        "the call's own value stays with the sender"
    );
}

#[test]
fn the_ledger_rechecks_balances_spent_earlier_in_the_block() {
    let mut chain = Chain::new(10_000);
    let vault = chain.deploy(&vault_wat(&payee()));
    let deposit = chain.call_tx(&vault, "deposit", Some(1_000));
    chain.apply(vec![deposit]);

    // Each call alone fits the committed balance the engine sees; together
    // they do not, so the second must fail in the ledger.
    let first = chain.call_tx(&vault, "pay_all", None);
    let second = chain.call_tx(&vault, "pay_all", None);
    let receipts = chain.apply(vec![first, second]);
    assert!(receipts[0].success, "{:?}", receipts[0].error_message);
    assert!(!receipts[1].success);
    assert!(
        receipts[1].error_message.as_deref().unwrap_or("").contains("cannot cover"),
        "{:?}",
        receipts[1].error_message
    );
    assert_eq!(chain.contract_balance(&vault), 0);
    assert_eq!(chain.balance(&payee()), 1_000);
}

#[test]
fn a_contract_forwards_value_to_another_contract() {
    let mut chain = Chain::new(10_000);
    let vault = chain.deploy(&vault_wat(&payee()));
    let forwarder = chain.deploy(&forwarder_wat(&vault));
    let _ = chain.ledger.take_block_events();

    let forward = chain.call_tx(&forwarder, "forward", Some(100));
    let receipt = chain.apply(vec![forward]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert_eq!(chain.balance(&chain.sender), 9_900);
    assert_eq!(chain.contract_balance(&forwarder), 50);
    assert_eq!(chain.contract_balance(&vault), 50);

    let events = chain.ledger.take_block_events();
    assert_eq!(events.len(), 1, "the vault's deposit event, raised in the sub-call");
    assert_eq!(events[0].contract_id, vault);
    assert_eq!(events[0].data, 50u64.to_le_bytes());
}

#[test]
fn a_contract_cannot_forward_value_it_does_not_have() {
    let mut chain = Chain::new(10_000);
    let vault = chain.deploy(&vault_wat(&payee()));
    let forwarder = chain.deploy(&forwarder_wat(&vault));

    let forward = chain.call_tx(&forwarder, "forward", Some(10));
    let receipt = chain.apply(vec![forward]).remove(0);
    assert!(!receipt.success);
    assert_eq!(chain.contract_balance(&forwarder), 0);
    assert_eq!(chain.contract_balance(&vault), 0);
    assert_eq!(chain.balance(&chain.sender), 10_000);
}

#[test]
fn value_reaches_a_contract_whose_code_was_stored_without_an_account() {
    // The admin deploy API stores code directly and creates no account.
    let mut chain = Chain::new(10_000);
    let wasm = wat::parse_str(vault_wat(&payee())).unwrap();
    let vault = ContractId::from_bytes(&[0x5a; 32]);
    chain.storage.put_contract_code(&vault, &wasm).unwrap();
    assert!(chain.storage.get_account(&contract_account_public_key(&vault)).unwrap().is_none());

    let deposit = chain.call_tx(&vault, "deposit", Some(400));
    let receipt = chain.apply(vec![deposit]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert_eq!(chain.contract_balance(&vault), 400);
    let account = chain.storage.get_account(&contract_account_public_key(&vault)).unwrap();
    let Some(Account::Contract { code_hash, .. }) = account else {
        panic!("expected a contract account, got {account:?}");
    };
    assert_eq!(code_hash, <[u8; 32]>::from(Sha256::digest(&wasm)));

    let pay = chain.call_tx(&vault, "pay", None);
    let receipt = chain.apply(vec![pay]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert_eq!(chain.contract_balance(&vault), 100);
    assert_eq!(chain.balance(&payee()), 300);
}

#[test]
fn only_a_current_validator_can_change_the_validator_set() {
    let mut chain = Chain::new(10_000);
    let validator = payee();
    chain
        .storage
        .put_validator_set(&ValidatorSet {
            signers: vec![validator],
            quorum: 1,
            effective_height: 0,
        })
        .unwrap();
    let change = chain.tx(
        Address::Wallet(chain.sender),
        TransactionPayload::ValidatorSetChange {
            added: vec![chain.sender],
            removed: vec![],
            effective_height: 100,
        },
    );
    let receipt = chain.apply(vec![change]).remove(0);
    assert!(!receipt.success);
    assert!(
        receipt.error_message.as_deref().unwrap_or("").contains("not a current validator"),
        "{:?}",
        receipt.error_message
    );
    assert!(chain.storage.get_storage_metadata("pending_vs:100").unwrap().is_none());
}
