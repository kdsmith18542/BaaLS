//! Who may change the on-chain validator set: block signers before a set exists, and a
//! quorum of current validators after.

use baals::*;
use std::sync::Arc;
use tempfile::TempDir;

type TestLedger = Ledger<SledStorage, BaaLSContractEngine<SledStorage>>;

struct Chain {
    _dir: TempDir,
    storage: Arc<SledStorage>,
    ledger: TestLedger,
    nonces: std::collections::HashMap<[u8; 32], u64>,
    height: u64,
}

fn key(seed: u8) -> (ed25519_dalek::SigningKey, PublicKey) {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let pk = PublicKey::from(sk.verifying_key());
    (sk, pk)
}

impl Chain {
    fn new(funded: &[PublicKey]) -> Self {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(SledStorage::new(dir.path()).unwrap());
        let engine = Arc::new(BaaLSContractEngine::new((*storage).clone()).unwrap());
        let ledger = Ledger::new(Arc::clone(&storage), engine);
        ledger.initialize_chain().unwrap();
        for pk in funded {
            storage.put_account(pk, &Account::Wallet { balance: 1_000_000, nonce: 0 }).unwrap();
        }
        Chain { _dir: dir, storage, ledger, nonces: Default::default(), height: 0 }
    }

    fn change(
        &mut self,
        signer: &ed25519_dalek::SigningKey,
        added: Vec<PublicKey>,
        removed: Vec<PublicKey>,
        effective_height: u64,
    ) -> Transaction {
        let sender = PublicKey::from(signer.verifying_key());
        let nonce = self.nonces.entry(sender.to_bytes()).or_insert(0);
        *nonce += 1;
        let mut tx = Transaction {
            hash: [0u8; 32],
            sender,
            nonce: *nonce,
            timestamp: 1000,
            recipient: Address::Wallet(sender),
            payload: TransactionPayload::ValidatorSetChange { added, removed, effective_height },
            signature: TransactionSignature::from_bytes(&[0u8; 64]).unwrap(),
            gas_limit: 100_000,
            gas_price: 0,
            priority: 0,
            metadata: None,
            chain_id: 1,
        };
        tx.hash = tx.calculate_hash().unwrap();
        tx.sign(signer).unwrap();
        tx
    }

    /// Apply a block signed (per its header) by `block_signer`.
    fn apply(
        &mut self,
        block_signer: Option<PublicKey>,
        transactions: Vec<Transaction>,
    ) -> Vec<TransactionReceipt> {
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
            signer: block_signer.map(|pk| hex::encode(pk.to_bytes())),
            signature: None,
            quorum_signatures: Vec::new(),
        };
        block.hash = block.calculate_hash().unwrap();
        self.ledger.apply_block(&block).unwrap();
        transactions.iter().map(|tx| self.storage.get_receipt(&tx.hash).unwrap().unwrap()).collect()
    }

    fn advance_to(&mut self, height: u64) {
        while self.height < height {
            self.apply(None, vec![]);
        }
    }

    fn pending(&self, effective_height: u64) -> Option<ValidatorSet> {
        self.storage
            .get_storage_metadata(&format!("pending_vs:{effective_height}"))
            .unwrap()
            .map(|json| serde_json::from_str(&json).unwrap())
    }

    fn set(&self) -> Option<ValidatorSet> {
        self.storage.get_validator_set().unwrap()
    }
}

#[test]
fn first_set_from_a_stranger_is_refused() {
    let (stranger_sk, stranger) = key(1);
    let (_, producer) = key(2);
    let mut chain = Chain::new(&[stranger]);
    let tx = chain.change(&stranger_sk, vec![stranger], vec![], 5);
    let receipt = chain.apply(Some(producer), vec![tx]).remove(0);
    assert!(!receipt.success);
    assert!(receipt.error_message.unwrap().contains("before a validator set exists"));
    assert!(chain.pending(5).is_none());
    chain.advance_to(5);
    assert!(chain.set().is_none());
}

#[test]
fn first_set_from_an_unsigned_block_is_refused() {
    // A block with no signer gives no bootstrap authority.
    let (sk, pk) = key(1);
    let mut chain = Chain::new(&[pk]);
    let tx = chain.change(&sk, vec![pk], vec![], 5);
    let receipt = chain.apply(None, vec![tx]).remove(0);
    assert!(!receipt.success);
}

#[test]
fn block_producer_can_create_the_first_set() {
    let (producer_sk, producer) = key(1);
    let (_, other) = key(2);
    let mut chain = Chain::new(&[producer]);
    let tx = chain.change(&producer_sk, vec![producer, other], vec![], 4);
    let receipt = chain.apply(Some(producer), vec![tx]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    chain.advance_to(4);
    let set = chain.set().unwrap();
    assert_eq!(set.signers, vec![producer, other]);
    assert_eq!(set.quorum, 2, "two signers need both for a majority");
}

#[test]
fn stored_authorized_signer_can_create_the_first_set() {
    let (signer_sk, signer) = key(1);
    let (_, producer) = key(2);
    let mut chain = Chain::new(&[signer]);
    chain.storage.put_authorized_signers(&[signer]).unwrap();
    let tx = chain.change(&signer_sk, vec![signer], vec![], 3);
    let receipt = chain.apply(Some(producer), vec![tx]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert!(chain.pending(3).is_some());
}

fn three_validator_chain() -> (Chain, Vec<(ed25519_dalek::SigningKey, PublicKey)>) {
    let keys: Vec<_> = (1..=3).map(key).collect();
    let pks: Vec<PublicKey> = keys.iter().map(|(_, pk)| *pk).collect();
    let mut funded = pks.clone();
    let (_, outsider) = key(9);
    funded.push(outsider);
    let chain = Chain::new(&funded);
    chain
        .storage
        .put_validator_set(&ValidatorSet { signers: pks, quorum: 1, effective_height: 0 })
        .unwrap();
    (chain, keys)
}

#[test]
fn one_validator_alone_cannot_change_a_set_of_three() {
    let (mut chain, keys) = three_validator_chain();
    let (_, newcomer) = key(7);
    let tx = chain.change(&keys[0].0, vec![newcomer], vec![], 10);
    let receipt = chain.apply(Some(keys[0].1), vec![tx]).remove(0);
    // The approval itself is a valid transaction, but nothing is queued yet.
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert!(chain.pending(10).is_none());

    // The same validator approving again does not count twice.
    let again = chain.change(&keys[0].0, vec![newcomer], vec![], 10);
    chain.apply(Some(keys[0].1), vec![again]);
    assert!(chain.pending(10).is_none());

    chain.advance_to(10);
    assert_eq!(chain.set().unwrap().signers.len(), 3);
}

#[test]
fn majority_of_validators_changes_the_set() {
    let (mut chain, keys) = three_validator_chain();
    let (_, newcomer) = key(7);
    let a = chain.change(&keys[0].0, vec![newcomer], vec![keys[2].1], 10);
    chain.apply(Some(keys[0].1), vec![a]);
    assert!(chain.pending(10).is_none());
    let b = chain.change(&keys[1].0, vec![newcomer], vec![keys[2].1], 10);
    let receipt = chain.apply(Some(keys[0].1), vec![b]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert!(chain.pending(10).is_some());
    chain.advance_to(10);
    let set = chain.set().unwrap();
    assert_eq!(set.signers, vec![keys[0].1, keys[1].1, newcomer]);
}

#[test]
fn approvals_for_different_changes_do_not_add_up() {
    let (mut chain, keys) = three_validator_chain();
    let (_, x) = key(7);
    let (_, y) = key(8);
    let a = chain.change(&keys[0].0, vec![x], vec![], 10);
    let b = chain.change(&keys[1].0, vec![y], vec![], 10);
    chain.apply(Some(keys[0].1), vec![a, b]);
    assert!(chain.pending(10).is_none());
    // A different effective height is a different change too.
    let c = chain.change(&keys[1].0, vec![x], vec![], 11);
    chain.apply(Some(keys[0].1), vec![c]);
    assert!(chain.pending(10).is_none());
    assert!(chain.pending(11).is_none());
}

#[test]
fn stored_quorum_above_majority_is_honoured() {
    let keys: Vec<_> = (1..=3).map(key).collect();
    let pks: Vec<PublicKey> = keys.iter().map(|(_, pk)| *pk).collect();
    let mut chain = Chain::new(&pks);
    chain
        .storage
        .put_validator_set(&ValidatorSet { signers: pks.clone(), quorum: 3, effective_height: 0 })
        .unwrap();
    let (_, newcomer) = key(7);
    for (sk, _) in &keys[..2] {
        let tx = chain.change(sk, vec![newcomer], vec![], 10);
        chain.apply(Some(pks[0]), vec![tx]);
    }
    assert!(chain.pending(10).is_none());
    let tx = chain.change(&keys[2].0, vec![newcomer], vec![], 10);
    chain.apply(Some(pks[0]), vec![tx]);
    assert!(chain.pending(10).is_some());
}

#[test]
fn outsider_cannot_approve_even_as_block_producer() {
    let (mut chain, keys) = three_validator_chain();
    let outsider_sk = key(9).0;
    let outsider = key(9).1;
    let tx = chain.change(&outsider_sk, vec![outsider], vec![], 10);
    let receipt = chain.apply(Some(outsider), vec![tx]).remove(0);
    assert!(!receipt.success);
    assert!(receipt.error_message.unwrap().contains("not a current validator"));
    let _ = keys;
}

#[test]
fn change_that_empties_the_set_is_refused() {
    let (producer_sk, producer) = key(1);
    let mut chain = Chain::new(&[producer]);
    chain
        .storage
        .put_validator_set(&ValidatorSet {
            signers: vec![producer],
            quorum: 1,
            effective_height: 0,
        })
        .unwrap();
    let tx = chain.change(&producer_sk, vec![], vec![producer], 5);
    let receipt = chain.apply(Some(producer), vec![tx]).remove(0);
    assert!(!receipt.success);
    assert!(receipt.error_message.unwrap().contains("empty"));
}

#[test]
fn change_effective_in_the_past_is_refused() {
    let (producer_sk, producer) = key(1);
    let mut chain = Chain::new(&[producer]);
    chain.advance_to(5);
    let tx = chain.change(&producer_sk, vec![producer], vec![], 3);
    let receipt = chain.apply(Some(producer), vec![tx]).remove(0);
    assert!(!receipt.success);
    assert!(receipt.error_message.unwrap().contains("not after block"));
}

#[test]
fn single_validator_set_still_works_alone() {
    let (producer_sk, producer) = key(1);
    let (_, newcomer) = key(2);
    let mut chain = Chain::new(&[producer]);
    chain
        .storage
        .put_validator_set(&ValidatorSet {
            signers: vec![producer],
            quorum: 1,
            effective_height: 0,
        })
        .unwrap();
    let tx = chain.change(&producer_sk, vec![newcomer], vec![], 5);
    let receipt = chain.apply(Some(producer), vec![tx]).remove(0);
    assert!(receipt.success, "{:?}", receipt.error_message);
    assert!(chain.pending(5).is_some());
}
