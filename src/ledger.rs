use log::{info, warn};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::RwLock;
use thiserror::Error;

use crate::contracts::ContractEngine;
use crate::storage::{Storage, StorageBatch, StorageError, StorageOperation};
use crate::types::{
    contract_account_public_key, Account, Block, ChainState, ContractId, CryptoError, FeeMode,
    FeePolicy, PublicKey, SparseMerkleTree, TransactionPayload,
};

#[derive(Debug, Error)]
pub enum StateTransitionError {
    #[error("Account not found: {0}")]
    AccountNotFound(String),
    #[error("Insufficient balance: {0}")]
    InsufficientBalance(String),
    #[error("Invalid nonce: expected {expected}, got {got}")]
    InvalidNonce { expected: u64, got: u64 },
    #[error("Invalid transaction payload")]
    InvalidPayload,
    #[error("Contract error: {0}")]
    ContractError(String),
    #[error("Execution failed: {0}")]
    ExecutionFailed(String),
    #[error("Arithmetic overflow/underflow")]
    Overflow,
}

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("Storage error: {0}")]
    StorageError(#[from] StorageError),
    #[error("Crypto error: {0}")]
    CryptoError(#[from] CryptoError),
    #[error("Block validation failed: {0}")]
    BlockValidation(String),
    #[error("State transition failed: {0}")]
    StateTransition(#[from] StateTransitionError),
    #[error("Contract not found: {0}")]
    ContractNotFound(String),
    #[error("WASM validation failed: {0}")]
    WasmValidationFailed(String),
    #[error("Invalid transaction payload")]
    InvalidTransactionPayload,
    #[error("Serialization error: {0}")]
    SerializationError(#[from] Box<bincode::ErrorKind>),
    #[error("Contract error: {0}")]
    ContractError(#[from] crate::contracts::ContractError),
    #[error("Not found")]
    NotFound,
    #[error("Invalid fee policy: {0}")]
    InvalidFeePolicy(String),
}

#[derive(Debug, Clone)]
pub struct TransactionExecutionResult {
    pub success: bool,
    pub gas_used: u64,
    pub error_message: Option<String>,
}

/// A contract event emitted by a transaction in the last applied block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedContractEvent {
    pub contract_id: ContractId,
    pub topic: Vec<u8>,
    pub data: Vec<u8>,
    pub tx_hash: [u8; 32],
    pub block_height: u64,
}

/// Balance changes of one contract call, staged before they are written.
#[derive(Debug, Default)]
struct StagedValue {
    accounts: HashMap<PublicKey, Account>,
    /// Value sent back to the transaction's own sender, whose balance the
    /// ledger tracks separately.
    sender_credit: u64,
}

pub struct Ledger<S: Storage, C: ContractEngine> {
    storage: Arc<S>,
    contract_engine: Arc<C>,
    fee_policy: Arc<RwLock<FeePolicy>>,
    /// Contract events from the most recently applied block, for broadcast.
    block_events: std::sync::Mutex<Vec<EmittedContractEvent>>,
}

impl<S: Storage, C: ContractEngine> Ledger<S, C> {
    #[allow(dead_code)]
    const MAX_FUTURE_BLOCK_TIMESTAMP_SECONDS: u64 = 10;
    pub fn new(storage: Arc<S>, contract_engine: Arc<C>) -> Self {
        Ledger {
            storage,
            contract_engine,
            fee_policy: Arc::new(RwLock::new(FeePolicy::default())),
            block_events: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Takes the contract events of the most recently applied block.
    pub fn take_block_events(&self) -> Vec<EmittedContractEvent> {
        std::mem::take(&mut *self.block_events.lock().unwrap())
    }

    /// Loads an account for staging: already staged, else this block's cache,
    /// else committed storage.
    fn staged_account<'a>(
        &self,
        staged: &'a mut HashMap<PublicKey, Account>,
        cache: &HashMap<PublicKey, Account>,
        pk: PublicKey,
    ) -> Result<Option<&'a mut Account>, LedgerError> {
        use std::collections::hash_map::Entry;
        match staged.entry(pk) {
            Entry::Occupied(entry) => Ok(Some(entry.into_mut())),
            Entry::Vacant(entry) => {
                let account = match cache.get(&pk) {
                    Some(account) => Some(account.clone()),
                    None => self.storage.get_account(&pk)?,
                };
                Ok(account.map(|account| entry.insert(account)))
            }
        }
    }

    /// Loads a contract's account for staging. A contract whose code is stored
    /// but that has no account (one deployed through the admin API, which
    /// writes code directly) gets a zero-balance account, built the way a
    /// deploy transaction builds one.
    fn staged_contract<'a>(
        &self,
        staged: &'a mut HashMap<PublicKey, Account>,
        cache: &HashMap<PublicKey, Account>,
        contract_id: &ContractId,
    ) -> Result<Option<&'a mut Account>, LedgerError> {
        let pk = contract_account_public_key(contract_id);
        if !staged.contains_key(&pk)
            && !cache.contains_key(&pk)
            && self.storage.get_account(&pk)?.is_none()
        {
            let Some(code) = self.storage.get_contract_code(contract_id)? else {
                return Ok(None);
            };
            let mut smt = SparseMerkleTree::new();
            for (key, value) in self.storage.contract_storage_read_all(contract_id)? {
                smt.insert(Sha256::digest(&key).into(), value);
            }
            staged.insert(
                pk,
                Account::Contract {
                    balance: 0,
                    code_hash: Sha256::digest(&code).into(),
                    storage_root_hash: smt.root(),
                    nonce: 0,
                },
            );
        }
        self.staged_account(staged, cache, pk)
    }

    /// Stages a successful call's value movements: `call_value` from the
    /// transaction sender to the called contract, then each contract transfer
    /// in order. The inner `Err` is a reason to fail the call (a transfer the
    /// paying contract cannot cover, or a missing recipient contract).
    fn stage_call_value(
        &self,
        tx_sender: &PublicKey,
        called: &ContractId,
        call_value: u64,
        transfers: &[crate::types::ValueTransfer],
        cache: &HashMap<PublicKey, Account>,
    ) -> Result<Result<StagedValue, String>, LedgerError> {
        fn add(account: &mut Account, amount: u64) -> Result<(), String> {
            let balance =
                account.balance().checked_add(amount).ok_or("balance overflow".to_string())?;
            match account {
                Account::Wallet { balance: b, .. } | Account::Contract { balance: b, .. } => {
                    *b = balance
                }
            }
            Ok(())
        }

        let mut staged = StagedValue::default();
        if call_value > 0 {
            match self.staged_contract(&mut staged.accounts, cache, called)? {
                Some(account) => {
                    if let Err(e) = add(account, call_value) {
                        return Ok(Err(e));
                    }
                }
                None => {
                    return Ok(Err(format!(
                        "contract {} not found",
                        hex::encode(called.to_bytes())
                    )))
                }
            }
        }
        for transfer in transfers {
            let Some(payer) = self.staged_contract(&mut staged.accounts, cache, &transfer.from)?
            else {
                return Ok(Err(format!(
                    "paying contract {} not found",
                    hex::encode(transfer.from.to_bytes())
                )));
            };
            let Some(remaining) = payer.balance().checked_sub(transfer.amount) else {
                return Ok(Err(format!(
                    "contract {} cannot cover a transfer of {} (balance {})",
                    hex::encode(transfer.from.to_bytes()),
                    transfer.amount,
                    payer.balance()
                )));
            };
            match payer {
                Account::Wallet { balance, .. } | Account::Contract { balance, .. } => {
                    *balance = remaining
                }
            }
            match &transfer.to {
                crate::types::Address::Wallet(pk) if pk == tx_sender => {
                    staged.sender_credit = match staged.sender_credit.checked_add(transfer.amount) {
                        Some(v) => v,
                        None => return Ok(Err("balance overflow".to_string())),
                    };
                }
                crate::types::Address::Wallet(pk) => {
                    if !staged.accounts.contains_key(pk)
                        && !cache.contains_key(pk)
                        && self.storage.get_account(pk)?.is_none()
                    {
                        staged.accounts.insert(*pk, Account::Wallet { balance: 0, nonce: 0 });
                    }
                    let account = self
                        .staged_account(&mut staged.accounts, cache, *pk)?
                        .expect("wallet staged above");
                    if let Err(e) = add(account, transfer.amount) {
                        return Ok(Err(e));
                    }
                }
                crate::types::Address::Contract(cid) => {
                    match self.staged_contract(&mut staged.accounts, cache, cid)? {
                        Some(account) => {
                            if let Err(e) = add(account, transfer.amount) {
                                return Ok(Err(e));
                            }
                        }
                        None => {
                            return Ok(Err(format!(
                                "recipient contract {} not found",
                                hex::encode(cid.to_bytes())
                            )))
                        }
                    }
                }
            }
        }
        Ok(Ok(staged))
    }

    fn make_contract_code_key(contract_id: &ContractId) -> Vec<u8> {
        format!("code:{}", hex::encode(contract_id.to_bytes())).into_bytes()
    }

    fn make_contract_deployer_key(contract_id: &ContractId) -> Vec<u8> {
        format!("deployer:{}", hex::encode(contract_id.to_bytes())).into_bytes()
    }

    pub fn set_fee_policy(&self, policy: FeePolicy) -> Result<(), LedgerError> {
        policy.validate().map_err(LedgerError::InvalidFeePolicy)?;
        *self.fee_policy.write().expect("fee policy lock poisoned") = policy;
        Ok(())
    }

    pub fn fee_policy(&self) -> FeePolicy {
        self.fee_policy.read().expect("fee policy lock poisoned").clone()
    }

    pub fn initialize_chain(&self) -> Result<(), LedgerError> {
        self.initialize_chain_with_alloc(&HashMap::new())
    }

    pub fn initialize_chain_with_alloc(
        &self,
        genesis_alloc: &HashMap<PublicKey, u64>,
    ) -> Result<(), LedgerError> {
        let chain_state_exists = self.storage.get_chain_state()?.is_some();
        if chain_state_exists {
            return Ok(());
        }

        let mut tree = SparseMerkleTree::new();
        let mut total_supply = 0u64;

        for (pk, balance) in genesis_alloc {
            let account = Account::Wallet { balance: *balance, nonce: 0 };
            self.storage.put_account(pk, &account)?;

            let pk_bytes = pk.to_bytes();
            let val_hash: [u8; 32] = Sha256::digest(&bincode::serialize(&account)?).into();
            tree.insert(pk_bytes, val_hash.to_vec());
            total_supply = total_supply.saturating_add(*balance);
        }

        let state_root = tree.root();

        let genesis_block = Block {
            index: 0,
            timestamp: 0,
            prev_hash: [0; 32],
            state_root,
            hash: [0; 32],
            nonce: 0,
            transactions: Vec::new(),
            metadata: None,
            total_gas_used: 0,
            signer: None,
            signature: None,
            quorum_signatures: Vec::new(),
        };

        let calculated_genesis_hash = genesis_block.calculate_hash()?;
        let mut genesis_block = genesis_block;
        genesis_block.hash = calculated_genesis_hash;

        let initial_chain_state = ChainState {
            latest_block_hash: genesis_block.hash,
            latest_block_index: 0,
            accounts_root_hash: state_root,
            total_supply,
        };

        self.storage.put_block(&genesis_block)?;
        self.storage.put_chain_state(&initial_chain_state)?;
        Ok(())
    }

    pub fn validate_block(&self, block: &Block) -> Result<(), LedgerError> {
        let current_chain_state = self.storage.get_chain_state()?.ok_or(LedgerError::NotFound)?;

        if block.index != current_chain_state.latest_block_index + 1 {
            return Err(LedgerError::BlockValidation(format!(
                "Invalid block index: expected {}, got {}",
                current_chain_state.latest_block_index + 1,
                block.index
            )));
        }

        if block.prev_hash != current_chain_state.latest_block_hash {
            return Err(LedgerError::BlockValidation("Invalid previous hash".to_string()));
        }

        // CQ-8: Enforce monotonic timestamps
        if let Some(prev_block) = self.storage.get_block(&current_chain_state.latest_block_hash)? {
            if block.timestamp < prev_block.timestamp {
                return Err(LedgerError::BlockValidation(format!(
                    "Block timestamp {} is before parent timestamp {}",
                    block.timestamp, prev_block.timestamp
                )));
            }
        }

        let calculated_hash = block.calculate_hash()?;
        if calculated_hash != block.hash {
            return Err(LedgerError::BlockValidation("Invalid block hash".to_string()));
        }

        // CQ-12: Reject transactions already committed to storage
        for tx in &block.transactions {
            if self.storage.get_transaction(&tx.hash)?.is_some() {
                return Err(LedgerError::BlockValidation(format!(
                    "Duplicate transaction {}",
                    hex::encode(tx.hash)
                )));
            }
            if !tx.verify_signature()? {
                return Err(LedgerError::BlockValidation(
                    "Invalid transaction signature".to_string(),
                ));
            }
        }

        Ok(())
    }

    #[allow(dead_code)]
    fn compute_contract_storage_root(
        &self,
        contract_id: &ContractId,
    ) -> Result<[u8; 32], LedgerError> {
        let keys = self.storage.get_all_contract_storage_keys(contract_id)?;
        if keys.is_empty() {
            return Ok([0; 32]);
        }
        let mut smt = SparseMerkleTree::new();
        for key in keys {
            if let Some(value) = self.storage.contract_storage_read(contract_id, &key)? {
                let smt_key: [u8; 32] = Sha256::digest(&key).into();
                smt.insert(smt_key, value);
            }
        }
        Ok(smt.root())
    }

    fn decode_public_key_hex(pk_hex: &str) -> Option<PublicKey> {
        let bytes = match hex::decode(pk_hex) {
            Ok(bytes) => bytes,
            Err(e) => {
                warn!("[LEDGER] Invalid public key hex '{}': {}", pk_hex, e);
                return None;
            }
        };
        if bytes.len() != 32 {
            warn!(
                "[LEDGER] Invalid public key length for '{}': expected 32 bytes, got {}",
                pk_hex,
                bytes.len()
            );
            return None;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        match PublicKey::from_bytes(&arr) {
            Ok(pk) => Some(pk),
            Err(e) => {
                warn!("[LEDGER] Invalid public key bytes '{}': {}", pk_hex, e);
                None
            }
        }
    }

    fn block_signer_public_key(block: &Block) -> Option<PublicKey> {
        if let Some(signer_hex) = block.signer.as_deref() {
            return Self::decode_public_key_hex(signer_hex);
        }
        block
            .metadata
            .as_ref()
            .and_then(|m| m.get("signer"))
            .and_then(|hex| Self::decode_public_key_hex(hex))
    }

    /// Approvals a validator-set change needs: the set's stored quorum or a strict majority of
    /// its signers, whichever is larger, and never more than the number of signers.
    pub fn validator_set_change_threshold(set: &crate::types::ValidatorSet) -> usize {
        let majority = set.signers.len() / 2 + 1;
        set.quorum.max(majority).min(set.signers.len()).max(1)
    }

    /// Identifies one proposed change to one specific validator set, so approvals for the same
    /// change can be counted together and approvals collected against an older set never count
    /// toward a change of the current one.
    fn validator_set_change_id(
        current: &[PublicKey],
        added: &[PublicKey],
        removed: &[PublicKey],
        effective_height: u64,
    ) -> String {
        fn sorted_hex(keys: &[PublicKey]) -> Vec<String> {
            let mut v: Vec<String> = keys.iter().map(|pk| hex::encode(pk.to_bytes())).collect();
            v.sort();
            v.dedup();
            v
        }
        let mut hasher = Sha256::new();
        hasher.update(b"baals-validator-set-change-v1");
        for (label, keys) in [("current", current), ("added", added), ("removed", removed)] {
            hasher.update(label.as_bytes());
            for k in sorted_hex(keys) {
                hasher.update(k.as_bytes());
                hasher.update(b",");
            }
            hasher.update(b";");
        }
        hasher.update(effective_height.to_be_bytes());
        hex::encode(hasher.finalize())
    }

    /// Apply one `ValidatorSetChange` transaction.
    ///
    /// * Before any validator set exists, only a block signer of this chain (the verified
    ///   producer of this block, or a key in the stored authorized-signer list) may create the
    ///   first set. A change gossiped by a peer from any other key is refused.
    /// * Once a set exists, each current validator approves a change by sending the same
    ///   change (same added, removed and effective height). The change is queued only when
    ///   [`Self::validator_set_change_threshold`] distinct current validators have approved it.
    ///
    /// The outer `Result` carries storage errors; the inner one is the transaction outcome
    /// (`Ok(log line)` or `Err(reason)` for a failed receipt).
    fn process_validator_set_change(
        &self,
        tx: &crate::types::Transaction,
        block: &Block,
        block_signer: Option<&PublicKey>,
        added: &[PublicKey],
        removed: &[PublicKey],
        effective_height: u64,
    ) -> Result<Result<String, String>, LedgerError> {
        if effective_height <= block.index {
            return Ok(Err(format!(
                "ValidatorSetChange effective height {} is not after block {}",
                effective_height, block.index
            )));
        }

        let current = self.storage.get_validator_set()?.filter(|set| !set.signers.is_empty());

        let mut new_signers: Vec<PublicKey> =
            current.as_ref().map(|set| set.signers.clone()).unwrap_or_default();
        for pk in added {
            if !new_signers.contains(pk) {
                new_signers.push(*pk);
            }
        }
        new_signers.retain(|pk| !removed.contains(pk));
        if new_signers.is_empty() {
            return Ok(Err("ValidatorSetChange would leave the validator set empty".to_string()));
        }

        let pending = match current {
            None => {
                // Bootstrap: no set yet. Only this chain's block signers may create it.
                let is_block_signer = block_signer == Some(&tx.sender)
                    || self.storage.get_authorized_signers()?.contains(&tx.sender);
                if !is_block_signer {
                    return Ok(Err("ValidatorSetChange before a validator set exists must come \
                         from a block signer of this chain"
                        .to_string()));
                }
                let quorum = new_signers.len() / 2 + 1;
                crate::types::ValidatorSet { signers: new_signers, quorum, effective_height }
            }
            Some(set) => {
                if !set.signers.contains(&tx.sender) {
                    return Ok(Err(
                        "ValidatorSetChange sender is not a current validator".to_string()
                    ));
                }
                let required = Self::validator_set_change_threshold(&set);
                let change_id =
                    Self::validator_set_change_id(&set.signers, added, removed, effective_height);
                let votes_key = format!("vs_votes:{}", change_id);
                let mut approvals: Vec<String> =
                    match self.storage.get_storage_metadata(&votes_key)? {
                        Some(json) => serde_json::from_str(&json).unwrap_or_default(),
                        None => Vec::new(),
                    };
                let sender_hex = hex::encode(tx.sender.to_bytes());
                if !approvals.contains(&sender_hex) {
                    approvals.push(sender_hex);
                }
                // Only keys still in the current set count (defensive; the id already binds it).
                approvals.retain(|hex_pk| {
                    set.signers.iter().any(|pk| hex::encode(pk.to_bytes()) == *hex_pk)
                });
                let json = serde_json::to_string(&approvals).map_err(|e| {
                    LedgerError::StorageError(crate::storage::StorageError::IndexError(
                        e.to_string(),
                    ))
                })?;
                self.storage.set_storage_metadata(&votes_key, &json)?;
                if approvals.len() < required {
                    return Ok(Ok(format!(
                        "ValidatorSetChange approval recorded: {}/{} for change effective at \
                         height {}",
                        approvals.len(),
                        required,
                        effective_height
                    )));
                }
                let quorum = set.quorum.clamp(1, new_signers.len());
                crate::types::ValidatorSet { signers: new_signers, quorum, effective_height }
            }
        };

        // Persist pending change via metadata — survives crash, read on next block
        let key = format!("pending_vs:{}", effective_height);
        let json = serde_json::to_string(&pending).map_err(|e| {
            LedgerError::StorageError(crate::storage::StorageError::IndexError(e.to_string()))
        })?;
        self.storage.set_storage_metadata(&key, &json)?;
        Ok(Ok(format!(
            "Queued ValidatorSetChange: +{} -{}  effective at height {}",
            added.len(),
            removed.len(),
            effective_height
        )))
    }

    pub fn apply_block(&self, block: &Block) -> Result<(), LedgerError> {
        info!("[LEDGER] Applying block {}...", block.index);

        let mut batch = StorageBatch::default();
        let mut touched_accounts = HashSet::new();
        let mut touched_contracts = HashSet::new();
        let mut sender_cache: HashMap<PublicKey, Account> = HashMap::new();
        let mut emitted_events: Vec<EmittedContractEvent> = Vec::new();
        let _current_chain_state = self.storage.get_chain_state()?.ok_or(LedgerError::NotFound)?;
        let fee_policy = self.fee_policy();
        let block_signer = Self::block_signer_public_key(block);
        let mut operator_fees_total = 0u64;
        let mut treasury_fees_total = 0u64;
        let mut burned_fees_total = 0u64;

        // 1. Validate block header and signatures
        self.validate_block(block)?;

        // 2. Process transactions
        for (tx_idx, tx) in block.transactions.iter().enumerate() {
            let mut gas_used: u64 = 21_000; // Base gas
            let mut tx_status =
                TransactionExecutionResult { success: true, gas_used: 0, error_message: None };

            // Load sender account from cache or storage (supports multiple txs from same sender in one block)
            let mut sender_account = if let Some(cached) = sender_cache.get(&tx.sender) {
                cached.clone()
            } else if let Some(existing) = self.storage.get_account(&tx.sender)? {
                existing
            } else {
                return Err(LedgerError::StateTransition(StateTransitionError::AccountNotFound(
                    format!("{:?}", tx.sender),
                )));
            };

            // Cache the sender account for subsequent txs in the same block (saved after update below)

            // Basic validation
            if sender_account.nonce() + 1 != tx.nonce {
                return Err(LedgerError::StateTransition(StateTransitionError::InvalidNonce {
                    expected: sender_account.nonce() + 1,
                    got: tx.nonce,
                }));
            }

            let mut sender_balance = sender_account.balance();

            // Process payload
            match &tx.payload {
                TransactionPayload::Transfer { amount } => {
                    if sender_balance < *amount {
                        let reason = "Transfer failed: insufficient balance".to_string();
                        warn!("[LEDGER] {}", reason);
                        tx_status.success = false;
                        tx_status.error_message = Some(reason);
                    } else {
                        sender_balance = sender_balance
                            .checked_sub(*amount)
                            .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;

                        let recipient_pk = match &tx.recipient {
                            crate::types::Address::Wallet(pk) => pk,
                            crate::types::Address::Contract(cid) => {
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&cid.to_bytes());
                                &PublicKey::from_bytes(&arr)?
                            }
                        };

                        let mut recipient_account = self
                            .storage
                            .get_account(recipient_pk)?
                            .unwrap_or(Account::Wallet { balance: 0, nonce: 0 });

                        let new_recipient_balance = recipient_account
                            .balance()
                            .checked_add(*amount)
                            .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;

                        match &mut recipient_account {
                            Account::Wallet { balance, .. } => *balance = new_recipient_balance,
                            Account::Contract { balance, .. } => *balance = new_recipient_balance,
                        }

                        batch.ops.push(StorageOperation::PutAccount(
                            recipient_pk.to_bytes().to_vec(),
                            bincode::serialize(&recipient_account)?,
                        ));
                        sender_cache.insert(*recipient_pk, recipient_account);
                        touched_accounts.insert(recipient_pk.to_bytes());
                    }
                }
                TransactionPayload::ContractDeploy { wasm_bytes, init_payload } => {
                    gas_used = gas_used.saturating_add(100_000);
                    if gas_used > tx.gas_limit {
                        let reason = "Contract deployment exceeded gas limit".to_string();
                        warn!("[LEDGER] {}", reason);
                        tx_status.success = false;
                        tx_status.error_message = Some(reason);
                    } else {
                        match self.contract_engine.deploy_contract(
                            &tx.sender,
                            tx.nonce,
                            wasm_bytes,
                            init_payload.as_deref(),
                            &*self.storage,
                            tx.gas_limit.saturating_sub(gas_used),
                        ) {
                            Ok(deploy_result) => {
                                // Add contract code to batch atomically
                                let code_key =
                                    Self::make_contract_code_key(&deploy_result.contract_id);
                                batch.ops.push(StorageOperation::PutContractCode(
                                    code_key,
                                    deploy_result.wasm_bytes.clone(),
                                ));
                                // Store deployer in batch
                                batch.ops.push(StorageOperation::PutContractDeployer(
                                    Self::make_contract_deployer_key(&deploy_result.contract_id),
                                    bincode::serialize(&deploy_result.deployer)?,
                                ));
                                // Merge init side effects
                                if let Some(updates) = deploy_result
                                    .side_effects
                                    .storage_updates
                                    .get(&deploy_result.contract_id)
                                {
                                    for (key, val) in &updates.writes {
                                        let full_key = format!(
                                            "state:{}:{}",
                                            hex::encode(deploy_result.contract_id.to_bytes()),
                                            hex::encode(key)
                                        );
                                        batch.ops.push(StorageOperation::PutContractStorage(
                                            full_key.as_bytes().to_vec(),
                                            val.clone(),
                                        ));
                                    }
                                    for key in &updates.deletes {
                                        let full_key = format!(
                                            "state:{}:{}",
                                            hex::encode(deploy_result.contract_id.to_bytes()),
                                            hex::encode(key)
                                        );
                                        batch.ops.push(StorageOperation::DeleteContractStorage(
                                            full_key.as_bytes().to_vec(),
                                        ));
                                    }
                                }
                                if let Some(events) = deploy_result
                                    .side_effects
                                    .events
                                    .get(&deploy_result.contract_id)
                                {
                                    for (topic, data) in events {
                                        let event_key = format!(
                                            "event:{}:{}:{}",
                                            hex::encode(deploy_result.contract_id.to_bytes()),
                                            hex::encode(topic),
                                            hex::encode(tx.hash)
                                        );
                                        batch.ops.push(StorageOperation::PutContractEvent(
                                            event_key.as_bytes().to_vec(),
                                            data.clone(),
                                        ));
                                        emitted_events.push(EmittedContractEvent {
                                            contract_id: deploy_result.contract_id.clone(),
                                            topic: topic.clone(),
                                            data: data.clone(),
                                            tx_hash: tx.hash,
                                            block_height: block.index,
                                        });
                                    }
                                }
                                let code_hash: [u8; 32] =
                                    Sha256::digest(&deploy_result.wasm_bytes).into();
                                let mut deploy_storage_smt = SparseMerkleTree::new();
                                if let Some(updates) = deploy_result
                                    .side_effects
                                    .storage_updates
                                    .get(&deploy_result.contract_id)
                                {
                                    for (key, value) in &updates.writes {
                                        let smt_key: [u8; 32] = Sha256::digest(key).into();
                                        deploy_storage_smt.insert(smt_key, value.clone());
                                    }
                                }
                                let storage_root_hash = deploy_storage_smt.root();
                                let contract_account = Account::Contract {
                                    balance: 0,
                                    code_hash,
                                    storage_root_hash,
                                    nonce: 0,
                                };
                                let contract_pk =
                                    contract_account_public_key(&deploy_result.contract_id);
                                let contract_key = contract_pk.to_bytes();
                                batch.ops.push(StorageOperation::PutAccount(
                                    contract_key.to_vec(),
                                    bincode::serialize(&contract_account)?,
                                ));
                                sender_cache.insert(contract_pk, contract_account);
                                touched_contracts.insert(contract_key);
                            }
                            Err(e) => {
                                let reason = format!("Contract deployment failed: {}", e);
                                warn!("[LEDGER] {}", reason);
                                tx_status.success = false;
                                tx_status.error_message = Some(reason);
                            }
                        }
                    }
                }
                TransactionPayload::ContractCall { method, args, value } => {
                    let contract_id = match &tx.recipient {
                        crate::types::Address::Contract(cid) => cid,
                        _ => return Err(LedgerError::InvalidTransactionPayload),
                    };

                    gas_used = gas_used.saturating_add(50_000);
                    if gas_used > tx.gas_limit {
                        let reason = "Contract call exceeded gas limit".to_string();
                        warn!("[LEDGER] {}", reason);
                        tx_status.success = false;
                        tx_status.error_message = Some(reason);
                    } else {
                        // Validate value transfer is possible, but defer the
                        // batch write until the call succeeds (CQ-1 fix).
                        let transfer_val = value.unwrap_or(0);
                        if transfer_val > 0 && sender_balance < transfer_val {
                            return Err(LedgerError::StateTransition(
                                StateTransitionError::InsufficientBalance(
                                    "Contract call value".to_string(),
                                ),
                            ));
                        }

                        // Execute call
                        match self.contract_engine.call_contract(
                            &tx.sender,
                            contract_id,
                            method,
                            args.as_slice(),
                            *value,
                            &*self.storage,
                            block.index,
                            block.timestamp,
                            tx.gas_limit.saturating_sub(gas_used),
                        ) {
                            Ok(result) => {
                                gas_used = gas_used.saturating_add(result.gas_used);
                                let mut continue_after_call = true;

                                // Stage every balance change of this call (the call's
                                // own value, then the contract's transfers in
                                // execution order) before writing anything, so a
                                // transfer that cannot be covered fails the whole
                                // call with no partial effects.
                                let staged = match self.stage_call_value(
                                    &tx.sender,
                                    contract_id,
                                    transfer_val,
                                    &result.side_effects.value_transfers,
                                    &sender_cache,
                                )? {
                                    Ok(staged) => staged,
                                    Err(reason) => {
                                        warn!("[LEDGER] Contract call failed: {}", reason);
                                        tx_status.success = false;
                                        tx_status.error_message =
                                            Some(format!("Contract call failed: {}", reason));
                                        continue_after_call = false;
                                        StagedValue::default()
                                    }
                                };
                                if continue_after_call {
                                    sender_balance = sender_balance
                                        .checked_sub(transfer_val)
                                        .and_then(|b| b.checked_add(staged.sender_credit))
                                        .ok_or(LedgerError::StateTransition(
                                            StateTransitionError::Overflow,
                                        ))?;
                                    for (pk, account) in staged.accounts {
                                        batch.ops.push(StorageOperation::PutAccount(
                                            pk.to_bytes().to_vec(),
                                            bincode::serialize(&account)?,
                                        ));
                                        if matches!(account, Account::Contract { .. }) {
                                            touched_contracts.insert(pk.to_bytes());
                                        } else {
                                            touched_accounts.insert(pk.to_bytes());
                                        }
                                        sender_cache.insert(pk, account);
                                    }
                                }

                                if continue_after_call {
                                    // Merge contract side effects into block batch
                                    for (target_contract_id, updates) in
                                        &result.side_effects.storage_updates
                                    {
                                        for (key, val) in &updates.writes {
                                            let full_key = format!(
                                                "state:{}:{}",
                                                hex::encode(target_contract_id.to_bytes()),
                                                hex::encode(key)
                                            );
                                            batch.ops.push(StorageOperation::PutContractStorage(
                                                full_key.as_bytes().to_vec(),
                                                val.clone(),
                                            ));
                                        }
                                        for key in &updates.deletes {
                                            let full_key = format!(
                                                "state:{}:{}",
                                                hex::encode(target_contract_id.to_bytes()),
                                                hex::encode(key)
                                            );
                                            batch.ops.push(
                                                StorageOperation::DeleteContractStorage(
                                                    full_key.as_bytes().to_vec(),
                                                ),
                                            );
                                        }
                                        touched_contracts.insert(
                                            contract_account_public_key(target_contract_id)
                                                .to_bytes(),
                                        );
                                    }
                                    for (target_contract_id, events) in &result.side_effects.events
                                    {
                                        for (topic, data) in events {
                                            let event_key = format!(
                                                "event:{}:{}:{}",
                                                hex::encode(target_contract_id.to_bytes()),
                                                hex::encode(topic),
                                                hex::encode(tx.hash)
                                            );
                                            batch.ops.push(StorageOperation::PutContractEvent(
                                                event_key.as_bytes().to_vec(),
                                                data.clone(),
                                            ));
                                            emitted_events.push(EmittedContractEvent {
                                                contract_id: target_contract_id.clone(),
                                                topic: topic.clone(),
                                                data: data.clone(),
                                                tx_hash: tx.hash,
                                                block_height: block.index,
                                            });
                                        }
                                    }

                                    // Recompute storage roots for contracts touched by this call.
                                    // This includes the primary called contract even if no writes were
                                    // emitted during execution, keeping account root metadata aligned
                                    // with on-disk contract state.
                                    let mut contracts_requiring_root_update: HashSet<ContractId> =
                                        HashSet::new();
                                    contracts_requiring_root_update.insert(contract_id.clone());
                                    contracts_requiring_root_update.extend(
                                        result.side_effects.storage_updates.keys().cloned(),
                                    );

                                    for target_contract_id in contracts_requiring_root_update {
                                        let contract_account_pk =
                                            contract_account_public_key(&target_contract_id);
                                        // Cache first: this block may already have
                                        // changed the balance (e.g. the call's value).
                                        let existing = match sender_cache.get(&contract_account_pk)
                                        {
                                            Some(account) => Some(account.clone()),
                                            None => {
                                                self.storage.get_account(&contract_account_pk)?
                                            }
                                        };
                                        if let Some(mut contract_account) = existing {
                                            let mut all_kvs: HashMap<Vec<u8>, Vec<u8>> = self
                                                .storage
                                                .contract_storage_read_all(&target_contract_id)?
                                                .into_iter()
                                                .collect();

                                            if let Some(updates) = result
                                                .side_effects
                                                .storage_updates
                                                .get(&target_contract_id)
                                            {
                                                for (key, val) in &updates.writes {
                                                    all_kvs.insert(key.clone(), val.clone());
                                                }
                                                for key in &updates.deletes {
                                                    all_kvs.remove(key);
                                                }
                                            }

                                            let mut smt = SparseMerkleTree::new();
                                            for (key, val) in &all_kvs {
                                                let smt_key: [u8; 32] = Sha256::digest(key).into();
                                                smt.insert(smt_key, val.clone());
                                            }
                                            let new_storage_root = smt.root();

                                            if let Account::Contract { storage_root_hash, .. } =
                                                &mut contract_account
                                            {
                                                *storage_root_hash = new_storage_root;
                                            }

                                            batch.ops.push(StorageOperation::PutAccount(
                                                contract_account_pk.to_bytes().to_vec(),
                                                bincode::serialize(&contract_account)?,
                                            ));
                                            sender_cache
                                                .insert(contract_account_pk, contract_account);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                let reason = format!("Contract call failed: {}", e);
                                warn!("[LEDGER] {}", reason);
                                tx_status.success = false;
                                tx_status.error_message = Some(reason);
                            }
                        }
                    }
                }
                TransactionPayload::Data { data: _data } => {
                    gas_used = gas_used.saturating_add(1_000);
                    if gas_used > tx.gas_limit {
                        let reason = "Data transaction exceeded gas limit".to_string();
                        warn!("[LEDGER] {}", reason);
                        tx_status.success = false;
                        tx_status.error_message = Some(reason);
                    }
                }
                TransactionPayload::ValidatorSetChange { added, removed, effective_height } => {
                    gas_used = gas_used.saturating_add(5_000);
                    if gas_used > tx.gas_limit {
                        let reason = "ValidatorSetChange exceeded gas limit".to_string();
                        warn!("[LEDGER] {}", reason);
                        tx_status.success = false;
                        tx_status.error_message = Some(reason);
                    } else {
                        match self.process_validator_set_change(
                            tx,
                            block,
                            block_signer.as_ref(),
                            added,
                            removed,
                            *effective_height,
                        )? {
                            Ok(note) => info!("[LEDGER] {}", note),
                            Err(reason) => {
                                warn!("[LEDGER] {}", reason);
                                tx_status.success = false;
                                tx_status.error_message = Some(reason);
                            }
                        }
                    }
                }
            }

            // Deduct transaction fee (mode-aware) — never charge more than tx.gas_limit.
            let billable_gas = gas_used.min(tx.gas_limit);
            let gas_fee = tx
                .gas_price
                .checked_mul(billable_gas)
                .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
            let total_fee = fee_policy
                .base_fee
                .checked_add(gas_fee)
                .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
            let should_charge_fee = !matches!(fee_policy.mode, FeeMode::None);
            if should_charge_fee && sender_balance < total_fee {
                let reason =
                    format!("Gas fee exceeds sender balance: {} < {}", sender_balance, total_fee);
                warn!("[LEDGER] {}", reason);
                tx_status.success = false;
                tx_status.error_message = Some(reason);
            } else if should_charge_fee {
                sender_balance = sender_balance
                    .checked_sub(total_fee)
                    .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;

                match fee_policy.mode {
                    FeeMode::None => {}
                    FeeMode::Metered => {
                        // Legacy behavior: all charged fees are effectively burned.
                        burned_fees_total = burned_fees_total
                            .checked_add(total_fee)
                            .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                    }
                    FeeMode::Economic => {
                        let fee_u128 = u128::from(total_fee);
                        let mut operator_part =
                            (fee_u128 * u128::from(fee_policy.operator_percent) / 100) as u64;
                        let mut treasury_part =
                            (fee_u128 * u128::from(fee_policy.treasury_percent) / 100) as u64;
                        let mut burn_part =
                            (fee_u128 * u128::from(fee_policy.burn_percent) / 100) as u64;

                        let allocated = operator_part
                            .checked_add(treasury_part)
                            .and_then(|v| v.checked_add(burn_part))
                            .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                        if allocated < total_fee {
                            let remainder = total_fee - allocated;
                            burn_part = burn_part.checked_add(remainder).ok_or(
                                LedgerError::StateTransition(StateTransitionError::Overflow),
                            )?;
                        }

                        if block_signer.is_none() && operator_part > 0 {
                            warn!(
                                "[LEDGER] Economic fee mode active but block signer is missing; redirecting operator share to burn"
                            );
                            burn_part = burn_part.checked_add(operator_part).ok_or(
                                LedgerError::StateTransition(StateTransitionError::Overflow),
                            )?;
                            operator_part = 0;
                        }
                        if fee_policy.treasury_address.is_none() && treasury_part > 0 {
                            warn!(
                                "[LEDGER] Economic fee mode active but treasury address is missing; redirecting treasury share to burn"
                            );
                            burn_part = burn_part.checked_add(treasury_part).ok_or(
                                LedgerError::StateTransition(StateTransitionError::Overflow),
                            )?;
                            treasury_part = 0;
                        }

                        operator_fees_total = operator_fees_total
                            .checked_add(operator_part)
                            .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                        treasury_fees_total = treasury_fees_total
                            .checked_add(treasury_part)
                            .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                        burned_fees_total = burned_fees_total
                            .checked_add(burn_part)
                            .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                    }
                }
            }

            // Update sender account (nonce and final balance)
            match &mut sender_account {
                Account::Wallet { balance, nonce } => {
                    *balance = sender_balance;
                    *nonce = nonce
                        .checked_add(1)
                        .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                }
                Account::Contract { balance, nonce, .. } => {
                    *balance = sender_balance;
                    *nonce = nonce
                        .checked_add(1)
                        .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                }
            }

            // Cache updated sender state for subsequent transactions in the same block
            sender_cache.insert(tx.sender, sender_account.clone());

            batch.ops.push(StorageOperation::PutAccount(
                tx.sender.to_bytes().to_vec(),
                bincode::serialize(&sender_account)?,
            ));
            touched_accounts.insert(tx.sender.to_bytes());

            // Add transaction to batch
            let tx_encoded = bincode::serialize(tx)?;
            batch.ops.push(StorageOperation::PutTransaction(tx.hash.to_vec(), tx_encoded));

            // Index transaction by block
            let index_key = format!(
                "block_tx:{}:{}:{:0>10}",
                hex::encode(block.hash),
                hex::encode(tx.hash),
                tx_idx
            );
            batch.ops.push(StorageOperation::PutTxIndex(
                index_key.as_bytes().to_vec(),
                tx.hash.to_vec(),
            ));
            let reverse_index_key = format!("tx_block:{}", hex::encode(tx.hash));
            batch.ops.push(StorageOperation::PutTxIndex(
                reverse_index_key.as_bytes().to_vec(),
                block.hash.to_vec(),
            ));

            // Remove from mempool if present
            batch.ops.push(StorageOperation::DeleteMempool(tx.hash.to_vec()));

            // CQ-11: Record transaction status in the index
            tx_status.gas_used = billable_gas;
            let status = if tx_status.success {
                crate::types::TransactionStatus::Success
            } else {
                crate::types::TransactionStatus::Failed(
                    tx_status.error_message.clone().unwrap_or_default(),
                )
            };
            let status_key = format!("status:{}", hex::encode(tx.hash));
            batch.ops.push(StorageOperation::PutTxStatus(
                status_key.as_bytes().to_vec(),
                bincode::serialize(&status)?,
            ));

            // Record transaction receipt
            let contract_address = match &tx.payload {
                TransactionPayload::ContractDeploy { wasm_bytes, init_payload } => {
                    let mut hasher = sha2::Sha256::new();
                    hasher.update(tx.sender.to_bytes());
                    hasher.update(tx.nonce.to_be_bytes());
                    hasher.update(wasm_bytes);
                    if let Some(payload) = init_payload {
                        hasher.update(payload);
                    }
                    let hash: [u8; 32] = hasher.finalize().into();
                    Some(crate::types::ContractId::from_bytes(&hash))
                }
                _ => None,
            };
            let receipt = crate::types::TransactionReceipt {
                tx_hash: tx.hash,
                block_hash: block.hash,
                block_height: block.index,
                index_in_block: tx_idx as u32,
                success: tx_status.success,
                gas_used: billable_gas,
                contract_address,
                error_message: tx_status.error_message.clone(),
            };
            batch.ops.push(StorageOperation::PutReceipt(
                hex::encode(tx.hash).as_bytes().to_vec(),
                bincode::serialize(&receipt)?,
            ));
        }

        // 2b. Distribute aggregated fees according to policy.
        if operator_fees_total > 0 {
            if let Some(operator_pk) = block_signer {
                let mut operator_account = if let Some(cached) = sender_cache.get(&operator_pk) {
                    cached.clone()
                } else {
                    self.storage
                        .get_account(&operator_pk)?
                        .unwrap_or(Account::Wallet { balance: 0, nonce: 0 })
                };
                let new_balance = operator_account
                    .balance()
                    .checked_add(operator_fees_total)
                    .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                match &mut operator_account {
                    Account::Wallet { balance, .. } => *balance = new_balance,
                    Account::Contract { balance, .. } => *balance = new_balance,
                }
                sender_cache.insert(operator_pk, operator_account.clone());
                batch.ops.push(StorageOperation::PutAccount(
                    operator_pk.to_bytes().to_vec(),
                    bincode::serialize(&operator_account)?,
                ));
                touched_accounts.insert(operator_pk.to_bytes());
            }
        }

        if treasury_fees_total > 0 {
            if let Some(treasury_pk) = fee_policy.treasury_address {
                let mut treasury_account = if let Some(cached) = sender_cache.get(&treasury_pk) {
                    cached.clone()
                } else {
                    self.storage
                        .get_account(&treasury_pk)?
                        .unwrap_or(Account::Wallet { balance: 0, nonce: 0 })
                };
                let new_balance = treasury_account
                    .balance()
                    .checked_add(treasury_fees_total)
                    .ok_or(LedgerError::StateTransition(StateTransitionError::Overflow))?;
                match &mut treasury_account {
                    Account::Wallet { balance, .. } => *balance = new_balance,
                    Account::Contract { balance, .. } => *balance = new_balance,
                }
                sender_cache.insert(treasury_pk, treasury_account.clone());
                batch.ops.push(StorageOperation::PutAccount(
                    treasury_pk.to_bytes().to_vec(),
                    bincode::serialize(&treasury_account)?,
                ));
                touched_accounts.insert(treasury_pk.to_bytes());
            }
        }

        if !matches!(fee_policy.mode, FeeMode::None) {
            info!(
                "[LEDGER] Fee distribution for block #{}: mode={:?}, operator={}, treasury={}, burned={}",
                block.index,
                fee_policy.mode,
                operator_fees_total,
                treasury_fees_total,
                burned_fees_total
            );
        }

        // 3. Finalize State Merkle Root and compute total supply.
        let mut tree = SparseMerkleTree::new();
        let mut total_supply = 0u64;
        let mut seen_accounts = HashSet::new();
        for (pk, account) in self.storage.get_all_accounts()? {
            let pk_bytes = pk.to_bytes();
            seen_accounts.insert(pk_bytes);
            let val_hash: [u8; 32] = Sha256::digest(&bincode::serialize(&account)?).into();
            tree.insert(pk_bytes, val_hash.to_vec());
            // Use updated account from sender_cache if available, otherwise use storage version
            let final_account = sender_cache.get(&pk).unwrap_or(&account);
            total_supply = total_supply.saturating_add(final_account.balance());
        }
        // Overlay sender cache updates (nonce, balance changes from this block's txs)
        for (pk, account) in &sender_cache {
            let val_hash: [u8; 32] = Sha256::digest(&bincode::serialize(account)?).into();
            let pk_bytes = pk.to_bytes();
            tree.insert(pk_bytes, val_hash.to_vec());
            if !seen_accounts.contains(&pk_bytes) {
                total_supply = total_supply.saturating_add(account.balance());
            }
        }

        // 4. Update Chain State
        let chain_state = ChainState {
            latest_block_index: block.index,
            latest_block_hash: block.hash,
            accounts_root_hash: tree.root(),
            total_supply,
        };
        batch.ops.push(StorageOperation::PutChainState(
            b"global:current".to_vec(),
            bincode::serialize(&chain_state)?,
        ));

        // 5. Store Block
        let block_encoded = bincode::serialize(block)?;
        batch.ops.push(StorageOperation::PutBlock(block.hash.to_vec(), block_encoded.clone()));
        let height_key = format!("height:{:0>20}", block.index);
        batch.ops.push(StorageOperation::PutBlock(height_key.as_bytes().to_vec(), block_encoded));

        // 6. Commit Batch (captures rollback log before applying for reorg support)
        self.storage.apply_batch_with_rollback(batch, &block.hash, block.index)?;
        info!("[LEDGER] Block {} applied atomically", block.index);
        *self.block_events.lock().unwrap() = emitted_events;

        // 7. Apply any pending ValidatorSetChange that becomes effective at this height
        let pending_key = format!("pending_vs:{}", block.index);
        if let Some(json) = self.storage.get_storage_metadata(&pending_key)? {
            if let Ok(vs) = serde_json::from_str::<crate::types::ValidatorSet>(&json) {
                self.storage.put_validator_set(&vs)?;
                info!(
                    "[LEDGER] ValidatorSet activated at height {}: {} signers",
                    block.index,
                    vs.signers.len()
                );
            }
        }

        Ok(())
    }
}
