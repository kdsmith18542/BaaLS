//! RocksDB storage backend — third storage option alongside sled and redb.
//! Enabled via `--features rocks`. Uses column families matching the sled/redb table layout.

#![cfg(feature = "rocks")]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rocksdb::{
    ColumnFamily, ColumnFamilyDescriptor, DBWithThreadMode, MultiThreaded, Options, WriteBatch,
};

use crate::storage::{
    BackupManifest, BackupType, ContractEvents, KVList, Storage, StorageBatch, StorageError,
    StorageOperation, StorageStats, BACKUP_MANIFEST_FILENAME,
};
use crate::types::{
    Account, Block, ChainState, ContractId, PublicKey, Transaction, TransactionReceipt,
    TransactionStatus,
};

// Column family names — mirror sled/redb table names
const CF_BLOCKS: &str = "blocks";
const CF_TXS: &str = "transactions";
const CF_PENDING: &str = "pending";
const CF_ACCOUNTS: &str = "accounts";
const CF_CONTRACTS: &str = "contracts";
const CF_CONTRACT_ABI: &str = "contract_abi";
const CF_CONTRACT_STORAGE: &str = "contract_storage";
const CF_EVENTS: &str = "events";
const CF_HEIGHT_TO_BLOCK: &str = "height_to_block";
const CF_ADDR_TO_TX: &str = "addr_to_tx";
const CF_CONTRACT_TO_TX: &str = "contract_to_tx";
const CF_TX_COUNT: &str = "tx_count";
const CF_STATE_NODES: &str = "state_nodes";
const CF_META: &str = "meta";
const CF_RECEIPTS: &str = "receipts";
const CF_TX_STATUS: &str = "tx_status";
const CF_DEPLOYER: &str = "deployer";

const ALL_CFS: &[&str] = &[
    CF_BLOCKS,
    CF_TXS,
    CF_PENDING,
    CF_ACCOUNTS,
    CF_CONTRACTS,
    CF_CONTRACT_ABI,
    CF_CONTRACT_STORAGE,
    CF_EVENTS,
    CF_HEIGHT_TO_BLOCK,
    CF_ADDR_TO_TX,
    CF_CONTRACT_TO_TX,
    CF_TX_COUNT,
    CF_STATE_NODES,
    CF_META,
    CF_RECEIPTS,
    CF_TX_STATUS,
    CF_DEPLOYER,
];

type DB = DBWithThreadMode<MultiThreaded>;

fn map_err(e: impl std::fmt::Display) -> StorageError {
    StorageError::IndexError(e.to_string())
}

fn ser<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, StorageError> {
    bincode::serialize(v).map_err(|e| StorageError::IndexError(e.to_string()))
}

fn de<T: for<'de> serde::Deserialize<'de>>(bytes: &[u8]) -> Result<T, StorageError> {
    bincode::deserialize(bytes).map_err(|e| StorageError::IndexError(e.to_string()))
}

fn height_key(h: u64) -> [u8; 8] {
    h.to_be_bytes()
}

fn state_node_key(level: u16, path: &[u8; 32]) -> Vec<u8> {
    let mut k = level.to_be_bytes().to_vec();
    k.extend_from_slice(path);
    k
}

fn addr_tx_key(addr: &PublicKey, tx_hash: &[u8; 32]) -> Vec<u8> {
    let mut k = addr.to_bytes().to_vec();
    k.extend_from_slice(tx_hash);
    k
}

fn contract_tx_key(cid: &ContractId, tx_hash: &[u8; 32]) -> Vec<u8> {
    let mut k = cid.to_bytes().to_vec();
    k.extend_from_slice(tx_hash);
    k
}

#[derive(Clone)]
pub struct RocksDbStorage {
    db: Arc<DB>,
    db_path: PathBuf,
}

impl RocksDbStorage {
    pub fn new(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        let db_path = if path.is_dir() {
            path.to_path_buf()
        } else {
            if let Some(p) = path.parent() {
                std::fs::create_dir_all(p).map_err(map_err)?;
            }
            path.to_path_buf()
        };
        std::fs::create_dir_all(&db_path).map_err(map_err)?;

        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
        opts.increase_parallelism(num_cpus());
        opts.set_max_background_jobs(4);
        opts.set_write_buffer_size(64 * 1024 * 1024); // 64MB write buffer

        // Detect existing CFs to avoid "unknown column family" error on open
        let existing_cfs = match DB::list_cf(&opts, &db_path) {
            Ok(cfs) => cfs,
            Err(_) => vec!["default".to_string()],
        };

        let all_needed: Vec<&str> = ALL_CFS.to_vec();
        let mut descriptors: Vec<ColumnFamilyDescriptor> = Vec::new();
        // Always include "default"
        descriptors.push(ColumnFamilyDescriptor::new("default", Options::default()));
        for cf in &all_needed {
            descriptors.push(ColumnFamilyDescriptor::new(*cf, cf_options()));
        }
        // Include any existing CFs not in our list (forward compatibility)
        for cf in &existing_cfs {
            if cf != "default" && !all_needed.contains(&cf.as_str()) {
                descriptors.push(ColumnFamilyDescriptor::new(cf.as_str(), Options::default()));
            }
        }

        let db = DB::open_cf_descriptors(&opts, &db_path, descriptors).map_err(map_err)?;
        Ok(Self { db: Arc::new(db), db_path })
    }

    fn cf<'a>(&'a self, name: &str) -> Result<std::sync::Arc<rocksdb::BoundColumnFamily<'a>>, StorageError> {
        self.db
            .cf_handle(name)
            .ok_or_else(|| StorageError::IndexError(format!("column family '{}' not found", name)))
    }

    fn get_raw(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let cf_handle = self.cf(cf)?;
        self.db.get_cf(&cf_handle, key).map_err(map_err)
    }

    fn put_raw(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        let cf_handle = self.cf(cf)?;
        self.db.put_cf(&cf_handle, key, value).map_err(map_err)
    }

    fn del_raw(&self, cf: &str, key: &[u8]) -> Result<(), StorageError> {
        let cf_handle = self.cf(cf)?;
        self.db.delete_cf(&cf_handle, key).map_err(map_err)
    }

    fn _increment_tx_count(&self, addr: &PublicKey) -> Result<(), StorageError> {
        let key = addr.to_bytes();
        let count = self
            .get_raw(CF_TX_COUNT, &key)?
            .map(|b| u64::from_be_bytes(b.try_into().unwrap_or([0u8; 8])))
            .unwrap_or(0);
        self.put_raw(CF_TX_COUNT, &key, &(count + 1).to_be_bytes())
    }
}

fn cf_options() -> Options {
    let mut o = Options::default();
    o.set_compression_type(rocksdb::DBCompressionType::Lz4);
    o
}

fn num_cpus() -> i32 {
    std::thread::available_parallelism().map(|n| n.get() as i32).unwrap_or(4)
}

impl Storage for RocksDbStorage {
    fn clone_storage(&self) -> Box<dyn Storage> {
        Box::new(self.clone())
    }

    // ── Blocks ────────────────────────────────────────────────────────────────

    fn put_block(&self, block: &Block) -> Result<(), StorageError> {
        let val = ser(block)?;
        self.put_raw(CF_BLOCKS, &block.hash, &val)?;
        self.put_raw(CF_HEIGHT_TO_BLOCK, &height_key(block.index), &block.hash)?;
        Ok(())
    }

    fn get_block(&self, hash: &[u8; 32]) -> Result<Option<Block>, StorageError> {
        match self.get_raw(CF_BLOCKS, hash)? {
            Some(b) => Ok(Some(de(&b)?)),
            None => Ok(None),
        }
    }

    fn get_block_checksum(&self, hash: &[u8; 32]) -> Result<Option<[u8; 32]>, StorageError> {
        match self.get_raw(CF_BLOCKS, hash)? {
            Some(b) => {
                use sha2::Digest as _;
                let sum = sha2::Sha256::digest(&b);
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&sum);
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }

    fn get_latest_block(&self) -> Result<Option<Block>, StorageError> {
        let cf = self.cf(CF_HEIGHT_TO_BLOCK)?;
        let mut iter = self.db.full_iterator_cf(&cf, rocksdb::IteratorMode::End);
        match iter.next() {
            Some(Ok((_, v))) => {
                let hash: [u8; 32] = v[..].try_into().map_err(|_| {
                    StorageError::IndexError("invalid block hash length".to_string())
                })?;
                self.get_block(&hash)
            }
            _ => Ok(None),
        }
    }

    fn get_chain_height(&self) -> Result<u64, StorageError> {
        let cf = self.cf(CF_HEIGHT_TO_BLOCK)?;
        let mut iter = self.db.full_iterator_cf(&cf, rocksdb::IteratorMode::End);
        match iter.next() {
            Some(Ok((k, _))) => {
                let arr: [u8; 8] = k[..].try_into().map_err(|_| {
                    StorageError::IndexError("invalid height key".to_string())
                })?;
                Ok(u64::from_be_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        match self.get_raw(CF_HEIGHT_TO_BLOCK, &height_key(height))? {
            Some(hash_bytes) => {
                let hash: [u8; 32] = hash_bytes[..].try_into().map_err(|_| {
                    StorageError::IndexError("invalid hash in height index".to_string())
                })?;
                self.get_block(&hash)
            }
            None => Ok(None),
        }
    }

    // ── Transactions ──────────────────────────────────────────────────────────

    fn put_transaction(&self, tx: &Transaction) -> Result<(), StorageError> {
        self.put_raw(CF_TXS, &tx.hash, &ser(tx)?)
    }

    fn get_transaction(&self, tx_hash: &[u8; 32]) -> Result<Option<Transaction>, StorageError> {
        match self.get_raw(CF_TXS, tx_hash)? {
            Some(b) => Ok(Some(de(&b)?)),
            None => Ok(None),
        }
    }

    fn get_pending_transactions(&self) -> Result<Vec<Transaction>, StorageError> {
        let cf = self.cf(CF_PENDING)?;
        let mut result = Vec::new();
        for item in self.db.full_iterator_cf(&cf, rocksdb::IteratorMode::Start) {
            let (_, v) = item.map_err(map_err)?;
            result.push(de::<Transaction>(&v)?);
        }
        Ok(result)
    }

    fn put_pending_transaction(&self, tx: &Transaction) -> Result<(), StorageError> {
        self.put_raw(CF_PENDING, &tx.hash, &ser(tx)?)
    }

    fn remove_pending_transaction(&self, tx_hash: &[u8; 32]) -> Result<(), StorageError> {
        self.del_raw(CF_PENDING, tx_hash)
    }

    fn clear_pending_transactions(&self) -> Result<(), StorageError> {
        let cf = self.cf(CF_PENDING)?;
        let keys: Vec<Box<[u8]>> = self
            .db
            .full_iterator_cf(&cf, rocksdb::IteratorMode::Start)
            .filter_map(|r| r.ok().map(|(k, _)| k))
            .collect();
        let mut batch = WriteBatch::default();
        for k in &keys {
            batch.delete_cf(&cf, k);
        }
        self.db.write(batch).map_err(map_err)
    }

    fn index_transaction(
        &self,
        tx_hash: &[u8; 32],
        _block_hash: &[u8; 32],
        _tx_index_in_block: u32,
    ) -> Result<(), StorageError> {
        // Status is set via PutTxStatus; index exists in the main tx store
        let _ = tx_hash;
        Ok(())
    }

    fn get_transaction_by_id(
        &self,
        tx_hash: &[u8; 32],
    ) -> Result<Option<(Block, Transaction)>, StorageError> {
        let tx = match self.get_transaction(tx_hash)? {
            Some(t) => t,
            None => return Ok(None),
        };
        // Find block by scanning height index (simplified — in production add a tx→block index)
        let height = self.get_chain_height()?;
        for h in (0..=height).rev() {
            if let Some(block) = self.get_block_by_height(h)? {
                if block.transactions.iter().any(|t| t.hash == *tx_hash) {
                    return Ok(Some((block, tx)));
                }
            }
        }
        Ok(None)
    }

    fn get_transaction_status(
        &self,
        tx_hash: &[u8; 32],
    ) -> Result<Option<TransactionStatus>, StorageError> {
        match self.get_raw(CF_TX_STATUS, tx_hash)? {
            Some(b) => Ok(Some(de(&b)?)),
            None => Ok(None),
        }
    }

    fn put_receipt(&self, receipt: &TransactionReceipt) -> Result<(), StorageError> {
        self.put_raw(CF_RECEIPTS, &receipt.tx_hash, &ser(receipt)?)
    }

    fn get_receipt(
        &self,
        tx_hash: &[u8; 32],
    ) -> Result<Option<TransactionReceipt>, StorageError> {
        match self.get_raw(CF_RECEIPTS, tx_hash)? {
            Some(b) => Ok(Some(de(&b)?)),
            None => Ok(None),
        }
    }

    fn get_transactions_by_block(
        &self,
        block_hash: &[u8; 32],
    ) -> Result<Vec<Transaction>, StorageError> {
        match self.get_block(block_hash)? {
            Some(b) => Ok(b.transactions),
            None => Ok(vec![]),
        }
    }

    fn get_transactions_by_address(
        &self,
        address: &PublicKey,
        limit: usize,
    ) -> Result<Vec<Transaction>, StorageError> {
        let prefix = address.to_bytes();
        let cf = self.cf(CF_ADDR_TO_TX)?;
        let mut result = Vec::new();
        for item in self.db.prefix_iterator_cf(&cf, &prefix) {
            if result.len() >= limit {
                break;
            }
            let (k, _) = item.map_err(map_err)?;
            if !k.starts_with(&prefix) {
                break;
            }
            if k.len() < 32 + 32 {
                continue;
            }
            let tx_hash: [u8; 32] = k[32..64].try_into().map_err(|_| {
                StorageError::IndexError("bad tx hash in addr index".to_string())
            })?;
            if let Some(tx) = self.get_transaction(&tx_hash)? {
                result.push(tx);
            }
        }
        Ok(result)
    }

    fn get_transactions_by_height_range(
        &self,
        from_height: u64,
        to_height: u64,
    ) -> Result<Vec<Transaction>, StorageError> {
        let mut result = Vec::new();
        for h in from_height..=to_height {
            if let Some(block) = self.get_block_by_height(h)? {
                result.extend(block.transactions);
            }
        }
        Ok(result)
    }

    fn get_block_hashes_by_height_range(
        &self,
        from_height: u64,
        to_height: u64,
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        let mut result = Vec::new();
        for h in from_height..=to_height {
            if let Some(hash_bytes) =
                self.get_raw(CF_HEIGHT_TO_BLOCK, &height_key(h))?
            {
                let hash: [u8; 32] = hash_bytes[..].try_into().map_err(|_| {
                    StorageError::IndexError("bad hash length in height index".to_string())
                })?;
                result.push(hash);
            }
        }
        Ok(result)
    }

    fn get_account_transaction_count(&self, address: &PublicKey) -> Result<u64, StorageError> {
        let key = address.to_bytes();
        Ok(self
            .get_raw(CF_TX_COUNT, &key)?
            .map(|b| u64::from_be_bytes(b.try_into().unwrap_or([0u8; 8])))
            .unwrap_or(0))
    }

    fn get_contract_transactions(
        &self,
        contract_id: &ContractId,
        limit: usize,
    ) -> Result<Vec<Transaction>, StorageError> {
        let prefix = contract_id.to_bytes();
        let cf = self.cf(CF_CONTRACT_TO_TX)?;
        let mut result = Vec::new();
        for item in self.db.prefix_iterator_cf(&cf, &prefix) {
            if result.len() >= limit {
                break;
            }
            let (k, _) = item.map_err(map_err)?;
            if !k.starts_with(&prefix) {
                break;
            }
            if k.len() < 32 + 32 {
                continue;
            }
            let tx_hash: [u8; 32] = k[32..64].try_into().map_err(|_| {
                StorageError::IndexError("bad tx hash in contract index".to_string())
            })?;
            if let Some(tx) = self.get_transaction(&tx_hash)? {
                result.push(tx);
            }
        }
        Ok(result)
    }

    // ── Accounts ──────────────────────────────────────────────────────────────

    fn put_account(&self, address: &PublicKey, account: &Account) -> Result<(), StorageError> {
        self.put_raw(CF_ACCOUNTS, &address.to_bytes(), &ser(account)?)
    }

    fn get_account(&self, address: &PublicKey) -> Result<Option<Account>, StorageError> {
        match self.get_raw(CF_ACCOUNTS, &address.to_bytes())? {
            Some(b) => Ok(Some(de(&b)?)),
            None => Ok(None),
        }
    }

    fn delete_account(&self, address: &PublicKey) -> Result<(), StorageError> {
        self.del_raw(CF_ACCOUNTS, &address.to_bytes())
    }

    fn get_all_accounts(&self) -> Result<Vec<(PublicKey, Account)>, StorageError> {
        let cf = self.cf(CF_ACCOUNTS)?;
        let mut result = Vec::new();
        for item in self.db.full_iterator_cf(&cf, rocksdb::IteratorMode::Start) {
            let (k, v) = item.map_err(map_err)?;
            if k.len() == 32 {
                let pk = PublicKey::from_bytes(
                    k[..].try_into().map_err(|_| {
                        StorageError::IndexError("bad pubkey".to_string())
                    })?,
                )
                .map_err(|e| StorageError::IndexError(e.to_string()))?;
                let account: Account = de(&v)?;
                result.push((pk, account));
            }
        }
        Ok(result)
    }

    // ── State Tree ────────────────────────────────────────────────────────────

    fn put_state_node(
        &self,
        level: u16,
        path: &[u8; 32],
        hash: &[u8; 32],
    ) -> Result<(), StorageError> {
        self.put_raw(CF_STATE_NODES, &state_node_key(level, path), hash)
    }

    fn get_state_node(
        &self,
        level: u16,
        path: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, StorageError> {
        match self.get_raw(CF_STATE_NODES, &state_node_key(level, path))? {
            Some(b) => {
                let arr: [u8; 32] = b[..].try_into().map_err(|_| {
                    StorageError::IndexError("bad state node hash length".to_string())
                })?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }

    // ── Chain State ───────────────────────────────────────────────────────────

    fn put_chain_state(&self, state: &ChainState) -> Result<(), StorageError> {
        self.put_raw(CF_META, b"chain_state", &ser(state)?)
    }

    fn get_chain_state(&self) -> Result<Option<ChainState>, StorageError> {
        match self.get_raw(CF_META, b"chain_state")? {
            Some(b) => Ok(Some(de(&b)?)),
            None => Ok(None),
        }
    }

    // ── Contract Code & ABI ───────────────────────────────────────────────────

    fn put_contract_code(
        &self,
        contract_id: &ContractId,
        wasm_bytes: &[u8],
    ) -> Result<(), StorageError> {
        self.put_raw(CF_CONTRACTS, &contract_id.to_bytes(), wasm_bytes)
    }

    fn get_contract_code(
        &self,
        contract_id: &ContractId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.get_raw(CF_CONTRACTS, &contract_id.to_bytes())
    }

    fn put_contract_abi(
        &self,
        contract_id: &ContractId,
        abi: &[u8],
    ) -> Result<(), StorageError> {
        self.put_raw(CF_CONTRACT_ABI, &contract_id.to_bytes(), abi)
    }

    fn get_contract_abi(
        &self,
        contract_id: &ContractId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.get_raw(CF_CONTRACT_ABI, &contract_id.to_bytes())
    }

    // ── Contract Storage ──────────────────────────────────────────────────────

    fn contract_storage_read(
        &self,
        contract_id: &ContractId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let mut k = contract_id.to_bytes().to_vec();
        k.extend_from_slice(key);
        self.get_raw(CF_CONTRACT_STORAGE, &k)
    }

    fn contract_storage_read_all(
        &self,
        contract_id: &ContractId,
    ) -> Result<KVList, StorageError> {
        let prefix = contract_id.to_bytes();
        let cf = self.cf(CF_CONTRACT_STORAGE)?;
        let mut result = Vec::new();
        for item in self.db.prefix_iterator_cf(&cf, &prefix) {
            let (k, v) = item.map_err(map_err)?;
            if !k.starts_with(&prefix) {
                break;
            }
            let subkey = k[prefix.len()..].to_vec();
            result.push((subkey, v.to_vec()));
        }
        Ok(result)
    }

    fn contract_storage_write(
        &self,
        contract_id: &ContractId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StorageError> {
        let mut k = contract_id.to_bytes().to_vec();
        k.extend_from_slice(key);
        self.put_raw(CF_CONTRACT_STORAGE, &k, value)
    }

    fn contract_storage_remove(
        &self,
        contract_id: &ContractId,
        key: &[u8],
    ) -> Result<(), StorageError> {
        let mut k = contract_id.to_bytes().to_vec();
        k.extend_from_slice(key);
        self.del_raw(CF_CONTRACT_STORAGE, &k)
    }

    fn get_all_contract_storage_keys(
        &self,
        contract_id: &ContractId,
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let prefix = contract_id.to_bytes();
        let cf = self.cf(CF_CONTRACT_STORAGE)?;
        let mut keys = Vec::new();
        for item in self.db.prefix_iterator_cf(&cf, &prefix) {
            let (k, _) = item.map_err(map_err)?;
            if !k.starts_with(&prefix) {
                break;
            }
            keys.push(k[prefix.len()..].to_vec());
        }
        Ok(keys)
    }

    fn put_contract_deployer(
        &self,
        contract_id: &ContractId,
        deployer: &PublicKey,
    ) -> Result<(), StorageError> {
        self.put_raw(CF_DEPLOYER, &contract_id.to_bytes(), &deployer.to_bytes())
    }

    fn get_contract_deployer(
        &self,
        contract_id: &ContractId,
    ) -> Result<Option<PublicKey>, StorageError> {
        match self.get_raw(CF_DEPLOYER, &contract_id.to_bytes())? {
            Some(b) => {
                let arr: [u8; 32] = b[..].try_into().map_err(|_| {
                    StorageError::IndexError("bad deployer key length".to_string())
                })?;
                Ok(Some(
                    PublicKey::from_bytes(&arr)
                        .map_err(|e| StorageError::IndexError(e.to_string()))?,
                ))
            }
            None => Ok(None),
        }
    }

    // ── Contract Events ───────────────────────────────────────────────────────

    fn contract_emit_event(
        &self,
        contract_id: &ContractId,
        topic: &[u8],
        data: &[u8],
    ) -> Result<(), StorageError> {
        use sha2::Digest as _;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let mut k = contract_id.to_bytes().to_vec();
        k.extend_from_slice(&ts.to_be_bytes());
        k.extend_from_slice(&sha2::Sha256::digest(topic));
        let val = ser(&(topic.to_vec(), data.to_vec()))?;
        self.put_raw(CF_EVENTS, &k, &val)
    }

    fn get_contract_events(
        &self,
        contract_id: &ContractId,
        limit: usize,
    ) -> Result<ContractEvents, StorageError> {
        let prefix = contract_id.to_bytes();
        let cf = self.cf(CF_EVENTS)?;
        let mut result = Vec::new();
        for item in self.db.prefix_iterator_cf(&cf, &prefix) {
            if result.len() >= limit {
                break;
            }
            let (k, v) = item.map_err(map_err)?;
            if !k.starts_with(&prefix) {
                break;
            }
            let (topic, data): (Vec<u8>, Vec<u8>) = de(&v)?;
            result.push((topic, data));
        }
        Ok(result)
    }

    // ── Batch ─────────────────────────────────────────────────────────────────

    fn apply_batch(&self, batch: StorageBatch) -> Result<(), StorageError> {
        let mut wb = WriteBatch::default();

        // Resolve all CF handles before building the batch (handles are Arc-wrapped)
        macro_rules! cf {
            ($name:expr) => {
                self.db.cf_handle($name).ok_or_else(|| {
                    StorageError::IndexError(format!("CF '{}' missing", $name))
                })?
            };
        }

        for op in batch.ops {
            match op {
                StorageOperation::PutBlock(k, v) => wb.put_cf(&cf!(CF_BLOCKS), &k, &v),
                StorageOperation::PutAccount(k, v) => wb.put_cf(&cf!(CF_ACCOUNTS), &k, &v),
                StorageOperation::PutChainState(_, v) => wb.put_cf(&cf!(CF_META), b"chain_state", &v),
                StorageOperation::PutTransaction(k, v) => wb.put_cf(&cf!(CF_TXS), &k, &v),
                StorageOperation::PutTxIndex(_, _) => {}
                StorageOperation::PutTxStatus(k, v) => wb.put_cf(&cf!(CF_TX_STATUS), &k, &v),
                StorageOperation::PutReceipt(k, v) => wb.put_cf(&cf!(CF_RECEIPTS), &k, &v),
                StorageOperation::PutContractCode(k, v) => wb.put_cf(&cf!(CF_CONTRACTS), &k, &v),
                StorageOperation::PutContractAbi(k, v) => wb.put_cf(&cf!(CF_CONTRACT_ABI), &k, &v),
                StorageOperation::PutContractDeployer(k, v) => wb.put_cf(&cf!(CF_DEPLOYER), &k, &v),
                StorageOperation::PutContractStorage(k, v) => wb.put_cf(&cf!(CF_CONTRACT_STORAGE), &k, &v),
                StorageOperation::PutMempool(k, v) => wb.put_cf(&cf!(CF_PENDING), &k, &v),
                StorageOperation::DeleteMempool(k) => wb.delete_cf(&cf!(CF_PENDING), &k),
                StorageOperation::DeleteTransaction(k) => wb.delete_cf(&cf!(CF_TXS), &k),
                StorageOperation::PutStateNode(k, v) => wb.put_cf(&cf!(CF_STATE_NODES), &k, &v),
                StorageOperation::DeleteAccount(k) => wb.delete_cf(&cf!(CF_ACCOUNTS), &k),
                StorageOperation::DeleteContractStorage(k) => wb.delete_cf(&cf!(CF_CONTRACT_STORAGE), &k),
                StorageOperation::PutContractEvent(k, v) => wb.put_cf(&cf!(CF_EVENTS), &k, &v),
            }
        }

        self.db.write(wb).map_err(map_err)
    }

    fn apply_rollback_log(
        &self,
        log: &crate::rollback::RollbackLog,
    ) -> Result<(), StorageError> {
        // Use the metadata-based default: re-apply the before-images as a batch
        let _ = log;
        Err(StorageError::IndexError(
            "RocksDB rollback log restore not yet supported; use snapshot recovery".to_string(),
        ))
    }

    // ── Metadata & Misc ───────────────────────────────────────────────────────

    fn get_storage_metadata(&self, key: &str) -> Result<Option<String>, StorageError> {
        match self.get_raw(CF_META, key.as_bytes())? {
            Some(b) => Ok(Some(String::from_utf8(b).map_err(|e| {
                StorageError::IndexError(e.to_string())
            })?)),
            None => Ok(None),
        }
    }

    fn set_storage_metadata(&self, key: &str, value: &str) -> Result<(), StorageError> {
        if value.is_empty() {
            self.del_raw(CF_META, key.as_bytes())
        } else {
            self.put_raw(CF_META, key.as_bytes(), value.as_bytes())
        }
    }

    fn compact(&self) -> Result<(), StorageError> {
        for cf_name in ALL_CFS {
            if let Some(cf) = self.db.cf_handle(cf_name) {
                self.db.compact_range_cf(&cf, None::<&[u8]>, None::<&[u8]>);
            }
        }
        Ok(())
    }

    fn get_storage_stats(&self) -> Result<StorageStats, StorageError> {
        let total_blocks = self.get_chain_height()?;
        let mempool_size = self
            .get_pending_transactions()
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        let dir_size = dir_size(&self.db_path);
        Ok(StorageStats {
            total_blocks,
            total_transactions: 0, // would need a counter
            total_accounts: 0,
            total_contracts: 0,
            mempool_size,
            storage_size_bytes: dir_size,
            index_count: 0,
        })
    }

    fn backup_to(&self, path: &std::path::Path) -> Result<(), StorageError> {
        std::fs::create_dir_all(path).map_err(map_err)?;
        // Flush memtables to disk, then copy SST files
        self.db.flush().map_err(map_err)?;
        let checkpoint = rocksdb::checkpoint::Checkpoint::new(&self.db).map_err(map_err)?;
        checkpoint.create_checkpoint(path).map_err(map_err)?;
        let manifest = BackupManifest {
            version: 1,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            last_block_height: self.get_chain_height().unwrap_or(0),
            last_block_hash: self
                .get_latest_block()
                .ok()
                .flatten()
                .map(|b| b.hash)
                .unwrap_or([0u8; 32]),
            backup_type: BackupType::Full,
            previous_manifest: None,
        };
        let manifest_path = path.join(BACKUP_MANIFEST_FILENAME);
        std::fs::write(
            manifest_path,
            serde_json::to_string_pretty(&manifest).map_err(map_err)?,
        )
        .map_err(map_err)?;
        Ok(())
    }

    fn restore_from(&self, path: &std::path::Path) -> Result<(), StorageError> {
        // Restoration requires reopening — copy backup into data dir
        let _ = path;
        Err(StorageError::IndexError(
            "RocksDB restore: stop the node, copy backup directory over data dir, restart".to_string(),
        ))
    }

    fn backup_incremental(
        &self,
        _base_path: &std::path::Path,
        output_path: &std::path::Path,
    ) -> Result<(), StorageError> {
        self.backup_to(output_path)
    }

    fn get_backup_manifest(
        &self,
        path: &std::path::Path,
    ) -> Result<Option<BackupManifest>, StorageError> {
        let p = path.join(BACKUP_MANIFEST_FILENAME);
        if !p.exists() {
            return Ok(None);
        }
        let data = std::fs::read_to_string(&p).map_err(map_err)?;
        Ok(Some(serde_json::from_str(&data).map_err(map_err)?))
    }
}

fn dir_size(path: &Path) -> u64 {
    walkdir_size(path)
}

fn walkdir_size(path: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(path) else {
        return 0;
    };
    rd.filter_map(|e| e.ok())
        .map(|e| {
            let p = e.path();
            if p.is_dir() {
                walkdir_size(&p)
            } else {
                p.metadata().map(|m| m.len()).unwrap_or(0)
            }
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn temp_store() -> (TempDir, RocksDbStorage) {
        let dir = TempDir::new().unwrap();
        let s = RocksDbStorage::new(dir.path()).unwrap();
        (dir, s)
    }

    fn dummy_block(height: u64) -> Block {
        use sha2::Digest as _;
        Block {
            index: height,
            hash: sha2::Sha256::digest(height.to_be_bytes()).into(),
            prev_hash: [0u8; 32],
            transactions: vec![],
            timestamp: 1_700_000_000 + height,
            state_root: [0u8; 32],
            nonce: 0,
            quorum_signatures: vec![],
            metadata: None,
            total_gas_used: 0,
            signer: None,
            signature: None,
        }
    }

    #[test]
    fn test_put_get_block() {
        let (_dir, s) = temp_store();
        let block = dummy_block(1);
        s.put_block(&block).unwrap();
        let got = s.get_block(&block.hash).unwrap().unwrap();
        assert_eq!(got.index, 1);
    }

    #[test]
    fn test_latest_block_and_height() {
        let (_dir, s) = temp_store();
        assert!(s.get_latest_block().unwrap().is_none());
        s.put_block(&dummy_block(0)).unwrap();
        s.put_block(&dummy_block(1)).unwrap();
        s.put_block(&dummy_block(2)).unwrap();
        assert_eq!(s.get_chain_height().unwrap(), 2);
        assert_eq!(s.get_latest_block().unwrap().unwrap().index, 2);
    }

    #[test]
    fn test_chain_state_roundtrip() {
        let (_dir, s) = temp_store();
        let state = ChainState {
            latest_block_hash: [42u8; 32],
            latest_block_index: 99,
            accounts_root_hash: [1u8; 32],
            total_supply: 1_000_000,
        };
        s.put_chain_state(&state).unwrap();
        let got = s.get_chain_state().unwrap().unwrap();
        assert_eq!(got.latest_block_index, 99);
    }

    #[test]
    fn test_metadata_roundtrip() {
        let (_dir, s) = temp_store();
        s.set_storage_metadata("test_key", "hello world").unwrap();
        assert_eq!(
            s.get_storage_metadata("test_key").unwrap().as_deref(),
            Some("hello world")
        );
        s.set_storage_metadata("test_key", "").unwrap();
        assert!(s.get_storage_metadata("test_key").unwrap().is_none());
    }

    #[test]
    fn test_contract_storage() {
        let (_dir, s) = temp_store();
        let cid = ContractId::from_bytes(&[3u8; 32]);
        s.contract_storage_write(&cid, b"counter", b"\x05\x00\x00\x00\x00\x00\x00\x00")
            .unwrap();
        let val = s.contract_storage_read(&cid, b"counter").unwrap().unwrap();
        assert_eq!(val, b"\x05\x00\x00\x00\x00\x00\x00\x00");
        s.contract_storage_remove(&cid, b"counter").unwrap();
        assert!(s.contract_storage_read(&cid, b"counter").unwrap().is_none());
    }

    #[test]
    fn test_apply_batch() {
        let (_dir, s) = temp_store();
        let block = dummy_block(5);
        let batch = StorageBatch {
            ops: vec![StorageOperation::PutBlock(
                block.hash.to_vec(),
                bincode::serialize(&block).unwrap(),
            )],
        };
        s.apply_batch(batch).unwrap();
        assert!(s.get_block(&block.hash).unwrap().is_some());
    }

    #[test]
    fn test_state_node() {
        let (_dir, s) = temp_store();
        let path = [7u8; 32];
        let hash = [9u8; 32];
        s.put_state_node(3, &path, &hash).unwrap();
        assert_eq!(s.get_state_node(3, &path).unwrap(), Some(hash));
        assert!(s.get_state_node(4, &path).unwrap().is_none());
    }
}
