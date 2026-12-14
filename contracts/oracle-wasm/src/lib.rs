/// BaaLS Oracle WASM Contract — Phase K
///
/// Deployed to the BaaLS ledger as the on-chain oracle state machine.
/// Handles two operations:
///   - `record(ptr, len) -> i32`  : store a signed OracleAttestation in contract storage
///   - `query(ptr, len) -> i32`   : read an attestation by chain_id + address, write to memory
///
/// BaaLS calls these as: fn method(ptr: i32, len: i32) -> i32
///   - ptr/len point to bincode-serialized Vec<Vec<u8>> at WASM memory offset 0
///   - return value is bytes written to WASM memory at offset 0 (0 = ok, -1 = error)
///
/// Host functions available (imported from "env"):
///   baals_storage_write(key_ptr, key_len, value_ptr, value_len) -> i32
///   baals_storage_read(key_ptr, key_len, value_ptr, value_len_cap) -> i32
///   baals_get_block_index() -> u64
///   baals_verify_signature(pubkey_ptr, pubkey_len, msg_ptr, msg_len, sig_ptr, sig_len) -> i32

use serde::{Deserialize, Serialize};

// ─── Host Function Imports ───────────────────────────────────────────────────
//
// When compiling to WASM: use extern "C" imports from the BaaLS runtime.
// When compiling natively (tests): use no-op stubs so the linker is satisfied.

// The runtime registers these under the "env" module (src/contracts.rs `func_wrap("env", ...)`).
// Naming it here keeps them as imports: newer rustc no longer links wasm32 with undefined symbols.
#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    fn baals_storage_write(
        key_ptr: i32,
        key_len: i32,
        value_ptr: i32,
        value_len: i32,
    ) -> i32;

    fn baals_storage_read(
        key_ptr: i32,
        key_len: i32,
        value_ptr: i32,
        value_len_cap: i32,
    ) -> i32;

    fn baals_get_block_index() -> u64;

    fn baals_verify_signature(
        pubkey_ptr: i32,
        pubkey_len: i32,
        msg_ptr: i32,
        msg_len: i32,
        sig_ptr: i32,
        sig_len: i32,
    ) -> i32;
}

/// Native stubs for host functions — used during `cargo test` (non-WASM target).
#[cfg(not(target_arch = "wasm32"))]
unsafe fn baals_storage_write(_kp: i32, _kl: i32, _vp: i32, _vl: i32) -> i32 { 0 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn baals_storage_read(_kp: i32, _kl: i32, _vp: i32, _cap: i32) -> i32 { -1 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn baals_get_block_index() -> u64 { 0 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn baals_verify_signature(_pkp: i32, _pkl: i32, _mp: i32, _ml: i32, _sp: i32, _sl: i32) -> i32 { 0 }

// ─── Types ────────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DormancyProof {
    pub version: String,
    pub chain_id: String,
    pub address: String,
    pub dormant_since_block: u64,
    pub current_block: u64,
    pub threshold_blocks: u64,
    pub signer_pubkey: Option<String>,
    pub signature: Option<String>,
    pub evm_wallet: Option<String>,
    #[serde(default)]
    pub claim_type: u8,
    #[serde(default)]
    pub confidence_tier: u8,
    pub source_tx_hash: Option<String>,
    #[serde(default)]
    pub zk_proof: Option<String>,
    #[serde(default)]
    pub public_inputs: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct OracleAttestation {
    pub proof: DormancyProof,
    pub baals_pubkey: String,
    pub baals_signature: String,
    pub attested_at_block: u64,
    #[serde(default)]
    pub baals_block_hash: String,
    #[serde(default)]
    pub attestation_id: String,
    pub claim_id: Option<String>,
    pub evm_tx_hash: Option<String>,
    pub baals_tx_hash: Option<String>,
    pub proof_hash: Option<String>,
    pub status: String,
    pub created_at: u64,
    pub submitted_at: Option<u64>,
    pub error: Option<String>,
}

impl DormancyProof {
    pub fn canonical_message(&self) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(self.version.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(self.chain_id.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(self.address.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(&self.dormant_since_block.to_be_bytes());
        msg.extend_from_slice(&self.current_block.to_be_bytes());
        msg.extend_from_slice(&self.threshold_blocks.to_be_bytes());
        msg
    }
}

struct RecordInput {
    chain_id: String,
    address: String,
    attestation_json: String,
}

struct QueryInput {
    chain_id: String,
    address: String,
}

// ─── Storage key helpers ──────────────────────────────────────────────────────

fn attestation_key(chain_id: &str, address: &str) -> Vec<u8> {
    format!("oracle:attest:{}:{}", chain_id, address).into_bytes()
}

fn chain_index_key(chain_id: &str) -> Vec<u8> {
    format!("oracle:index:{}", chain_id).into_bytes()
}

fn chains_key() -> &'static [u8] {
    b"oracle:chains"
}

// ─── Memory helpers ───────────────────────────────────────────────────────────

/// Read args from WASM memory at (ptr, len) and bincode-decode as Vec<Vec<u8>>.
fn read_args(ptr: i32, len: i32) -> Option<Vec<Vec<u8>>> {
    if len <= 0 || ptr < 0 {
        return None;
    }
    let mem = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    bincode::deserialize::<Vec<Vec<u8>>>(mem).ok()
}

/// Write bytes to WASM memory at offset 0, return number of bytes written.
fn write_output(data: &[u8]) -> i32 {
    if data.is_empty() {
        return 0;
    }
    unsafe {
        let dst = std::hint::black_box(0usize) as *mut u8;
        std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
    }
    data.len() as i32
}

// ─── Storage wrappers ─────────────────────────────────────────────────────────

fn storage_write(key: &[u8], value: &[u8]) -> bool {
    let ret = unsafe {
        baals_storage_write(
            key.as_ptr() as i32,
            key.len() as i32,
            value.as_ptr() as i32,
            value.len() as i32,
        )
    };
    ret >= 0
}

fn storage_read(key: &[u8]) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 65536];
    let n = unsafe {
        baals_storage_read(
            key.as_ptr() as i32,
            key.len() as i32,
            buf.as_mut_ptr() as i32,
            buf.len() as i32,
        )
    };
    if n > 0 {
        buf.truncate(n as usize);
        Some(buf)
    } else {
        None
    }
}

// ─── Custom Floating-Point-Free JSON Parser ──────────────────────────────────

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    // Booleans must parse so documents containing them are accepted; no caller reads the value yet.
    Bool(#[allow(dead_code)] bool),
    Int(u64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
    chars: std::str::Chars<'a>,
    peeked: Option<char>,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        let mut p = JsonParser { chars: s.chars(), peeked: None };
        p.next();
        p
    }

    fn next(&mut self) -> Option<char> {
        let prev = self.peeked;
        self.peeked = self.chars.next();
        prev
    }

    fn peek(&self) -> Option<char> {
        self.peeked
    }

    fn skip_whitespace(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_whitespace() {
                self.next();
            } else {
                break;
            }
        }
    }

    fn parse_val(&mut self) -> Option<JsonVal> {
        self.skip_whitespace();
        let c = self.peek()?;
        match c {
            '{' => self.parse_object(),
            '[' => self.parse_array(),
            '"' => self.parse_string(),
            't' | 'f' => self.parse_bool(),
            'n' => self.parse_null(),
            '-' | '0'..='9' => self.parse_number(),
            _ => None,
        }
    }

    fn parse_object(&mut self) -> Option<JsonVal> {
        self.next(); // '{'
        let mut obj = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some('}') {
            self.next();
            return Some(JsonVal::Object(obj));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some('"') {
                return None;
            }
            let key = match self.parse_string()? {
                JsonVal::Str(s) => s,
                _ => return None,
            };
            self.skip_whitespace();
            if self.next() != Some(':') {
                return None;
            }
            let val = self.parse_val()?;
            obj.push((key, val));
            self.skip_whitespace();
            match self.next() {
                Some(',') => {}
                Some('}') => break,
                _ => return None,
            }
        }
        Some(JsonVal::Object(obj))
    }

    fn parse_array(&mut self) -> Option<JsonVal> {
        self.next(); // '['
        let mut arr = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(']') {
            self.next();
            return Some(JsonVal::Array(arr));
        }
        loop {
            let val = self.parse_val()?;
            arr.push(val);
            self.skip_whitespace();
            match self.next() {
                Some(',') => {}
                Some(']') => break,
                _ => return None,
            }
        }
        Some(JsonVal::Array(arr))
    }

    fn parse_string(&mut self) -> Option<JsonVal> {
        self.next(); // '"'
        let mut s = String::new();
        loop {
            let c = self.next()?;
            if c == '"' {
                break;
            } else if c == '\\' {
                let esc = self.next()?;
                match esc {
                    '"' => s.push('"'),
                    '\\' => s.push('\\'),
                    '/' => s.push('/'),
                    'b' => s.push('\x08'),
                    'f' => s.push('\x0c'),
                    'n' => s.push('\n'),
                    'r' => s.push('\r'),
                    't' => s.push('\t'),
                    'u' => {
                        let mut hex = String::new();
                        for _ in 0..4 {
                            hex.push(self.next()?);
                        }
                        let code = u16::from_str_radix(&hex, 16).ok()?;
                        let c_char = char::from_u32(code as u32)?;
                        s.push(c_char);
                    }
                    _ => return None,
                }
            } else {
                s.push(c);
            }
        }
        Some(JsonVal::Str(s))
    }

    fn parse_bool(&mut self) -> Option<JsonVal> {
        let mut s = String::new();
        while let Some(c) = self.peek() {
            if c.is_alphabetic() {
                s.push(self.next().unwrap());
            } else {
                break;
            }
        }
        if s == "true" {
            Some(JsonVal::Bool(true))
        } else if s == "false" {
            Some(JsonVal::Bool(false))
        } else {
            None
        }
    }

    fn parse_null(&mut self) -> Option<JsonVal> {
        for expected in ['n', 'u', 'l', 'l'] {
            if self.next() != Some(expected) {
                return None;
            }
        }
        Some(JsonVal::Null)
    }

    fn parse_number(&mut self) -> Option<JsonVal> {
        let mut negative = false;
        if self.peek() == Some('-') {
            self.next();
            negative = true;
        }
        let mut val: u64 = 0;
        let mut has_digits = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                let d = c.to_digit(10).unwrap() as u64;
                val = val.checked_mul(10)?.checked_add(d)?;
                has_digits = true;
                self.next();
            } else {
                break;
            }
        }
        if !has_digits {
            return None;
        }
        if self.peek() == Some('.') || self.peek() == Some('e') || self.peek() == Some('E') {
            return None;
        }
        if negative {
            return None;
        }
        Some(JsonVal::Int(val))
    }
}

impl JsonVal {
    fn get_field(&self, key: &str) -> Option<&JsonVal> {
        if let JsonVal::Object(obj) = self {
            for (k, v) in obj {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    fn as_str(&self) -> Option<&str> {
        if let JsonVal::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }

    fn as_u64(&self) -> Option<u64> {
        if let JsonVal::Int(i) = self {
            Some(*i)
        } else {
            None
        }
    }
}

fn parse_record_input(json_str: &str) -> Option<RecordInput> {
    let mut parser = JsonParser::new(json_str);
    let val = parser.parse_val()?;
    let chain_id = val.get_field("chain_id")?.as_str()?.to_string();
    let address = val.get_field("address")?.as_str()?.to_string();
    let attestation_json = val.get_field("attestation_json")?.as_str()?.to_string();
    Some(RecordInput { chain_id, address, attestation_json })
}

fn parse_query_input(json_str: &str) -> Option<QueryInput> {
    let mut parser = JsonParser::new(json_str);
    let val = parser.parse_val()?;
    let chain_id = val.get_field("chain_id")?.as_str()?.to_string();
    let address = val.get_field("address")?.as_str()?.to_string();
    Some(QueryInput { chain_id, address })
}

fn parse_oracle_attestation(json_str: &str) -> Option<OracleAttestation> {
    let mut parser = JsonParser::new(json_str);
    let val = parser.parse_val()?;
    
    let proof_val = val.get_field("proof")?;
    let version = proof_val.get_field("version")?.as_str()?.to_string();
    let chain_id = proof_val.get_field("chain_id")?.as_str()?.to_string();
    let address = proof_val.get_field("address")?.as_str()?.to_string();
    let dormant_since_block = proof_val.get_field("dormant_since_block")?.as_u64()?;
    let current_block = proof_val.get_field("current_block")?.as_u64()?;
    let threshold_blocks = proof_val.get_field("threshold_blocks")?.as_u64()?;
    
    let signer_pubkey = proof_val.get_field("signer_pubkey").and_then(|v| v.as_str()).map(|s| s.to_string());
    let signature = proof_val.get_field("signature").and_then(|v| v.as_str()).map(|s| s.to_string());
    let evm_wallet = proof_val.get_field("evm_wallet").and_then(|v| v.as_str()).map(|s| s.to_string());
    
    let claim_type = proof_val.get_field("claim_type").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
    let confidence_tier = proof_val.get_field("confidence_tier").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
    let source_tx_hash = proof_val.get_field("source_tx_hash").and_then(|v| v.as_str()).map(|s| s.to_string());
    let zk_proof = proof_val.get_field("zk_proof").and_then(|v| v.as_str()).map(|s| s.to_string());
    let public_inputs = proof_val.get_field("public_inputs").and_then(|v| v.as_str()).map(|s| s.to_string());

    let baals_pubkey = val.get_field("baals_pubkey")?.as_str()?.to_string();
    let baals_signature = val.get_field("baals_signature")?.as_str()?.to_string();
    let attested_at_block = val.get_field("attested_at_block")?.as_u64()?;
    let baals_block_hash = val.get_field("baals_block_hash").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    let attestation_id = val.get_field("attestation_id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    
    let claim_id = val.get_field("claim_id").and_then(|v| v.as_str()).map(|s| s.to_string());
    let evm_tx_hash = val.get_field("evm_tx_hash").and_then(|v| v.as_str()).map(|s| s.to_string());
    let baals_tx_hash = val.get_field("baals_tx_hash").and_then(|v| v.as_str()).map(|s| s.to_string());
    let proof_hash = val.get_field("proof_hash").and_then(|v| v.as_str()).map(|s| s.to_string());
    let status = val.get_field("status")?.as_str()?.to_string();
    let created_at = val.get_field("created_at")?.as_u64()?;
    let submitted_at = val.get_field("submitted_at").and_then(|v| v.as_u64());
    let error = val.get_field("error").and_then(|v| v.as_str()).map(|s| s.to_string());

    Some(OracleAttestation {
        proof: DormancyProof {
            version,
            chain_id,
            address,
            dormant_since_block,
            current_block,
            threshold_blocks,
            signer_pubkey,
            signature,
            evm_wallet,
            claim_type,
            confidence_tier,
            source_tx_hash,
            zk_proof,
            public_inputs,
        },
        baals_pubkey,
        baals_signature,
        attested_at_block,
        baals_block_hash,
        attestation_id,
        claim_id,
        evm_tx_hash,
        baals_tx_hash,
        proof_hash,
        status,
        created_at,
        submitted_at,
        error,
    })
}

// ─── Signature verification helpers ──────────────────────────────────────────

fn verify_signature(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let ret = unsafe {
        baals_verify_signature(
            pubkey.as_ptr() as i32,
            pubkey.len() as i32,
            msg.as_ptr() as i32,
            msg.len() as i32,
            sig.as_ptr() as i32,
            sig.len() as i32,
        )
    };
    ret == 1
}

fn verify_signature_hex(pubkey_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let pubkey = match hex::decode(pubkey_hex) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let sig = match hex::decode(sig_hex) {
        Ok(b) => b,
        Err(_) => return false,
    };
    if pubkey.len() != 32 || sig.len() != 64 {
        return false;
    }
    verify_signature(&pubkey, msg, &sig)
}

// ─── Contract Methods ─────────────────────────────────────────────────────────

/// record(ptr, len) — store a BaaLS-signed OracleAttestation in contract storage.
///
/// Args[0]: JSON-encoded RecordInput { chain_id, address, attestation_json }
/// Returns: 0 on success written to memory, -1 on error.
#[no_mangle]
pub extern "C" fn record(ptr: i32, len: i32) -> i32 {
    let args = match read_args(ptr, len) {
        Some(a) => a,
        None => return -1,
    };

    let input_bytes = match args.first() {
        Some(b) => b,
        None => return -1,
    };

    let input_str = match std::str::from_utf8(input_bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };

    let input = match parse_record_input(input_str) {
        Some(v) => v,
        None => return -1,
    };

    if input.chain_id.is_empty() || input.address.is_empty() || input.attestation_json.is_empty() {
        return -1;
    }

    // Validate attestation_json is valid JSON and parses into OracleAttestation
    let attestation = match parse_oracle_attestation(&input.attestation_json) {
        Some(v) => v,
        None => return -1,
    };

    // Ensure attestation metadata matches RecordInput request
    if attestation.proof.chain_id != input.chain_id || attestation.proof.address != input.address {
        return -1;
    }

    // 1. Verify BaaLS signature over canonical message
    let canonical_msg = attestation.proof.canonical_message();
    if !verify_signature_hex(&attestation.baals_pubkey, &canonical_msg, &attestation.baals_signature) {
        return -1;
    }

    // 2. Verify ChronoNode signature if signer_pubkey or signature is present
    if attestation.proof.signer_pubkey.is_some() || attestation.proof.signature.is_some() {
        let pk = match &attestation.proof.signer_pubkey {
            Some(s) => s,
            None => return -1,
        };
        let sig = match &attestation.proof.signature {
            Some(s) => s,
            None => return -1,
        };
        if !verify_signature_hex(pk, &canonical_msg, sig) {
            return -1;
        }
    }

    if attestation.proof.current_block < attestation.proof.dormant_since_block {
        return -1;
    }
    let dormant_blocks = attestation.proof.current_block - attestation.proof.dormant_since_block;
    if dormant_blocks < attestation.proof.threshold_blocks {
        return -1;
    }

    // Write attestation
    let key = attestation_key(&input.chain_id, &input.address);
    if !storage_write(&key, input.attestation_json.as_bytes()) {
        return -1;
    }

    // Update chain address index
    let idx_key = chain_index_key(&input.chain_id);
    
    // We parse the stored address index JSON
    let mut addresses = Vec::new();
    if let Some(raw) = storage_read(&idx_key) {
        if let Ok(raw_str) = std::str::from_utf8(&raw) {
            let mut parser = JsonParser::new(raw_str);
            if let Some(JsonVal::Array(arr)) = parser.parse_val() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        addresses.push(s.to_string());
                    }
                }
            }
        }
    }
    
    if !addresses.contains(&input.address) {
        addresses.push(input.address.clone());
        // Manually format a simple JSON string array to avoid serde_json's float opcodes
        let mut idx_val = String::new();
        idx_val.push('[');
        for (i, addr) in addresses.iter().enumerate() {
            if i > 0 {
                idx_val.push(',');
            }
            idx_val.push('"');
            idx_val.push_str(addr);
            idx_val.push('"');
        }
        idx_val.push(']');
        
        if !storage_write(&idx_key, idx_val.as_bytes()) {
            return -1;
        }
    }

    // Update global chain registry for submitter discovery.
    let mut chains = Vec::new();
    let c_key = chains_key();
    if let Some(raw) = storage_read(c_key) {
        if let Ok(raw_str) = std::str::from_utf8(&raw) {
            let mut parser = JsonParser::new(raw_str);
            if let Some(JsonVal::Array(arr)) = parser.parse_val() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        chains.push(s.to_string());
                    }
                }
            }
        }
    }

    if !chains.contains(&input.chain_id) {
        chains.push(input.chain_id.clone());
        let mut chains_val = String::new();
        chains_val.push('[');
        for (i, c) in chains.iter().enumerate() {
            if i > 0 {
                chains_val.push(',');
            }
            chains_val.push('"');
            chains_val.push_str(c);
            chains_val.push('"');
        }
        chains_val.push(']');

        if !storage_write(c_key, chains_val.as_bytes()) {
            return -1;
        }
    }

    // Write block index metadata
    let block_idx = unsafe { baals_get_block_index() };
    let meta_key = format!("oracle:meta:{}:{}", input.chain_id, input.address).into_bytes();
    let meta_val = block_idx.to_be_bytes();
    storage_write(&meta_key, &meta_val);

    let ok = b"ok";
    write_output(ok)
}

/// query(ptr, len) — retrieve a stored OracleAttestation by chain_id + address.
///
/// Args[0]: JSON-encoded QueryInput { chain_id, address }
/// Returns: bytes of attestation JSON written to memory at offset 0, or -1 if not found.
#[no_mangle]
pub extern "C" fn query(ptr: i32, len: i32) -> i32 {
    let args = match read_args(ptr, len) {
        Some(a) => a,
        None => return -1,
    };

    let input_bytes = match args.first() {
        Some(b) => b,
        None => return -1,
    };

    let input_str = match std::str::from_utf8(input_bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };

    let input = match parse_query_input(input_str) {
        Some(v) => v,
        None => return -1,
    };

    let key = attestation_key(&input.chain_id, &input.address);
    match storage_read(&key) {
        Some(val) => write_output(&val),
        None => -1,
    }
}

/// list(ptr, len) — list all attested addresses for a chain.
///
/// Args[0]: chain_id as UTF-8 bytes
/// Returns: JSON array of address strings written to memory, or -1.
#[no_mangle]
pub extern "C" fn list(ptr: i32, len: i32) -> i32 {
    let args = match read_args(ptr, len) {
        Some(a) => a,
        None => return -1,
    };

    let chain_id_bytes = match args.first() {
        Some(b) => b,
        None => return -1,
    };
    let chain_id = match std::str::from_utf8(chain_id_bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };

    let idx_key = chain_index_key(chain_id);
    let mut addresses = Vec::new();
    if let Some(raw) = storage_read(&idx_key) {
        if let Ok(raw_str) = std::str::from_utf8(&raw) {
            let mut parser = JsonParser::new(raw_str);
            if let Some(JsonVal::Array(arr)) = parser.parse_val() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        addresses.push(s.to_string());
                    }
                }
            }
        }
    }

    let mut json = String::new();
    json.push('[');
    for (i, addr) in addresses.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push('"');
        json.push_str(addr);
        json.push('"');
    }
    json.push(']');

    write_output(json.as_bytes())
}

// ─── Tests ────────────────────────────────────────────────────────────────────
// record/query/list are not tested natively because write_output writes to
// WASM linear memory address 0. Pure logic functions are fully covered below.

#[cfg(test)]
mod tests {
    use super::*;

    fn dormancy_proof_fixture() -> DormancyProof {
        DormancyProof {
            version: "chrononode:dormancy:v1".to_string(),
            chain_id: "bitcoin-light".to_string(),
            address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            dormant_since_block: 500_000,
            current_block: 526_280,
            threshold_blocks: 26_280,
            signer_pubkey: Some("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c".to_string()),
            signature: Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string()),
            evm_wallet: Some("0x42060A5Fc138ee019BC3F777B51c6490A1b881f0".to_string()),
            claim_type: 4,
            confidence_tier: 7,
            source_tx_hash: None,
            zk_proof: None,
            public_inputs: None,
        }
    }

    fn attestation_fixture() -> OracleAttestation {
        OracleAttestation {
            proof: dormancy_proof_fixture(),
            baals_pubkey: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string(),
            baals_signature: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
            attested_at_block: 92_000,
            baals_block_hash: "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
            attestation_id: "attest-001".to_string(),
            claim_id: None,
            evm_tx_hash: None,
            baals_tx_hash: None,
            proof_hash: None,
            status: "attested".to_string(),
            created_at: 1_700_000_000,
            submitted_at: None,
            error: None,
        }
    }

    // ── canonical_message ──────────────────────────────────────────────────────
    // Note: canonical_message encodes block numbers as big-endian u64 bytes
    // (binary, not decimal strings), so the full output is NOT valid UTF-8.

    #[test]
    fn canonical_message_prefix_is_utf8() {
        let p = dormancy_proof_fixture();
        let msg = p.canonical_message();
        // The text prefix ("chrononode:dormancy:v1:bitcoin-light:1A1z...:")
        let expected_prefix = b"chrononode:dormancy:v1:bitcoin-light:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa:";
        assert!(
            msg.starts_with(expected_prefix),
            "canonical_message does not start with expected prefix: {:?}",
            &msg[..expected_prefix.len().min(msg.len())]
        );
    }

    #[test]
    fn canonical_message_contains_block_numbers_as_be_bytes() {
        let p = dormancy_proof_fixture();
        let msg = p.canonical_message();
        // After the string prefix: 8 bytes dormant_since, 8 bytes current, 8 bytes threshold
        let dormant_bytes = 500_000u64.to_be_bytes();
        let current_bytes = 526_280u64.to_be_bytes();
        let threshold_bytes = 26_280u64.to_be_bytes();
        let mut expected_tail = Vec::new();
        expected_tail.extend_from_slice(&dormant_bytes);
        expected_tail.extend_from_slice(&current_bytes);
        expected_tail.extend_from_slice(&threshold_bytes);
        assert!(
            msg.ends_with(&expected_tail),
            "canonical_message tail does not match expected BE-encoded block numbers"
        );
    }

    #[test]
    fn canonical_message_changes_with_chain() {
        let mut p = dormancy_proof_fixture();
        let m1 = p.canonical_message();
        p.chain_id = "dogecoin".to_string();
        let m2 = p.canonical_message();
        assert_ne!(m1, m2);
    }

    #[test]
    fn canonical_message_changes_with_block() {
        let mut p = dormancy_proof_fixture();
        let m1 = p.canonical_message();
        p.dormant_since_block = 400_000;
        let m2 = p.canonical_message();
        assert_ne!(m1, m2);
    }

    // ── Key generation ─────────────────────────────────────────────────────────

    #[test]
    fn attestation_key_includes_chain_and_address() {
        let key = attestation_key("bitcoin-light", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        let key_str = std::str::from_utf8(&key).unwrap();
        assert!(key_str.contains("bitcoin-light"));
        assert!(key_str.contains("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
    }

    #[test]
    fn attestation_keys_differ_by_chain() {
        let k1 = attestation_key("bitcoin-light", "1A1zP1eP5");
        let k2 = attestation_key("dogecoin", "1A1zP1eP5");
        assert_ne!(k1, k2);
    }

    #[test]
    fn chain_index_key_is_deterministic() {
        let k1 = chain_index_key("bitcoin-light");
        let k2 = chain_index_key("bitcoin-light");
        assert_eq!(k1, k2);
    }

    #[test]
    fn chain_index_key_differs_by_chain() {
        assert_ne!(chain_index_key("bitcoin-light"), chain_index_key("dogecoin"));
    }

    // ── JSON parsing ───────────────────────────────────────────────────────────

    #[test]
    fn parse_record_input_valid() {
        let attest_json = serde_json::to_string(&attestation_fixture()).unwrap();
        let input_json = format!(
            r#"{{"chain_id":"bitcoin-light","address":"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa","attestation_json":{}}}"#,
            serde_json::to_string(&attest_json).unwrap()
        );
        let parsed = parse_record_input(&input_json);
        assert!(parsed.is_some(), "parse_record_input returned None for valid input");
        let input = parsed.unwrap();
        assert_eq!(input.chain_id, "bitcoin-light");
        assert_eq!(input.address, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    }

    #[test]
    fn parse_record_input_missing_field_returns_none() {
        let bad = r#"{"chain_id":"bitcoin-light","address":"addr"}"#;
        assert!(parse_record_input(bad).is_none());
    }

    #[test]
    fn parse_oracle_attestation_valid() {
        let attest = attestation_fixture();
        let json = serde_json::to_string(&attest).unwrap();
        let parsed = parse_oracle_attestation(&json);
        assert!(parsed.is_some());
        let a = parsed.unwrap();
        assert_eq!(a.proof.chain_id, "bitcoin-light");
        assert_eq!(a.status, "attested");
        assert_eq!(a.attested_at_block, 92_000);
    }

    #[test]
    fn parse_oracle_attestation_invalid_json_returns_none() {
        assert!(parse_oracle_attestation("{not_json}").is_none());
        assert!(parse_oracle_attestation("").is_none());
    }

    // ── verify_signature_hex ───────────────────────────────────────────────────

    #[test]
    fn verify_signature_hex_rejects_bad_hex() {
        // Non-hex strings should return false without calling host
        assert!(!verify_signature_hex("gg", b"msg", "deadbeef00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"));
    }

    #[test]
    fn verify_signature_hex_rejects_wrong_pubkey_length() {
        // pubkey must be 32 bytes (64 hex chars), sig must be 64 bytes (128 hex chars)
        let short_pk = "abcd1234";
        let valid_sig = "a".repeat(128);
        assert!(!verify_signature_hex(short_pk, b"msg", &valid_sig));
    }

    #[test]
    fn verify_signature_hex_rejects_wrong_sig_length() {
        let valid_pk = "a".repeat(64);
        let short_sig = "deadbeef";
        assert!(!verify_signature_hex(&valid_pk, b"msg", &short_sig));
    }
}
