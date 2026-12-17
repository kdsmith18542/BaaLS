//! `baals_view_contract`: read-only calls into another contract that return
//! its output.

use baals::*;
use tempfile::TempDir;

const CALLEE: [u8; 32] = [0x07; 32];

/// `get` returns 8 bytes (u64 LE 1234); `write` tries a storage write and
/// returns the host's status as one i32; `fail` traps.
const CALLEE_WAT: &str = r#"(module
  (import "env" "baals_storage_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "get") (param i32 i32) (result i32)
    (i64.store (i32.const 0) (i64.const 1234))
    (i32.const 8))
  (func (export "write") (param i32 i32) (result i32)
    (i32.store (i32.const 0)
      (call $write (i32.const 100) (i32.const 1) (i32.const 100) (i32.const 1)))
    (i32.const 4))
  (func (export "fail") (param i32 i32) (result i32)
    unreachable))"#;

/// `main` views `method` on the callee with an `out_cap`-byte buffer and
/// returns [status i32][output...].
fn caller_wat(method: &str, out_cap: i32) -> String {
    let callee: String = CALLEE.iter().map(|b| format!("\\{b:02x}")).collect();
    format!(
        r#"(module
  (import "env" "baals_view_contract"
    (func $view (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "{callee}")
  (data (i32.const 2048) "{method}")
  (data (i32.const 3072) "\00\00\00\00\00\00\00\00")
  (func (export "main") (param i32 i32) (result i32)
    (local $n i32)
    (local.set $n
      (call $view (i32.const 1024) (i32.const 32)
                  (i32.const 2048) (i32.const {method_len})
                  (i32.const 3072) (i32.const 8)
                  (i32.const 4) (i32.const {out_cap})))
    (i32.store (i32.const 0) (local.get $n))
    (if (result i32) (i32.gt_s (local.get $n) (i32.const 0))
      (then (i32.add (local.get $n) (i32.const 4)))
      (else (i32.const 4)))))"#,
        method_len = method.len(),
    )
}

fn view(method: &str, out_cap: i32) -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let storage = SledStorage::new(dir.path()).unwrap();
    let engine = BaaLSContractEngine::new(storage.clone()).unwrap();
    let callee = ContractId::from_bytes(&CALLEE);
    storage.put_contract_code(&callee, &wat::parse_str(CALLEE_WAT).unwrap()).unwrap();
    let caller = ContractId::from_bytes(&[0x42; 32]);
    storage
        .put_contract_code(&caller, &wat::parse_str(caller_wat(method, out_cap)).unwrap())
        .unwrap();
    // `query_contract` runs `main` read-only: views are allowed there too.
    engine.query_contract(&caller, "main", &[], &storage, 1, 1).unwrap()
}

fn status(output: &[u8]) -> i32 {
    i32::from_le_bytes(output[..4].try_into().unwrap())
}

#[test]
fn a_view_returns_the_callee_output() {
    let output = view("get", 64);
    assert_eq!(status(&output), 8);
    assert_eq!(&output[4..12], &1234u64.to_le_bytes());
}

#[test]
fn the_callee_runs_read_only() {
    let output = view("write", 64);
    assert_eq!(status(&output), 4);
    assert_eq!(i32::from_le_bytes(output[4..8].try_into().unwrap()), -1);
}

#[test]
fn small_buffers_failures_and_missing_methods_are_reported() {
    assert_eq!(status(&view("get", 4)), -2, "output larger than the buffer");
    assert_eq!(status(&view("fail", 64)), -1, "callee trapped");
    assert_eq!(status(&view("missing", 64)), -1, "no such export");
}
