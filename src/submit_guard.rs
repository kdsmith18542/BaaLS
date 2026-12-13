//! Off-chain spending limits in front of the BaaLS EVM signing keys.
//!
//! The hub contracts already cap what a role key can mint, but those caps only
//! bound a *stolen* key. This module bounds what a *running node* will ask its
//! own key to sign: a per-transaction amount, a rolling-window total and a
//! rolling-window transaction count. Every amount is counted before the
//! transaction is signed, and the running totals are persisted so a restart
//! cannot hand the node a fresh budget.
//!
//! The limiter fails closed: if any limit is unset (zero), or the state file
//! exists but cannot be read, construction fails and the worker does not start.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// One RESURGE token in wei.
pub const WEI_PER_TOKEN: u128 = 1_000_000_000_000_000_000;

/// Longest rolling window accepted, matching the hub's `setRelayLimits` bound.
pub const MAX_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

fn default_window_secs() -> u64 {
    24 * 60 * 60
}

/// Limits for one signing worker (oracle submitter or relay watcher).
///
/// Amounts are whole RESURGE tokens so the TOML stays readable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubmitLimits {
    /// Largest amount a single transaction may carry (whole tokens). 0 = unset.
    #[serde(default)]
    pub max_tokens_per_tx: u64,
    /// Largest total across one rolling window (whole tokens). 0 = unset.
    #[serde(default)]
    pub max_tokens_per_window: u64,
    /// Most transactions the key may sign in one rolling window. 0 = unset.
    #[serde(default)]
    pub max_txs_per_window: u32,
    /// Rolling window length in seconds (60 ..= 30 days). Default one day.
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    /// JSON file that keeps the spend ledger across restarts. Empty = the
    /// worker's default path.
    #[serde(default)]
    pub state_path: String,
}

impl Default for SubmitLimits {
    fn default() -> Self {
        Self {
            max_tokens_per_tx: 0,
            max_tokens_per_window: 0,
            max_txs_per_window: 0,
            window_secs: default_window_secs(),
            state_path: String::new(),
        }
    }
}

impl SubmitLimits {
    /// Checks the limits are set and consistent. Fails closed on any zero.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_tokens_per_tx == 0
            || self.max_tokens_per_window == 0
            || self.max_txs_per_window == 0
        {
            return Err("signing limits are not set (max_tokens_per_tx, \
                 max_tokens_per_window and max_txs_per_window must all be > 0)"
                .to_string());
        }
        if self.max_tokens_per_tx > self.max_tokens_per_window {
            return Err("max_tokens_per_tx must not exceed max_tokens_per_window".to_string());
        }
        if self.window_secs < 60 || self.window_secs > MAX_WINDOW_SECS {
            return Err(format!("window_secs must be between 60 and {}", MAX_WINDOW_SECS));
        }
        Ok(())
    }

    fn max_wei_per_tx(&self) -> u128 {
        u128::from(self.max_tokens_per_tx) * WEI_PER_TOKEN
    }

    fn max_wei_per_window(&self) -> u128 {
        u128::from(self.max_tokens_per_window) * WEI_PER_TOKEN
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SpendEntry {
    /// Unix seconds when the amount was committed to.
    at: u64,
    /// Amount in wei, as a decimal string (JSON numbers cannot hold u128 safely).
    amount_wei: String,
    /// What the amount was for (a claim id or relay nonce key), so a resend of the
    /// same claim inside the window is not charged twice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claim: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LimiterState {
    #[serde(default)]
    entries: Vec<SpendEntry>,
}

/// Rolling-window spend limiter with an on-disk ledger.
#[derive(Debug)]
pub struct SpendLimiter {
    limits: SubmitLimits,
    state: LimiterState,
    path: Option<PathBuf>,
}

impl SpendLimiter {
    /// Builds a limiter. `path = None` keeps the ledger in memory only (tests).
    pub fn new(limits: SubmitLimits, path: Option<&Path>) -> Result<Self, String> {
        limits.validate()?;
        let state = match path {
            Some(p) if p.exists() => {
                let raw = std::fs::read_to_string(p)
                    .map_err(|e| format!("cannot read spend ledger {}: {}", p.display(), e))?;
                serde_json::from_str::<LimiterState>(&raw).map_err(|e| {
                    format!(
                        "spend ledger {} is unreadable ({}); refusing to start with a fresh budget",
                        p.display(),
                        e
                    )
                })?
            }
            _ => LimiterState::default(),
        };
        // Refuse a ledger whose amounts do not parse, rather than silently dropping them.
        for entry in &state.entries {
            entry
                .amount_wei
                .parse::<u128>()
                .map_err(|_| format!("spend ledger has a bad amount: {}", entry.amount_wei))?;
        }
        Ok(Self { limits, state, path: path.map(Path::to_path_buf) })
    }

    /// The configured limits.
    pub fn limits(&self) -> &SubmitLimits {
        &self.limits
    }

    fn in_window(&self, now: u64) -> impl Iterator<Item = &SpendEntry> + '_ {
        let start = now.saturating_sub(self.limits.window_secs);
        self.state.entries.iter().filter(move |e| e.at > start)
    }

    /// Total wei and transaction count inside the current window.
    pub fn window_usage(&self, now: u64) -> (u128, u32) {
        let mut total: u128 = 0;
        let mut count: u32 = 0;
        for e in self.in_window(now) {
            total = total.saturating_add(e.amount_wei.parse::<u128>().unwrap_or(u128::MAX));
            count = count.saturating_add(1);
        }
        (total, count)
    }

    /// Returns an error if signing `amount_wei` now would break a limit.
    pub fn check(&self, amount_wei: u128, now: u64) -> Result<(), String> {
        if amount_wei > self.limits.max_wei_per_tx() {
            return Err(format!(
                "amount {} wei exceeds the per-transaction limit of {} tokens",
                amount_wei, self.limits.max_tokens_per_tx
            ));
        }
        let (total, count) = self.window_usage(now);
        if count >= self.limits.max_txs_per_window {
            return Err(format!(
                "transaction limit reached: {} in the last {} s",
                count, self.limits.window_secs
            ));
        }
        if total.saturating_add(amount_wei) > self.limits.max_wei_per_window() {
            return Err(format!(
                "window limit reached: {} wei already signed in the last {} s, limit {} tokens",
                total, self.limits.window_secs, self.limits.max_tokens_per_window
            ));
        }
        Ok(())
    }

    /// Checks the limits, then records the amount and persists the ledger.
    /// Call this *before* signing; if it returns an error, do not sign.
    pub fn try_consume(&mut self, amount_wei: u128, now: u64) -> Result<(), String> {
        self.check(amount_wei, now)?;
        let start = now.saturating_sub(self.limits.window_secs);
        self.state.entries.retain(|e| e.at > start);
        self.state.entries.push(SpendEntry {
            at: now,
            amount_wei: amount_wei.to_string(),
            claim: None,
        });
        if let Err(e) = self.persist() {
            // Keep the in-memory record (more conservative) but refuse this signature.
            return Err(format!("could not persist spend ledger: {}", e));
        }
        Ok(())
    }

    /// Like [`try_consume`](Self::try_consume), but tagged with a claim id. If the same
    /// claim was already charged for the same amount inside the current window, this is
    /// a resend of that claim and is allowed without a second charge. A different amount
    /// under the same id is refused.
    pub fn try_consume_for(
        &mut self,
        claim: &str,
        amount_wei: u128,
        now: u64,
    ) -> Result<(), String> {
        let amount_str = amount_wei.to_string();
        let mut seen_other_amount = false;
        for e in self.in_window(now) {
            if e.claim.as_deref() == Some(claim) {
                if e.amount_wei == amount_str {
                    return Ok(());
                }
                seen_other_amount = true;
            }
        }
        if seen_other_amount {
            return Err(format!(
                "claim {} was already charged with a different amount in this window",
                claim
            ));
        }
        self.check(amount_wei, now)?;
        let start = now.saturating_sub(self.limits.window_secs);
        self.state.entries.retain(|e| e.at > start);
        self.state.entries.push(SpendEntry {
            at: now,
            amount_wei: amount_str,
            claim: Some(claim.to_string()),
        });
        if let Err(e) = self.persist() {
            return Err(format!("could not persist spend ledger: {}", e));
        }
        Ok(())
    }

    fn persist(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let body = serde_json::to_string_pretty(&self.state).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, body).map_err(|e| format!("{}: {}", tmp.display(), e))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {}", path.display(), e))?;
        Ok(())
    }
}

/// Converts a 32-byte big-endian uint256 to u128, refusing anything larger.
pub fn u256_to_u128(slot: &[u8; 32]) -> Result<u128, String> {
    if slot[..16].iter().any(|&b| b != 0) {
        return Err("amount does not fit in 128 bits".to_string());
    }
    let mut low = [0u8; 16];
    low.copy_from_slice(&slot[16..]);
    Ok(u128::from_be_bytes(low))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> SubmitLimits {
        SubmitLimits {
            max_tokens_per_tx: 10,
            max_tokens_per_window: 25,
            max_txs_per_window: 3,
            window_secs: 3600,
            state_path: String::new(),
        }
    }

    #[test]
    fn unset_limits_fail_closed() {
        assert!(SpendLimiter::new(SubmitLimits::default(), None).is_err());
        let mut l = limits();
        l.max_txs_per_window = 0;
        assert!(SpendLimiter::new(l, None).is_err());
    }

    #[test]
    fn inconsistent_limits_rejected() {
        let mut l = limits();
        l.max_tokens_per_tx = 30;
        assert!(l.validate().is_err());
        let mut l = limits();
        l.window_secs = MAX_WINDOW_SECS + 1;
        assert!(l.validate().is_err());
    }

    #[test]
    fn per_tx_limit_enforced() {
        let mut lim = SpendLimiter::new(limits(), None).unwrap();
        assert!(lim.try_consume(11 * WEI_PER_TOKEN, 1_000).is_err());
        assert!(lim.try_consume(10 * WEI_PER_TOKEN, 1_000).is_ok());
    }

    #[test]
    fn window_total_enforced_and_rolls_over() {
        let mut lim = SpendLimiter::new(limits(), None).unwrap();
        assert!(lim.try_consume(10 * WEI_PER_TOKEN, 1_000).is_ok());
        assert!(lim.try_consume(10 * WEI_PER_TOKEN, 1_100).is_ok());
        // 20 spent; 6 more would make 26 > 25.
        assert!(lim.try_consume(6 * WEI_PER_TOKEN, 1_200).is_err());
        assert!(lim.try_consume(5 * WEI_PER_TOKEN, 1_200).is_ok());
        // After the first two entries leave the window, budget is back.
        assert!(lim.try_consume(10 * WEI_PER_TOKEN, 1_000 + 3_600 + 101).is_ok());
    }

    #[test]
    fn tx_count_enforced() {
        let mut lim = SpendLimiter::new(limits(), None).unwrap();
        for i in 0..3 {
            assert!(lim.try_consume(1, 1_000 + i).is_ok());
        }
        assert!(lim.try_consume(1, 1_010).is_err());
    }

    #[test]
    fn ledger_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spend.json");
        {
            let mut lim = SpendLimiter::new(limits(), Some(&path)).unwrap();
            lim.try_consume(10 * WEI_PER_TOKEN, 5_000).unwrap();
            lim.try_consume(10 * WEI_PER_TOKEN, 5_001).unwrap();
        }
        let mut lim = SpendLimiter::new(limits(), Some(&path)).unwrap();
        assert_eq!(lim.window_usage(5_002), (20 * WEI_PER_TOKEN, 2));
        assert!(lim.try_consume(6 * WEI_PER_TOKEN, 5_002).is_err());
    }

    #[test]
    fn corrupt_ledger_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spend.json");
        std::fs::write(&path, "not json").unwrap();
        assert!(SpendLimiter::new(limits(), Some(&path)).is_err());
    }

    #[test]
    fn resend_of_same_claim_is_not_charged_twice() {
        let mut l = SpendLimiter::new(limits(), None).unwrap();
        let amt = 5 * WEI_PER_TOKEN;
        l.try_consume_for("btc:addr1", amt, 1_000).unwrap();
        l.try_consume_for("btc:addr1", amt, 1_100).unwrap();
        assert_eq!(l.window_usage(1_100), (amt, 1));
        assert!(l.try_consume_for("btc:addr1", amt + 1, 1_200).is_err());
    }

    #[test]
    fn u256_conversion() {
        let mut slot = [0u8; 32];
        slot[31] = 7;
        assert_eq!(u256_to_u128(&slot).unwrap(), 7);
        slot[0] = 1;
        assert!(u256_to_u128(&slot).is_err());
    }
}
