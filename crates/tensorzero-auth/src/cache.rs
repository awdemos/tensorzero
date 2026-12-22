//! Bounded cache for API key auth lookups.
//!
//! The auth cache sits in front of the Postgres API key lookup. Two bounds are
//! required (adversarial review F4 / ABUSE-002):
//!
//! - A short TTL, so that key revocation/disabling and expiration take effect
//!   quickly. Every cached entry (including negative `MissingKey` results)
//!   lives at most one TTL, so revocation is never delayed beyond that.
//! - A hard entry cap, so that an attacker spraying well-formed-but-unknown
//!   API keys cannot grow the cache without bound (each distinct key would
//!   otherwise be one entry) and turn every request into a database lookup.
//!   Moka evicts entries once `max_capacity` is exceeded. Eviction is
//!   frequency-aware rather than strict LRU: memory is bounded, but *which*
//!   entries survive a spray is heuristic.

use std::time::Duration;

use moka::sync::Cache;

use crate::postgres::AuthResult;

/// Maximum number of entries kept in the API key auth cache.
///
/// 10k entries comfortably covers the set of legitimately issued API keys on
/// a single machine while keeping memory bounded under API-key spray.
pub const DEFAULT_AUTH_CACHE_MAX_CAPACITY: u64 = 10_000;

/// Builds the API key auth cache: short `time_to_live` per entry, bounded to
/// `max_capacity` entries with eviction beyond that.
pub fn build_auth_cache(time_to_live: Duration, max_capacity: u64) -> Cache<String, AuthResult> {
    Cache::builder()
        .time_to_live(time_to_live)
        .max_capacity(max_capacity)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;

    #[gtest]
    fn auth_cache_evicts_beyond_max_capacity() {
        // Simulate an API-key spray: far more distinct keys than the cap.
        let cache = build_auth_cache(Duration::from_secs(60), 100);
        for i in 0..300_u32 {
            cache.insert(format!("sprayed-key-{i}"), AuthResult::MissingKey);
        }
        // Moka evicts in the background; force pending maintenance so the
        // assertion is deterministic. Eviction is frequency-aware (not strict
        // LRU): *which* entries survive is heuristic, but the cache stays
        // bounded and functional, which is the property we need under spray.
        cache.run_pending_tasks();
        assert_that!(cache.entry_count(), le(100u64));
        let mut present = 0_usize;
        for i in 0..300_u32 {
            if cache.get(&format!("sprayed-key-{i}")).is_some() {
                present += 1;
            }
        }
        assert_that!(present, ge(1_usize));
        assert_that!(present, le(100_usize));
    }

    #[gtest]
    fn auth_cache_entries_expire_after_ttl() {
        let cache = build_auth_cache(Duration::from_millis(50), 100);
        cache.insert("k".to_string(), AuthResult::MissingKey);
        assert_that!(cache.get("k").is_some(), eq(true));
        std::thread::sleep(Duration::from_millis(120));
        assert_that!(cache.get("k").is_none(), eq(true));
    }
}
