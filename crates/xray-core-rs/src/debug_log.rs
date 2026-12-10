//! Debug logging: the in-memory ring the core keeps for the app's
//! diagnostics view (`/diag`-style dumps), separate from the file-based
//! runtime log.
//!
//! The ring is bounded ([`DEBUG_LOG_CAPACITY`] records) and lock-free
//! enough for the hot path: `debug!`-style calls from the dial path
//! only format when a record is actually stored, and the ring drops the
//! oldest record when full. Nothing here touches the disk; the file log
//! is [`RuntimeLogger`]'s job.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum debug records kept in memory.
pub const DEBUG_LOG_CAPACITY: usize = 512;

/// One debug record.
#[derive(Debug, Clone)]
pub struct DebugRecord {
    /// Unix milliseconds when the record was written.
    pub timestamp_ms: u64,
    /// Short category (`dial`, `route`, `tun`, `dns`, `autoselect`).
    pub category: &'static str,
    /// The message.
    pub message: String,
}

/// The in-memory debug ring.
#[derive(Debug, Default)]
pub struct DebugLog {
    records: Mutex<VecDeque<DebugRecord>>,
}

impl DebugLog {
    pub fn new() -> Self {
        Self {
            records: Mutex::new(VecDeque::with_capacity(DEBUG_LOG_CAPACITY)),
        }
    }

    /// Records one line. Cheap when the ring is disabled (capacity 0 is
    /// not supported — the ring is always on; callers gate with
    /// [`DebugLog::is_enabled`] when they want to skip formatting).
    pub fn record(&self, category: &'static str, message: String) {
        let mut records = self.records.lock().unwrap_or_else(|poison| poison.into_inner());
        if records.len() >= DEBUG_LOG_CAPACITY {
            records.pop_front();
        }
        records.push_back(DebugRecord {
            timestamp_ms: now_millis(),
            category,
            message,
        });
    }

    /// Records one line only when `enabled` (lets the dial path skip
    /// formatting entirely when debug logging is off).
    pub fn record_if(&self, enabled: bool, category: &'static str, message: impl FnOnce() -> String) {
        if enabled {
            self.record(category, message());
        }
    }

    /// Whether debug recording is on (always true in this build; the
    /// flag exists so the core can turn the ring off in release
    /// profiles without changing call sites).
    pub fn is_enabled(&self) -> bool {
        true
    }

    /// The last `count` records, oldest first.
    pub fn tail(&self, count: usize) -> Vec<DebugRecord> {
        let records = self.records.lock().unwrap_or_else(|poison| poison.into_inner());
        records
            .iter()
            .rev()
            .take(count)
            .rev()
            .cloned()
            .collect()
    }

    /// All records, oldest first.
    pub fn all(&self) -> Vec<DebugRecord> {
        let records = self.records.lock().unwrap_or_else(|poison| poison.into_inner());
        records.iter().cloned().collect()
    }

    /// Number of records currently held.
    pub fn len(&self) -> usize {
        self.records.lock().unwrap_or_else(|poison| poison.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.records.lock().unwrap_or_else(|poison| poison.into_inner()).clear();
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Formats a debug record the way the app's diagnostics view shows it.
pub fn format_record(record: &DebugRecord) -> String {
    format!(
        "{}.{:03} [{}] {}",
        record.timestamp_ms / 1000,
        record.timestamp_ms % 1000,
        record.category,
        record.message
    )
}
