//! Policy: per-user-level connection limits from the config's `policy`
//! section, resolved to one effective level per flow.
//!
//! Levels are numbered (0 = the default level); a flow's level comes
//! from the inbound's `userLevel` or the outbound user's `level`. The
//! effective policy is the level's own values falling back to level 0,
//! then to the built-in defaults — the same resolution Xray-core does.

use std::sync::Arc;
use std::time::Duration;

use xray_config::{PolicyConfig, PolicyLevelConfig};

/// The built-in defaults, matching Xray-core's defaults.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
pub const DEFAULT_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_UPLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_BUFFER_SIZE: usize = 4 * 1024;

/// The resolved policy for one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectivePolicy {
    /// Handshake timeout (TLS/VLESS handshake, SOCKS greeting).
    pub handshake_timeout: Duration,
    /// Idle timeout for an established connection.
    pub conn_idle_timeout: Duration,
    /// Idle timeout while only uplink traffic flows.
    pub uplink_only_timeout: Duration,
    /// Idle timeout while only downlink traffic flows.
    pub downlink_only_timeout: Duration,
    /// Per-flow buffer size for the relay.
    pub buffer_size: usize,
    /// Whether this level's uplink traffic is counted per user.
    pub stats_user_uplink: bool,
    /// Whether this level's downlink traffic is counted per user.
    pub stats_user_downlink: bool,
}

impl Default for EffectivePolicy {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            conn_idle_timeout: DEFAULT_CONN_IDLE_TIMEOUT,
            uplink_only_timeout: DEFAULT_UPLINK_ONLY_TIMEOUT,
            downlink_only_timeout: DEFAULT_DOWNLINK_ONLY_TIMEOUT,
            buffer_size: DEFAULT_BUFFER_SIZE,
            stats_user_uplink: false,
            stats_user_downlink: false,
        }
    }
}

/// Resolves the effective policy for a user level from the config.
pub fn effective_policy_for_level(config: &PolicyConfig, level: u32) -> EffectivePolicy {
    let base = config.levels.get(&0);
    let level_config = config.levels.get(&level);
    let pick = |field: fn(&PolicyLevelConfig) -> Option<u32>| -> Option<u32> {
        level_config
            .and_then(field)
            .or_else(|| base.and_then(field))
    };
    let seconds = |value: Option<u32>, default: Duration| -> Duration {
        value.map_or(default, |secs| Duration::from_secs(secs as u64))
    };
    let buffer_size = level_config
        .and_then(|config| config.buffer_size)
        .or_else(|| base.and_then(|config| config.buffer_size))
        .map(|size| size.max(0) as usize)
        .unwrap_or(DEFAULT_BUFFER_SIZE);
    EffectivePolicy {
        handshake_timeout: seconds(pick(|config| config.handshake), DEFAULT_HANDSHAKE_TIMEOUT),
        conn_idle_timeout: seconds(pick(|config| config.conn_idle), DEFAULT_CONN_IDLE_TIMEOUT),
        uplink_only_timeout: seconds(
            pick(|config| config.uplink_only),
            DEFAULT_UPLINK_ONLY_TIMEOUT,
        ),
        downlink_only_timeout: seconds(
            pick(|config| config.downlink_only),
            DEFAULT_DOWNLINK_ONLY_TIMEOUT,
        ),
        buffer_size,
        stats_user_uplink: level_config
            .map(|config| config.stats_user_uplink)
            .unwrap_or(false),
        stats_user_downlink: level_config
            .map(|config| config.stats_user_downlink)
            .unwrap_or(false),
    }
}

/// The policy store the core keeps: the parsed config plus the
/// per-level cache (levels are few, so resolution is a lookup).
#[derive(Debug, Clone)]
pub struct PolicyStore {
    config: Arc<PolicyConfig>,
}

impl PolicyStore {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    pub fn from_config(config: &Arc<xray_config::CoreConfig>) -> Self {
        Self {
            config: Arc::new(config.policy.clone()),
        }
    }

    pub fn effective(&self, level: u32) -> EffectivePolicy {
        effective_policy_for_level(&self.config, level)
    }

    /// The inbound/outbound statistics flags for the system level.
    pub fn stats_enabled(&self) -> (bool, bool, bool, bool) {
        let system = &self.config.system;
        (
            system.stats_inbound_uplink,
            system.stats_inbound_downlink,
            system.stats_outbound_uplink,
            system.stats_outbound_downlink,
        )
    }
}
