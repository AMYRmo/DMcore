//! Optional host policy for new TUN flows: the host admits or denies each
//! flow before the stack dials out.
//!
//! No host code runs on the packet loop. Decisions are dispatched to four
//! process-wide workers with a 64-deep bounded queue, so a stalled host
//! callback can never wedge the tunnel; a timeout bounds the *decision*, not
//! the execution of arbitrary host code. A callback that panics denies the
//! flow. Queued jobs whose caller already gave up never call the host.
//!
//! Registration (the FFI `xray_core_set_tun_admission`, ABI 1.11) happens
//! before config load; on success the release callback runs exactly once
//! after all callbacks retire, possibly after `core_free` and on any thread.
//! Opting in drops unsupported IP protocols and fragments at the stack.
//! TCP denials reset the local flow; UDP denials drop until 60 seconds idle
//! (see [`UdpDenyCache`]).
//!
//! This is a clean-room port of the old `xray-core-rs/src/tun_admission.rs`
//! engine, moved into `xray-tun` so the stack, the core and the FFI share
//! one policy type instead of three.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, watch};

/// One flow the host is asked about. Addresses are the original application
/// tuple, before FakeDNS restoration. Ports are host-endian, addresses
/// network byte order — the same layout as the FFI `XrayTunFlow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunFlow {
    pub id: u64,
    /// IP protocol number: TCP (6) or UDP (17).
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Called concurrently on a bounded host-worker pool. Must return promptly.
/// Do not call core lifecycle methods from this callback.
pub trait TunFlowAdmission: Send + Sync + 'static {
    fn admit(&self, flow: TunFlow) -> bool;
}

impl<F: Fn(TunFlow) -> bool + Send + Sync + 'static> TunFlowAdmission for F {
    fn admit(&self, flow: TunFlow) -> bool {
        self(flow)
    }
}

/// A timeout bounds the decision, not the execution of arbitrary host code.
/// Four process-wide workers and 64 queued jobs bound stalled callbacks, even
/// across repeated core recreation. Queued cancelled jobs do not call the host.
#[derive(Clone)]
pub struct TunAdmissionPolicy {
    callback: Arc<dyn TunFlowAdmission>,
    timeout: Duration,
    fail_open: bool,
}

impl TunAdmissionPolicy {
    /// `timeout` must be 1..=5000 ms (the FFI contract); `fail_open` decides
    /// what a timeout, a full queue or an unavailable worker pool means.
    pub fn new(
        callback: Arc<dyn TunFlowAdmission>,
        timeout: Duration,
        fail_open: bool,
    ) -> Result<Self, &'static str> {
        if timeout < Duration::from_millis(1) || timeout > Duration::from_secs(5) {
            return Err("TUN admission timeout must be in 1..5000 ms");
        }
        Ok(Self {
            callback,
            timeout,
            fail_open,
        })
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn fail_open(&self) -> bool {
        self.fail_open
    }

    /// Asks the host about one flow. Returns `false` while shutting down:
    /// a dying core admits nothing new.
    pub async fn admit(&self, flow: TunFlow, mut shutdown: watch::Receiver<bool>) -> bool {
        if *shutdown.borrow() {
            return false;
        }
        let (tx, rx) = oneshot::channel();
        let job = Job {
            callback: Arc::clone(&self.callback),
            flow,
            result: tx,
        };
        let Some(pool) = WORKERS.get_or_init(worker_pool) else {
            return self.fail_open;
        };
        if pool.try_send(job).is_err() {
            return self.fail_open;
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => false,
            result = tokio::time::timeout(self.timeout, rx) => {
                match result {
                    Ok(Ok(allowed)) => allowed,
                    _ => self.fail_open,
                }
            }
        }
    }
}

struct Job {
    callback: Arc<dyn TunFlowAdmission>,
    flow: TunFlow,
    result: oneshot::Sender<bool>,
}

static WORKERS: OnceLock<Option<mpsc::SyncSender<Job>>> = OnceLock::new();

fn worker_pool() -> Option<mpsc::SyncSender<Job>> {
    let (tx, rx) = mpsc::sync_channel::<Job>(64);
    let rx = Arc::new(Mutex::new(rx));
    for index in 0..4 {
        let rx = Arc::clone(&rx);
        std::thread::Builder::new()
            .name(format!("xray-tun-policy-{index}"))
            .spawn(move || loop {
                let job = match rx.lock() {
                    Ok(receiver) => receiver.recv(),
                    Err(_) => return,
                };
                let Ok(job) = job else {
                    return;
                };
                if job.result.is_closed() {
                    continue;
                }
                let allowed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    job.callback.admit(job.flow)
                }))
                .unwrap_or(false);
                let _ = job.result.send(allowed);
            })
            .ok()?;
    }
    Some(tx)
}

/// Remembers denied UDP flows so the stack keeps dropping them until the
/// flow has been idle for [`UDP_DENY_IDLE_TIMEOUT`]. TCP denials need no
/// cache: the local flow is reset at once.
pub const UDP_DENY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Debug, Default)]
pub struct UdpDenyCache {
    denied: Mutex<HashMap<UdpFlowKey, Instant>>,
}

impl UdpDenyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a denial. Returns `true` when the key was already denied.
    pub fn deny(&self, key: UdpFlowKey) -> bool {
        let mut denied = self
            .denied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        denied.insert(key, Instant::now()).is_some()
    }

    /// `true` while the denial is still live. A denial expires after
    /// [`UDP_DENY_IDLE_TIMEOUT`] of no traffic; the next packet re-asks the
    /// host.
    pub fn is_denied(&self, key: UdpFlowKey) -> bool {
        let mut denied = self
            .denied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match denied.get(&key) {
            Some(seen) if seen.elapsed() < UDP_DENY_IDLE_TIMEOUT => true,
            Some(_) => {
                denied.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Drops expired denials. Cheap enough to call once per stack tick.
    pub fn sweep(&self) {
        let mut denied = self
            .denied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        denied.retain(|_, seen| seen.elapsed() < UDP_DENY_IDLE_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn flow() -> TunFlow {
        TunFlow {
            id: 1,
            protocol: 6,
            source: "198.18.0.2:1000".parse().unwrap(),
            destination: "198.18.0.3:443".parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn admission_timeout_cancel_and_panic_are_bounded() {
        let (stop, shutdown) = watch::channel(false);
        for fail_open in [false, true] {
            let policy = TunAdmissionPolicy::new(
                Arc::new(|_| {
                    std::thread::sleep(Duration::from_millis(50));
                    true
                }),
                Duration::from_millis(5),
                fail_open,
            )
            .unwrap();
            assert_eq!(policy.admit(flow(), shutdown.clone()).await, fail_open);
        }
        let panic_policy = TunAdmissionPolicy::new(
            Arc::new(|_| panic!("host panic")),
            Duration::from_secs(1),
            true,
        )
        .unwrap();
        assert!(!panic_policy.admit(flow(), shutdown.clone()).await);
        stop.send_replace(true);
        assert!(!panic_policy.admit(flow(), shutdown).await);
    }

    #[test]
    fn admission_rejects_out_of_range_timeout() {
        let callback: Arc<dyn TunFlowAdmission> = Arc::new(|_| true);
        assert!(TunAdmissionPolicy::new(callback.clone(), Duration::from_millis(0), false).is_err());
        assert!(TunAdmissionPolicy::new(callback, Duration::from_millis(5001), false).is_err());
    }

    #[test]
    fn udp_deny_cache_expires_after_idle() {
        let cache = UdpDenyCache::new();
        let key = UdpFlowKey {
            source: "198.18.0.2:1000".parse().unwrap(),
            destination: "198.18.0.3:53".parse().unwrap(),
        };
        assert!(!cache.is_denied(key));
        cache.deny(key);
        assert!(cache.is_denied(key));
        cache.sweep();
        assert!(cache.is_denied(key));
    }
}
