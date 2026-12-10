//! Observatory: periodic health probing of outbound members.
//!
//! The observatory runs one probe round per interval over the subjects
//! selected by the config (`subjectSelectors` — tag prefixes, like a
//! balancer's selectors). Each probe fetches the probe URL through the
//! member and records the delay (or the failure) in the selection
//! overlay, which is what the balancers and the app's health snapshot
//! read. At most [`MAX_CONCURRENT_HEALTH_PROBES`] probes run at once.
//!
//! The core starts the observatory as a background task; it stops when
//! the shutdown watch fires or the router goes away.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::sleep;
use xray_config::{CoreConfig, ObservatoryConfig};

use crate::outbound::OutboundRouter;
use crate::startup_probe::{parse_probe_url, ProbeStatusPolicy, StartupProbeOptions};
use crate::{CoreError, OutboundHealthFailure};

/// Default probe URL when the config carries none.
pub const DEFAULT_OBSERVATORY_PROBE_URL: &str = "https://www.google.com/generate_204";
/// Default round interval when the config carries none.
pub const DEFAULT_OBSERVATORY_PROBE_INTERVAL: Duration = Duration::from_secs(10);
/// Per-probe timeout.
pub const OBSERVATORY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum probes running concurrently in one round.
pub const MAX_CONCURRENT_HEALTH_PROBES: usize = 4;

/// The observatory's runtime state: config + router + probe options.
#[derive(Debug)]
pub struct ObservatoryRuntime {
    config: ObservatoryConfig,
    router: Arc<OutboundRouter>,
    probe_url: String,
    interval: Duration,
}

impl ObservatoryRuntime {
    /// Builds the runtime from the core config and the router. Returns
    /// `None` when the config has no observatory section (or no
    /// subjects), so the core skips spawning the task.
    pub fn new(config: &CoreConfig, router: Arc<OutboundRouter>) -> Option<Self> {
        let observatory = config.observatory.as_ref()?;
        if observatory.subject_selectors.is_empty() {
            return None;
        }
        let probe_url = if observatory.probe_url.is_empty() {
            DEFAULT_OBSERVATORY_PROBE_URL.to_owned()
        } else {
            observatory.probe_url.clone()
        };
        let interval = if observatory.probe_interval.is_zero() {
            DEFAULT_OBSERVATORY_PROBE_INTERVAL
        } else {
            observatory.probe_interval
        };
        Some(Self {
            config: observatory.clone(),
            router,
            probe_url,
            interval,
        })
    }

    /// The outbound tags this observatory probes (leaf tags matching any
    /// subject selector).
    pub fn subjects(&self) -> Vec<String> {
        let mut tags = Vec::new();
        for id in self
            .router
            .graph()
            .leaf_nodes_matching_prefixes(&self.config.subject_selectors)
        {
            if let Some(node) = self.router.graph().node(id) {
                if let Some(tag) = node.tag() {
                    if !tags.iter().any(|existing| existing == tag) {
                        tags.push(tag.to_owned());
                    }
                }
            }
        }
        tags
    }

    pub fn probe_url(&self) -> &str {
        &self.probe_url
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn concurrent(&self) -> bool {
        self.config.enable_concurrency
    }

    /// Runs one probe round over all subjects. Probes run sequentially
    /// unless `enableConcurrency` is set, in which case up to
    /// [`MAX_CONCURRENT_HEALTH_PROBES`] run at once.
    pub async fn probe_round(&self) {
        let subjects = self.subjects();
        if subjects.is_empty() {
            return;
        }
        if self.concurrent() {
            let mut batch: Vec<String> = Vec::with_capacity(MAX_CONCURRENT_HEALTH_PROBES);
            for tag in subjects {
                batch.push(tag);
                if batch.len() == MAX_CONCURRENT_HEALTH_PROBES {
                    self.probe_batch(std::mem::take(&mut batch)).await;
                }
            }
            if !batch.is_empty() {
                self.probe_batch(batch).await;
            }
        } else {
            for tag in subjects {
                self.probe_one(&tag).await;
            }
        }
    }

    async fn probe_batch(&self, tags: Vec<String>) {
        let mut handles = Vec::with_capacity(tags.len());
        for tag in tags {
            let router = self.router.clone();
            let url = self.probe_url.clone();
            handles.push(tokio::spawn(async move {
                probe_member(&router, &tag, &url).await;
            }));
        }
        for handle in handles {
            let _ = handle.await;
        }
    }

    async fn probe_one(&self, tag: &str) {
        probe_member(&self.router, tag, &self.probe_url).await;
    }
}

/// Probes one member and records the outcome in the selection overlay.
async fn probe_member(router: &Arc<OutboundRouter>, tag: &str, url: &str) {
    let node = match router.graph().node_for_tag(tag) {
        Some(node) => node,
        None => return,
    };
    let options = StartupProbeOptions {
        url: url.to_owned(),
        timeout: OBSERVATORY_PROBE_TIMEOUT,
        outbound_tag: Some(tag.to_owned()),
    };
    match router.probe_outbound(tag, url, OBSERVATORY_PROBE_TIMEOUT).await {
        Ok(delay) => {
            router.selection().record_health_success(node.index(), delay);
        }
        Err(err) => {
            let failure = probe_error_to_failure(&err);
            router
                .selection()
                .record_health_failure(node.index(), failure);
        }
    }
    let _ = options;
}

fn probe_error_to_failure(err: &CoreError) -> OutboundHealthFailure {
    match err {
        CoreError::OutboundProbeTimeout { .. } => OutboundHealthFailure::Timeout,
        CoreError::Tls(_) => OutboundHealthFailure::Tls,
        CoreError::Io(_) => OutboundHealthFailure::Io,
        CoreError::OutboundProbeFailed(text) => {
            if let Some(status) = text.strip_prefix("http status ") {
                if let Ok(status) = status.trim().parse::<u16>() {
                    return OutboundHealthFailure::HttpStatus(status);
                }
            }
            OutboundHealthFailure::Transport
        }
        _ => OutboundHealthFailure::Transport,
    }
}

/// Runs the observatory loop until `shutdown` fires. Each round waits
/// `interval` between rounds; the first round runs immediately so the
/// balancers have data within seconds of startup.
pub async fn run_observatory(
    runtime: ObservatoryRuntime,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        runtime.probe_round().await;
        tokio::select! {
            _ = sleep(runtime.interval()) => {}
            changed = shutdown.changed() => {
                let _ = changed;
                if *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

/// The probe URL parse helper the observatory shares with the probe API
/// (kept public for the FFI wave's health-check callers).
pub fn observatory_probe_options(url: &str) -> Result<StartupProbeOptions, CoreError> {
    let parsed = parse_probe_url(url)?;
    let _ = parsed;
    Ok(StartupProbeOptions {
        url: url.to_owned(),
        timeout: OBSERVATORY_PROBE_TIMEOUT,
        outbound_tag: None,
    })
}

#[allow(dead_code)]
fn _policy() -> ProbeStatusPolicy {
    ProbeStatusPolicy::AnyResponse
}
