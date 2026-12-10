// Structured Aether events, replacing the app's stdout grepping.
//
// The app used to watch the spawned core's stdout for four things: the
// Psiphon ready word, the ECH-key stop, and the Tor/Psiphon-inside-tunnel
// end lines (`AetherEngine.kt` `watch()`). In-process there is no stdout
// to watch, so this module classifies the same lines where Aether logs
// them, through a `log` sink installed with [`install_event_log`].
//
// The patterns are the vendored core's own words, quoted from its source
// (tag v2.4.0) so a future upstream rewording is findable by grepping for
// the same strings here:
// - `"[+] psiphon is ready; …"` — `aether/src/psiphon.rs:934,964`
// - `"[-] tor: …"` — `aether/src/lib.rs:3641-3642` (target `"aether"`)
// - `"[-] psiphon: …"` — `aether/src/psiphon.rs:732,734`
// - `"ECH is on but there is no ECH key to offer"` — `aether/src/tls.rs:1223`
//   (`NO_ECH_KEY`)
// - `"[+] exit location … accepted"` / `"[-] exit location … rejected"` /
//   `"[-] exit location changed to …; reconnecting"` —
//   `aether/src/exitloc.rs:243,247,260`
// - `"[+] identities ready: …"` — `aether/src/lib.rs:1229`
//
// The event log is process-global (`log::set_logger` can only succeed
// once per process) and only sees records from the `aether` target. Call
// [`install_event_log`] once, before any other logger is installed: if
// another logger already owns the slot (for example the core's own
// `env_logger` from an earlier `run_with`), installation returns `false`
// and events stay unavailable — job polling still works, only the
// structured events are lost. Aether's `run_with` calls
// `env_logger::try_init`, which fails silently when our sink is already
// installed, so installing first also keeps Aether's logs off stderr.

use std::collections::VecDeque;
use std::sync::Mutex;

use crate::AetherError;

/// One classified thing the app used to grep out of the core's stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AetherEvent {
    /// Psiphon (chain or alone) is up and serving the SOCKS listener.
    PsiphonReady,
    /// Tor inside the tunnel ended, with the core's own words.
    TorEnded(String),
    /// Psiphon inside the tunnel ended, with the core's own words.
    PsiphonEnded(String),
    /// ECH is on but no ECH key could be fetched, so the core refuses to
    /// handshake in the clear. The session ends; see
    /// [`AetherError::is_no_ech_key`].
    NoEchKey,
    /// The exit-location policy accepted the current exit country.
    ExitLocationAccepted(String),
    /// The exit-location policy rejected the current exit country.
    ExitLocationRejected(String),
    /// The exit location changed; the core is reconnecting.
    ExitLocationChanged(String),
    /// A `--register` run finished; the labels are the ones the core
    /// prints (`wireguard`, `wireguard inner`, `masque`, `masque inner`,
    /// `gool`).
    IdentitiesReady(Vec<String>),
}

/// Classifies one log line. Returns `None` for lines that are not one of
/// the events the app needs — most log lines are not.
pub fn classify(line: &str) -> Option<AetherEvent> {
    if line.contains("[+] psiphon is ready") {
        return Some(AetherEvent::PsiphonReady);
    }
    if let Some(rest) = line.strip_prefix("[-] tor: ") {
        return Some(AetherEvent::TorEnded(rest.trim().to_string()));
    }
    if let Some(rest) = line.strip_prefix("[-] psiphon: ") {
        return Some(AetherEvent::PsiphonEnded(rest.trim().to_string()));
    }
    if line.contains(crate::NO_ECH_KEY) {
        return Some(AetherEvent::NoEchKey);
    }
    // "[+] exit location DE accepted (allow: …)" / "[-] exit location IR
    // rejected (deny: …)" — exitloc.rs:243,247. The country code is the
    // word between the prefix and " accepted"/" rejected".
    if let Some(rest) = line.strip_prefix("[+] exit location ") {
        if let Some(loc) = rest.split(" accepted").next() {
            if rest.contains(" accepted") {
                return Some(AetherEvent::ExitLocationAccepted(loc.trim().to_string()));
            }
        }
    }
    if let Some(rest) = line.strip_prefix("[-] exit location ") {
        if let Some(loc) = rest.split(" rejected").next() {
            if rest.contains(" rejected") {
                return Some(AetherEvent::ExitLocationRejected(loc.trim().to_string()));
            }
        }
        if let Some(rest) = rest.strip_prefix("changed to ") {
            let loc = rest.split("; reconnecting").next().unwrap_or(rest);
            return Some(AetherEvent::ExitLocationChanged(loc.trim().to_string()));
        }
    }
    if let Some(rest) = line.strip_prefix("[+] identities ready: ") {
        let labels = rest
            .split(',')
            .map(|label| label.trim().to_string())
            .filter(|label| !label.is_empty())
            .collect::<Vec<String>>();
        return Some(AetherEvent::IdentitiesReady(labels));
    }
    None
}

/// How many events the ring buffer keeps before the oldest are dropped.
/// The app drains on every poll, so this is only a backstop.
const MAX_EVENTS: usize = 256;

static EVENTS: Mutex<VecDeque<AetherEvent>> = Mutex::new(VecDeque::new());

/// The `log` sink that feeds the ring buffer. It only accepts records
/// from the `aether` target, so other crates' logs never become events.
pub struct AetherEventLog;

impl log::Log for AetherEventLog {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target().starts_with("aether")
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Some(event) = classify(&format!("{}", record.args())) {
            if let Ok(mut events) = EVENTS.lock() {
                if events.len() >= MAX_EVENTS {
                    events.pop_front();
                }
                events.push_back(event);
            }
        }
    }

    fn flush(&self) {}
}

static EVENT_LOGGER: AetherEventLog = AetherEventLog;

/// Installs the event sink as the process logger. Returns `true` when it
/// was installed, `false` when another logger already owns the slot (then
/// [`drain_events`] stays empty and the app must rely on job polling).
/// Call once, at startup, before any other logger is installed.
pub fn install_event_log() -> bool {
    match log::set_logger(&EVENT_LOGGER) {
        Ok(()) => {
            log::set_max_level(log::LevelFilter::Info);
            true
        }
        Err(_) => false,
    }
}

/// Takes all buffered events, oldest first, leaving the buffer empty.
pub fn drain_events() -> Vec<AetherEvent> {
    match EVENTS.lock() {
        Ok(mut events) => events.drain(..).collect(),
        Err(_) => Vec::new(),
    }
}

/// How many events are buffered, waiting to be drained.
pub fn buffered_event_count() -> usize {
    match EVENTS.lock() {
        Ok(events) => events.len(),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_the_lines_the_app_grepped() {
        assert_eq!(
            classify("[+] psiphon is ready; 127.0.0.1:10829 leaves through psiphon"),
            Some(AetherEvent::PsiphonReady)
        );
        assert_eq!(
            classify("[-] tor: bootstrapping stalled"),
            Some(AetherEvent::TorEnded("bootstrapping stalled".to_string()))
        );
        assert_eq!(
            classify("[-] psiphon: the tunnel ended"),
            Some(AetherEvent::PsiphonEnded("the tunnel ended".to_string()))
        );
        assert_eq!(
            classify("ECH is on but there is no ECH key to offer"),
            Some(AetherEvent::NoEchKey)
        );
        assert_eq!(
            classify("[-] exit location changed to DE; reconnecting"),
            Some(AetherEvent::ExitLocationChanged("DE".to_string()))
        );
        assert_eq!(
            classify("[+] exit location DE accepted (allow: DE)"),
            Some(AetherEvent::ExitLocationAccepted("DE".to_string()))
        );
        assert_eq!(
            classify("[-] exit location IR rejected (deny: IR)"),
            Some(AetherEvent::ExitLocationRejected("IR".to_string()))
        );
        assert_eq!(
            classify("[+] identities ready: wireguard, masque"),
            Some(AetherEvent::IdentitiesReady(vec![
                "wireguard".to_string(),
                "masque".to_string()
            ]))
        );
        assert_eq!(classify("Aether v2.4.0"), None);
        assert_eq!(classify("[+] wireguard identity ready: device=x"), None);
    }
}
