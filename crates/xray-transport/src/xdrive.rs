//! XDRIVE: VLESS carried as objects in a storage both ends reach.
//!
//! As Xray-core v26.10.31's XDRIVE reaches it: a session is announced with
//! an empty object under `sessions/`, its two directions are numbered
//! objects under `streams/<session>/c2s` and `streams/<session>/s2c`, and
//! nothing ever connects to the VLESS server's address. The storages are
//! `local` (files), `s3` (SigV4-signed objects in a bucket), `google-drive`
//! (files in a folder, reached with an OAuth refresh token) and `template`
//! (a JSON description of an arbitrary HTTP storage). HTTP storages speak
//! HTTP/1.1, HTTP/2 and HTTP/3 through the dialer, with Go's client rules
//! for headers, gzip, redirects and retries.
//!
//! What this build defers, and why:
//!
//! * The Drive slots ring (`slots.rs`/`spares.rs` in the old tree) is not
//!   here: a Drive session always runs in segments. The compat doc allows
//!   it -- "When the ring cannot be made, the session goes in segments" --
//!   so a session still connects, only without the ring's low-latency
//!   pre-made slots. The segment engine, the Drive file API and the token
//!   machinery are all implemented.
//! * HTTP/3 storages fail closed when the QUIC config asks for a UDP hop
//!   or any UDP mask (`udp_noise`, `udp_header_custom`, `udp_sudoku`,
//!   `udp_xdns`, `udp_realm` aside -- a `realm` rendezvous IS carried --
//!   `udp_xicmp`, `udp_salamander`): there is no masked-QUIC carrier in
//!   the flat modules yet, and a storage that silently dropped its masks
//!   would be worse than one that refuses to dial. Chrome parrot is
//!   likewise recorded on the config but Quinn's own hello goes out.
//! * XMUX connection pooling is simplified: one shared client per storage
//!   (plus a separate client for token fetches), one HTTP/2 connection per
//!   host, up to the storage's concurrency in HTTP/1.1 connections. The
//!   `xmux` numbers are still read and validated; per-session lease
//!   rotation is not.
//! * The template's `namesRegex` is compiled with the `regex` crate, whose
//!   syntax is RE2-like; a pattern Go's RE2 accepts but Rust's rejects
//!   fails the template at parse time with the regex crate's message.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{ready, Context, Poll};
use std::time::{Duration, SystemTime};

use async_compression::tokio::bufread::GzipDecoder;
use bytes::{Buf, Bytes};
use http::{HeaderName, HeaderValue, Method, Request};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;
use xray_proxy::go_url;
use xray_routing::{Network, Target, TargetAddr};
use zeroize::Zeroizing;

use crate::quic::H3QuicConfig;
use crate::XhttpXmuxPolicy;
use crate::{BoxedTransportStream, TlsClientConfig, TransportDialer, TransportError};

/// How an XDRIVE outbound reaches an HTTP storage, as Xray-core's
/// `newServiceClient` reads the stream.
///
/// No `PartialEq`: the QUIC config's UDP carriers do not compare.
#[derive(Clone, Debug)]
pub struct XdriveHttpConfig {
    /// The stream's TLS, or Xray-core's default (a Chrome hello offering
    /// `h2` and `http/1.1`) without one. An empty server name takes the
    /// host of each request's URL.
    pub tls: TlsClientConfig,
    /// `streamSettings.address` and `port`: where every connection goes
    /// instead of the URL's host, the port only when nonzero.
    pub fronting: Option<(TargetAddr, u16)>,
    /// How sessions take connections.
    pub xmux: XhttpXmuxPolicy,
    /// The HTTP/2 PING period, `None` for none.
    pub keep_alive: Option<Duration>,
    /// With `alpn` exactly `["h3"]`: `https` goes over HTTP/3, its QUIC
    /// connections set up as XHTTP's are.
    pub h3: Option<H3QuicConfig>,
}

/// A `template` service: the template's JSON as written, with what fills
/// `{folder}` and `{secretN}`.
#[derive(Clone, PartialEq, Eq)]
pub struct XdriveTemplate {
    pub template: Zeroizing<String>,
    pub folder: String,
    pub secrets: Vec<Zeroizing<String>>,
}

impl fmt::Debug for XdriveTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XdriveTemplate")
            .field("template", &self.template.len())
            .field("folder", &self.folder)
            .field("secrets", &self.secrets.len())
            .finish()
    }
}

/// The storage an XDRIVE outbound keeps its sessions in. Its `Debug`
/// shows how many secrets Drive has, never what they are.
///
/// No `PartialEq`: the HTTP config's QUIC config does not compare.
#[derive(Clone)]
pub enum XdriveStorageConfig {
    /// `local`: files under `folder`, made when a session opens if missing.
    Local { folder: String },
    /// `s3`: objects in a bucket.
    S3 {
        s3: XdriveS3,
        http: XdriveHttpConfig,
    },
    /// `template`: objects in the HTTP storage the template describes.
    Template {
        template: XdriveTemplate,
        http: XdriveHttpConfig,
    },
    /// `google-drive`: files in the folder `folder` names by id, reached
    /// with the client id, client secret and refresh token of `secrets`.
    GoogleDrive {
        folder: String,
        secrets: Vec<Zeroizing<String>>,
        http: XdriveHttpConfig,
    },
}

impl fmt::Debug for XdriveStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local { folder } => f.debug_struct("Local").field("folder", folder).finish(),
            Self::S3 { s3, http } => f
                .debug_struct("S3")
                .field("s3", s3)
                .field("http", http)
                .finish(),
            Self::Template { template, http } => f
                .debug_struct("Template")
                .field("template", template)
                .field("http", http)
                .finish(),
            Self::GoogleDrive {
                folder,
                secrets,
                http,
            } => f
                .debug_struct("GoogleDrive")
                .field("folder", folder)
                .field("secrets", &secrets.len())
                .field("http", http)
                .finish(),
        }
    }
}

/// An XDRIVE outbound's storage and tuning.
#[derive(Clone, Debug)]
pub struct XdriveConfig {
    pub storage: XdriveStorageConfig,
    pub tuning: XdriveTuning,
}

/// The HTTP/2 keepalive of a storage as Xray-core picks it from
/// `xmux.hKeepAlivePeriod`: those seconds when positive, none when
/// negative, Chrome's 45 seconds when zero.
pub fn keep_alive_for(h_keep_alive_period_secs: i64) -> Option<Duration> {
    match h_keep_alive_period_secs {
        0 => Some(H2_KEEP_ALIVE),
        period if period > 0 => Some(Duration::from_secs(period as u64)),
        _ => None,
    }
}

// ---- The tuning of a session -------------------------------------
use std::time::Duration;

const DEFAULT_SEGMENT_BYTES: usize = 512 * 1024;
const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_MIN_POLL_INTERVAL: Duration = Duration::from_millis(50);
const DEFAULT_MAX_POLL_INTERVAL: Duration = Duration::from_millis(500);
const DEFAULT_EAGER_WINDOW: Duration = Duration::from_secs(2);
const DEFAULT_HOLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(5 * 60);
const DEFAULT_CONCURRENCY: usize = 8;

const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_CONCURRENCY: usize = 256;

/// The numbers of `xdriveSettings`, as configured; zero takes the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdriveTuning {
    pub segment_bytes: u32,
    pub flush_interval_ms: u32,
    pub poll_interval_ms: u32,
    pub max_poll_interval_ms: u32,
    pub session_ttl_seconds: u32,
    pub concurrency: u32,
    pub eager_window_ms: u32,
    pub hole_timeout_ms: u32,
}

/// `params`: what the session's writer and reader work with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Params {
    /// The most bytes one segment carries.
    pub segment_bytes: usize,
    /// How often a writer looks whether its buffer stopped growing.
    pub flush_interval: Duration,
    /// How often a reader polls while data moves.
    pub min_poll_interval: Duration,
    /// How seldom a reader polls at most once nothing moves.
    pub max_poll_interval: Duration,
    /// How long after data moved a reader keeps polling often.
    pub eager_window: Duration,
    /// How long a reader waits for a segment that later ones overtook.
    pub hole_timeout: Duration,
    /// How long a server keeps a session nobody uses; unused by a client.
    #[allow(dead_code)]
    pub session_ttl: Duration,
    /// How many requests a direction keeps in flight.
    pub concurrency: usize,
}

fn millis(value: u32, fallback: Duration) -> Duration {
    if value == 0 {
        fallback
    } else {
        Duration::from_millis(u64::from(value))
    }
}

fn seconds(value: u32, fallback: Duration) -> Duration {
    if value == 0 {
        fallback
    } else {
        Duration::from_secs(u64::from(value))
    }
}

fn capped(value: u32, fallback: usize, limit: usize) -> usize {
    match value {
        0 => fallback,
        value => (value as usize).min(limit),
    }
}

impl Params {
    /// `paramsFromConfig`.
    pub(crate) fn from_tuning(tuning: &XdriveTuning) -> Self {
        let mut params = Self {
            segment_bytes: capped(
                tuning.segment_bytes,
                DEFAULT_SEGMENT_BYTES,
                MAX_SEGMENT_BYTES,
            ),
            flush_interval: millis(tuning.flush_interval_ms, DEFAULT_FLUSH_INTERVAL),
            min_poll_interval: millis(tuning.poll_interval_ms, DEFAULT_MIN_POLL_INTERVAL),
            max_poll_interval: millis(tuning.max_poll_interval_ms, DEFAULT_MAX_POLL_INTERVAL),
            eager_window: millis(tuning.eager_window_ms, DEFAULT_EAGER_WINDOW),
            hole_timeout: millis(tuning.hole_timeout_ms, DEFAULT_HOLE_TIMEOUT),
            session_ttl: seconds(tuning.session_ttl_seconds, DEFAULT_SESSION_TTL),
            concurrency: capped(tuning.concurrency, DEFAULT_CONCURRENCY, MAX_CONCURRENCY),
        };
        if params.max_poll_interval < params.min_poll_interval {
            params.max_poll_interval = params.min_poll_interval;
        }
        params
    }
}

/// `paramsForStorage`: a storage of slots (Google Drive) takes defaults of
/// its own for the numbers the configuration leaves at zero -- 64 slots a
/// way, a 10 ms flush and polls of at most 200 ms -- since its concurrency
/// and flush mean other things than the segment storages'.
#[allow(dead_code)]
pub(crate) fn for_slot_store(tuning: &XdriveTuning) -> Params {
    let mut tuning = *tuning;
    if tuning.concurrency == 0 {
        tuning.concurrency = 64;
    }
    if tuning.flush_interval_ms == 0 {
        tuning.flush_interval_ms = 10;
    }
    if tuning.max_poll_interval_ms == 0 {
        tuning.max_poll_interval_ms = 200;
    }
    Params::from_tuning(&tuning)
}

// ---- Where a session's objects live ------------------------------
use std::time::{SystemTime, UNIX_EPOCH};

use rand::{rngs::OsRng, RngCore};

/// The folder a client announces its sessions in.
pub(crate) const SESSIONS_DIR: &str = "sessions";
/// The folder of every session's streams.
pub(crate) const STREAMS_DIR: &str = "streams";
/// The client's direction, which it writes.
pub(crate) const UPLINK_DIR: &str = "c2s";
/// The server's direction, which the client reads.
pub(crate) const DOWNLINK_DIR: &str = "s2c";

/// A segment of data.
pub(crate) const SEG_SUFFIX: &str = ".seg";
/// The direction ended after the segments before it.
pub(crate) const END_SUFFIX: &str = ".end";
/// The writer could not store the segment of this number.
pub(crate) const ERR_SUFFIX: &str = ".err";

/// Xray-core's `newSessionID`: sixteen random bytes in lowercase hex.
pub(crate) fn new_session_id() -> String {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `announceName`: `sessions/<Unix nanoseconds>-<session>`. Before 1970
/// the nanoseconds are negative, as Go's `UnixNano` makes them.
pub(crate) fn announce_name(session: &str, at: SystemTime) -> String {
    let nanos: i128 = match at.duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_nanos() as i128,
        Err(before) => -(before.duration().as_nanos() as i128),
    };
    // UnixNano is an int64: it wraps outside 1678..2262, as Go's does.
    format!("{SESSIONS_DIR}/{}-{session}", nanos as i64)
}

/// `sessionPrefix`: the folder of one session's two directions.
pub(crate) fn session_prefix(session: &str) -> String {
    format!("{STREAMS_DIR}/{session}")
}

/// `uplinkPrefix`.
pub(crate) fn uplink_prefix(session: &str) -> String {
    format!("{}/{UPLINK_DIR}", session_prefix(session))
}

/// `downlinkPrefix`.
pub(crate) fn downlink_prefix(session: &str) -> String {
    format!("{}/{DOWNLINK_DIR}", session_prefix(session))
}

/// `objectName`: `fmt.Sprintf("%s/%09d%s", prefix, seq, suffix)`.
pub(crate) fn object_name(prefix: &str, seq: i64, suffix: &str) -> String {
    format!("{prefix}/{seq:09}{suffix}")
}

/// What an entry of a direction holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Segment,
    End,
    Failed,
}

/// `parseEntry`: the number and kind of an entry, from the name after its
/// direction's folder. The number is what Go's `strconv.ParseInt(_, 10, 64)`
/// reads before the last dot, sign and leading zeros included, and must not
/// be negative.
pub(crate) fn parse_entry(name: &str) -> Option<(i64, EntryKind)> {
    let dot = name.rfind('.')?;
    let kind = match &name[dot..] {
        SEG_SUFFIX => EntryKind::Segment,
        END_SUFFIX => EntryKind::End,
        ERR_SUFFIX => EntryKind::Failed,
        _ => return None,
    };
    let seq = go_parse_int(&name[..dot])?;
    (seq >= 0).then_some((seq, kind))
}

/// Go's `strconv.ParseInt(s, 10, 64)`: an optional sign, then at least one
/// decimal digit, within the range of an `int64`.
fn go_parse_int(s: &str) -> Option<i64> {
    let (negative, digits) = match s.as_bytes().first()? {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut value: i128 = 0;
    for b in digits.bytes() {
        value = value * 10 + i128::from(b - b'0');
        if value > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let value = if negative { -value } else { value };
    i64::try_from(value).ok()
}

// ---- The storage interface ---------------------------------------
use std::fmt;

use async_trait::async_trait;
use bytes::Bytes;

/// Why a storage request failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StorageError {
    /// `errNotFound`: the object is not there, or not yet.
    NotFound,
    /// Anything else, as the storage describes it.
    Failed(String),
    /// `authError`: the storage refused the credentials themselves, which no
    /// retry changes.
    Auth(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("object not found"),
            Self::Failed(message) | Self::Auth(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for StorageError {}

/// One name a listing found, with the object's bytes when the listing
/// carried them already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub name: String,
    pub inline: Option<Bytes>,
}

impl Entry {
    pub(crate) fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            inline: None,
        }
    }
}

/// Objects by `/`-separated name. A listing names what lies directly
/// under a prefix, files and folders alike.
#[async_trait]
pub(crate) trait Storage: Send + Sync + fmt::Debug {
    async fn put(&self, name: &str, data: Bytes) -> Result<(), StorageError>;
    async fn get(&self, name: &str) -> Result<Bytes, StorageError>;
    /// Deletes the object and everything under it; a missing one is fine.
    async fn delete(&self, name: &str) -> Result<(), StorageError>;
    async fn list(&self, prefix: &str) -> Result<Vec<Entry>, StorageError>;
}

// ---- The local storage -------------------------------------------
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use bytes::Bytes;


/// Files this prefix starts are being written; nobody lists or reads them.
const TEMP_PREFIX: &str = ".xdrive-tmp-";

#[derive(Debug)]
pub(crate) struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    /// `newLocalStorage`: the folder must be named, and is made with its
    /// parents, readable by this user only, when it is not there.
    pub(crate) async fn open(root: &str) -> Result<Self, StorageError> {
        if root.is_empty() {
            return Err(StorageError::Failed(r#"empty "remoteFolder""#.to_owned()));
        }
        let root = PathBuf::from(root);
        let made = root.clone();
        blocking(move || {
            create_dirs(&made).map_err(|error| failed("failed to create remote folder", error))
        })
        .await?;
        Ok(Self { root })
    }

    #[cfg(test)]
    pub(super) fn resolve_for_test(&self, name: &str) -> Result<PathBuf, StorageError> {
        self.resolve(name)
    }

    /// `resolve`: the file of an object, which is never the folder itself
    /// nor anything outside it, and never a temporary file.
    fn resolve(&self, name: &str) -> Result<PathBuf, StorageError> {
        let clean = clean_rooted(name);
        if clean.is_empty() {
            return Err(StorageError::Failed(format!("invalid object name: {name}")));
        }
        if clean
            .last()
            .is_some_and(|base| base.starts_with(TEMP_PREFIX))
        {
            return Err(StorageError::Failed(format!(
                "reserved object name: {name}"
            )));
        }
        Ok(clean
            .iter()
            .fold(self.root.clone(), |path, part| path.join(part)))
    }
}

#[async_trait]
impl Storage for LocalStorage {
    async fn put(&self, name: &str, data: Bytes) -> Result<(), StorageError> {
        let full = self.resolve(name)?;
        let name = name.to_owned();
        blocking(move || put_file(&full, &data, &name)).await
    }

    async fn get(&self, name: &str) -> Result<Bytes, StorageError> {
        let full = self.resolve(name)?;
        let name = name.to_owned();
        blocking(move || match fs::read(&full) {
            Ok(data) => Ok(Bytes::from(data)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(StorageError::NotFound),
            Err(error) => Err(failed(&format!("failed to read {name}"), error)),
        })
        .await
    }

    async fn delete(&self, name: &str) -> Result<(), StorageError> {
        let full = self.resolve(name)?;
        let name = name.to_owned();
        blocking(move || {
            remove_all(&full).map_err(|error| failed(&format!("failed to delete {name}"), error))
        })
        .await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Entry>, StorageError> {
        let full = self.resolve(prefix)?;
        let prefix = prefix.to_owned();
        blocking(move || {
            let entries = match fs::read_dir(&full) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(error) => return Err(failed(&format!("failed to list {prefix}"), error)),
            };
            let mut names = Vec::new();
            for entry in entries {
                let entry =
                    entry.map_err(|error| failed(&format!("failed to list {prefix}"), error))?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with(TEMP_PREFIX) {
                    names.push(name);
                }
            }
            // os.ReadDir sorts by name.
            names.sort_unstable();
            Ok(names.into_iter().map(Entry::named).collect())
        })
        .await
    }
}

/// `Put`: write a temporary file beside the object, then rename it into
/// place, so a reader never sees half an object.
fn put_file(full: &Path, data: &[u8], name: &str) -> Result<(), StorageError> {
    let dir = full.parent().unwrap_or_else(|| Path::new("."));
    create_dirs(dir)
        .map_err(|error| failed(&format!("failed to create folder {}", dir.display()), error))?;
    let (tmp_path, mut tmp) = create_temp(dir).map_err(|error| {
        failed(
            &format!("failed to create temp file in {}", dir.display()),
            error,
        )
    })?;
    let result = (|| {
        tmp.write_all(data)
            .map_err(|error| failed(&format!("failed to write {name}"), error))?;
        drop(tmp);
        fs::rename(&tmp_path, full)
            .map_err(|error| failed(&format!("failed to commit {name}"), error))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// `os.CreateTemp(dir, ".xdrive-tmp-*")`: a new file with a random number
/// in its name, readable by this user only.
fn create_temp(dir: &Path) -> io::Result<(PathBuf, fs::File)> {
    let mut last = io::Error::from(io::ErrorKind::AlreadyExists);
    for _ in 0..10_000 {
        let path = dir.join(format!("{TEMP_PREFIX}{}", rand::random::<u32>()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

/// `os.MkdirAll(dir, 0o700)`.
fn create_dirs(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// `os.RemoveAll`: a file, or a folder with all it holds; a link is
/// removed, not followed; nothing there is fine.
fn remove_all(path: &Path) -> io::Result<()> {
    let result = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) => Err(error),
    };
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The parts of Go's `path.Clean("/" + name)`: no empty or `.` part, and a
/// `..` takes the part before it away, never going above the root.
fn clean_rooted(name: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts
}

fn failed(context: &str, error: io::Error) -> StorageError {
    StorageError::Failed(format!("{context}: {error}"))
}

/// Runs a file operation off the runtime's threads.
async fn blocking<T, F>(operation: F) -> Result<T, StorageError>
where
    F: FnOnce() -> Result<T, StorageError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|error| StorageError::Failed(format!("file operation stopped: {error}")))?
}

// ---- The segment engine ------------------------------------------
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::join_all;
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::time::{sleep, Instant, MissedTickBehavior};


/// A writer holds back a growing buffer for at most this many flush ticks,
/// so that a burst goes out in one segment instead of many.
const MAX_COALESCED_TICKS: u32 = 8;

/// A signal that stops a direction's tasks.
#[derive(Clone, Debug, Default)]
pub(crate) struct Cancel(Arc<CancelInner>);

#[derive(Debug, Default)]
struct CancelInner {
    cancelled: AtomicBool,
    notify: Notify,
}

impl Cancel {
    pub(crate) fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// `walWriter`: buffers what is written and stores it as segments, at most
/// `concurrency` at a time, each once the buffer holds a full one or has
/// stopped growing.
#[derive(Clone, Debug)]
pub(crate) struct WalWriter {
    inner: Arc<WriterInner>,
}

#[derive(Debug)]
struct WriterInner {
    storage: Arc<dyn Storage>,
    prefix: String,
    params: Params,
    /// One permit for each segment being stored.
    uploads: Arc<Semaphore>,
    state: Mutex<WriterState>,
    /// Notified whenever a segment is done.
    settled: Notify,
    cancel: Cancel,
}

#[derive(Debug, Default)]
struct WriterState {
    buf: Vec<u8>,
    seq: i64,
    last_size: usize,
    held: u32,
    closed: bool,
    err: Option<String>,
    /// Segments cut from the buffer that are not stored yet.
    pending: usize,
    waker: Option<Waker>,
}

impl WriterState {
    fn take_waker(&mut self) -> Option<Waker> {
        self.waker.take()
    }
}

impl WalWriter {
    pub(crate) fn new(
        storage: Arc<dyn Storage>,
        prefix: String,
        params: Params,
        cancel: Cancel,
    ) -> Self {
        let writer = Self::without_flush_loop(storage, prefix, params, cancel);
        tokio::spawn(flush_loop(Arc::clone(&writer.inner)));
        writer
    }

    fn without_flush_loop(
        storage: Arc<dyn Storage>,
        prefix: String,
        params: Params,
        cancel: Cancel,
    ) -> Self {
        Self {
            inner: Arc::new(WriterInner {
                storage,
                prefix,
                params,
                uploads: Arc::new(Semaphore::new(params.concurrency)),
                state: Mutex::new(WriterState::default()),
                settled: Notify::new(),
                cancel,
            }),
        }
    }

    /// A writer whose flush ticks only [`tick`](Self::tick) gives.
    #[cfg(test)]
    pub(super) fn manual(storage: Arc<dyn Storage>, prefix: String, params: Params) -> Self {
        Self::without_flush_loop(storage, prefix, params, Cancel::default())
    }

    /// One pass of the flush loop.
    #[cfg(test)]
    pub(super) fn tick(&self) {
        let _ = on_tick(&self.inner);
    }

    /// Waits until every segment cut so far is stored or refused.
    #[cfg(test)]
    pub(super) async fn settle(&self) {
        self.wait_settled().await;
    }

    async fn wait_settled(&self) {
        loop {
            let settled = self.inner.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            if self.inner.state.lock().unwrap().pending == 0 {
                return;
            }
            settled.await;
        }
    }

    /// `Write`: appends all of `data` to the buffer and cuts every full
    /// segment off it, as Xray-core does.
    ///
    /// Xray-core starts a goroutine for every segment and lets them pile up.
    /// Here no more than twice `concurrency` segments are cut and not yet
    /// stored: the rest of the full ones wait in the buffer, cut as stored
    /// ones make room, and a write waits while a full segment does, so that
    /// a storage slower than the sender holds the sender back instead of
    /// filling memory. Only then can a flush tick find a full segment in the
    /// buffer, where Xray-core would have cut it already.
    pub(crate) fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut state = self.inner.state.lock().unwrap();
        if let Some(err) = &state.err {
            return Poll::Ready(Err(io::Error::other(err.clone())));
        }
        if state.closed {
            return Poll::Ready(Err(closed_pipe()));
        }
        cut_full(&self.inner, &mut state);
        if state.buf.len() >= self.inner.params.segment_bytes {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.buf.extend_from_slice(data);
        cut_full(&self.inner, &mut state);
        Poll::Ready(Ok(data.len()))
    }

    /// `Close`: stores what the buffer holds, waits for every segment, then
    /// marks the end of the direction after the last one.
    pub(crate) async fn close(&self) -> io::Result<()> {
        {
            let mut state = self.inner.state.lock().unwrap();
            if state.closed {
                return Ok(());
            }
            state.closed = true;
            while !state.buf.is_empty() && state.err.is_none() {
                cut(&self.inner, &mut state);
            }
        }
        self.wait_settled().await;
        let (err, seq) = {
            let state = self.inner.state.lock().unwrap();
            (state.err.clone(), state.seq)
        };
        if let Some(err) = err {
            return Err(io::Error::other(err));
        }
        let name = object_name(&self.inner.prefix, seq, END_SUFFIX);
        tokio::select! {
            () = self.inner.cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            result = self.inner.storage.put(&name, Bytes::new()) => result.map_err(io::Error::other),
        }
    }
}

/// How many segments may be cut and not yet stored.
fn pending_limit(params: &Params) -> usize {
    params.concurrency.saturating_mul(2)
}

/// Cuts every full segment the pending limit lets.
fn cut_full(inner: &Arc<WriterInner>, state: &mut WriterState) {
    while state.buf.len() >= inner.params.segment_bytes
        && state.pending < pending_limit(&inner.params)
    {
        cut(inner, state);
    }
}

/// `flushLocked`: cuts one segment off the buffer and stores it in the
/// background.
fn cut(inner: &Arc<WriterInner>, state: &mut WriterState) {
    let size = state.buf.len().min(inner.params.segment_bytes);
    let chunk = Bytes::copy_from_slice(&state.buf[..size]);
    state.buf.drain(..size);
    let seq = state.seq;
    state.seq += 1;
    state.last_size = state.buf.len();
    state.held = 0;
    state.pending += 1;
    tokio::spawn(upload(Arc::clone(inner), seq, chunk));
}

/// `upload`: stores one segment, or on failure fails the writer and leaves
/// `.err` in its place for the reader.
async fn upload(inner: Arc<WriterInner>, seq: i64, chunk: Bytes) {
    let permit = tokio::select! {
        () = inner.cancel.cancelled() => None,
        permit = Arc::clone(&inner.uploads).acquire_owned() => permit.ok(),
    };
    if let Some(_permit) = permit {
        let name = object_name(&inner.prefix, seq, SEG_SUFFIX);
        let stored = tokio::select! {
            () = inner.cancel.cancelled() => Ok(()),
            result = inner.storage.put(&name, chunk) => result,
        };
        if let Err(error) = stored {
            fail(&inner, format!("failed to store segment > {error}"));
            let marker = object_name(&inner.prefix, seq, ERR_SUFFIX);
            tokio::select! {
                () = inner.cancel.cancelled() => {}
                _ = inner.storage.put(&marker, Bytes::new()) => {}
            }
        }
    }
    let waker = {
        let mut state = inner.state.lock().unwrap();
        state.pending -= 1;
        if !state.closed && state.err.is_none() {
            cut_full(&inner, &mut state);
        }
        state.take_waker()
    };
    inner.settled.notify_waiters();
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn fail(inner: &WriterInner, error: String) {
    let waker = {
        let mut state = inner.state.lock().unwrap();
        state.err.get_or_insert(error);
        state.take_waker()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// `flushLoop`: every flush interval, stores the buffer once it stopped
/// growing or was held back long enough.
async fn flush_loop(inner: Arc<WriterInner>) {
    let period = inner.params.flush_interval;
    let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = inner.cancel.cancelled() => return,
            _ = ticker.tick() => {}
        }
        if on_tick(&inner) {
            return;
        }
    }
}

/// One pass of `flushLoop`'s body; true once the loop is done.
fn on_tick(inner: &Arc<WriterInner>) -> bool {
    let mut state = inner.state.lock().unwrap();
    if !state.closed && state.err.is_none() && !state.buf.is_empty() && ready_to_flush(&mut state) {
        // Past the pending limit the segment waits for the next tick.
        if state.pending < pending_limit(&inner.params) {
            cut(inner, &mut state);
        }
    }
    state.closed || state.err.is_some()
}

/// `io.ErrClosedPipe`.
fn closed_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe")
}

/// `readyToFlush`: a buffer that grew since the last tick waits, up to
/// `MAX_COALESCED_TICKS` ticks in a row.
fn ready_to_flush(state: &mut WriterState) -> bool {
    let grew = state.buf.len() > state.last_size;
    state.last_size = state.buf.len();
    if grew && state.held < MAX_COALESCED_TICKS {
        state.held += 1;
        return false;
    }
    state.held = 0;
    true
}

/// What a reader hands its stream: the error it stopped with, and a wake
/// the stream's writes give it.
#[derive(Debug, Default)]
pub(crate) struct ReaderShared {
    err: Mutex<Option<String>>,
    wake: Notify,
}

impl ReaderShared {
    /// `Err`: why the reader stopped, or `None` at the end of the direction.
    pub(crate) fn error(&self) -> Option<io::Error> {
        self.err.lock().unwrap().clone().map(io::Error::other)
    }

    fn set_error(&self, error: String) {
        self.err.lock().unwrap().get_or_insert(error);
    }

    /// `Wake`: polls now, as an answer to what was just written is likely.
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }
}

/// `walReader`: polls a direction's listing, fetches the segments that
/// follow in order, `concurrency` at a time, and deletes what it read.
pub(crate) struct WalReader {
    storage: Arc<dyn Storage>,
    prefix: String,
    params: Params,
    seq: i64,
    hole_since: Option<Instant>,
    chunks: mpsc::Sender<Bytes>,
    discards: mpsc::Sender<String>,
    shared: Arc<ReaderShared>,
    cancel: Cancel,
}

impl WalReader {
    /// A reader nobody runs: tests call [`poll_once`](Self::poll_once). Its
    /// segments and discards queue up for the caller to take.
    #[cfg(test)]
    pub(super) fn manual(
        storage: Arc<dyn Storage>,
        prefix: String,
        params: Params,
    ) -> (Self, mpsc::Receiver<Bytes>, mpsc::Receiver<String>) {
        let (chunks, received) = mpsc::channel(1024);
        let (discards, discarded) = mpsc::channel(discard_queue(&params));
        let reader = Self {
            storage,
            prefix,
            params,
            seq: 0,
            hole_since: None,
            chunks,
            discards,
            shared: Arc::new(ReaderShared::default()),
            cancel: Cancel::default(),
        };
        (reader, received, discarded)
    }

    /// One `poll`: whether it advanced, whether it reached the end, and why
    /// it failed, with the number it reads next.
    #[cfg(test)]
    pub(super) async fn poll_once(&mut self) -> (bool, bool, Option<String>, i64) {
        let polled = self.poll().await;
        (polled.advanced, polled.eof, polled.error, self.seq)
    }

    /// Starts the reader and returns where its segments arrive.
    pub(crate) fn spawn(
        storage: Arc<dyn Storage>,
        prefix: String,
        params: Params,
        cancel: Cancel,
    ) -> (mpsc::Receiver<Bytes>, Arc<ReaderShared>) {
        let (chunks, received) = mpsc::channel(params.concurrency);
        let (discards, discarded) = mpsc::channel(discard_queue(&params));
        let shared = Arc::new(ReaderShared::default());
        tokio::spawn(discard_loop(
            Arc::clone(&storage),
            discarded,
            params.concurrency,
            cancel.clone(),
        ));
        let reader = Self {
            storage,
            prefix,
            params,
            seq: 0,
            hole_since: None,
            chunks,
            discards,
            shared: Arc::clone(&shared),
            cancel,
        };
        tokio::spawn(reader.run());
        (received, shared)
    }

    /// `run`: polls every `min_poll_interval` while data moves and for the
    /// eager window after, then twice as seldom each time up to
    /// `max_poll_interval`; a wake polls again at once, but no sooner than
    /// `min_poll_interval` after the last poll.
    async fn run(mut self) {
        let mut delay = self.params.min_poll_interval;
        let mut active = Instant::now();
        loop {
            let polled = Instant::now();
            let outcome = self.poll().await;
            if let Some(error) = outcome.error {
                self.shared.set_error(error);
                return;
            }
            if outcome.eof {
                return;
            }
            if outcome.advanced {
                active = Instant::now();
                delay = self.params.min_poll_interval;
            } else if active.elapsed() < self.params.eager_window {
                delay = self.params.min_poll_interval;
            } else {
                delay = (delay * 2).min(self.params.max_poll_interval);
            }
            let shared = Arc::clone(&self.shared);
            tokio::select! {
                () = self.cancel.cancelled() => return,
                () = sleep(delay) => {}
                () = shared.wake.notified() => {
                    active = Instant::now();
                    delay = self.params.min_poll_interval;
                    let rest = self.params.min_poll_interval.saturating_sub(polled.elapsed());
                    if rest > Duration::ZERO {
                        tokio::select! {
                            () = self.cancel.cancelled() => return,
                            () = sleep(rest) => {}
                        }
                    }
                }
            }
        }
    }

    /// `poll`: one listing, and every segment it lets the reader take.
    async fn poll(&mut self) -> Polled {
        let mut polled = Polled::default();
        let listed = tokio::select! {
            () = self.cancel.cancelled() => return polled.end(),
            listed = self.storage.list(&self.prefix) => match listed {
                Ok(listed) => listed,
                Err(error) => return polled.fail(error.to_string()),
            },
        };
        if listed.is_empty() {
            return polled;
        }
        let mut pending: HashMap<i64, (EntryKind, Entry)> = HashMap::with_capacity(listed.len());
        let mut ahead = false;
        for entry in listed {
            let Some((seq, kind)) = parse_entry(&entry.name) else {
                continue;
            };
            ahead |= seq > self.seq;
            pending.insert(seq, (kind, entry));
        }
        if !pending.contains_key(&self.seq) && ahead {
            match self.hole_since {
                None => self.hole_since = Some(Instant::now()),
                Some(since) if since.elapsed() >= self.params.hole_timeout => {
                    return polled.fail(format!(
                        "segment {} never arrived while later ones did, the peer lost it",
                        self.seq
                    ));
                }
                Some(_) => {}
            }
        } else {
            self.hole_since = None;
        }
        loop {
            if let Some((EntryKind::Failed, entry)) = pending.get(&self.seq) {
                self.discard(&entry.name);
                return polled.fail(format!("the peer could not store segment {}", self.seq));
            }
            let batch = match self.next_batch(&pending) {
                Batch::Done => return polled.end(),
                Batch::Segments(batch) if batch.is_empty() => return polled,
                Batch::Segments(batch) => batch,
            };
            let chunks = match self.fetch(&batch).await {
                Ok(chunks) => chunks,
                // Listed but gone or not there yet: the next poll sees.
                Err(StorageError::NotFound) => return polled,
                Err(error) => return polled.fail(error.to_string()),
            };
            for (chunk, entry) in chunks.into_iter().zip(&batch) {
                tokio::select! {
                    () = self.cancel.cancelled() => return polled.end(),
                    sent = self.chunks.send(chunk) => {
                        if sent.is_err() {
                            return polled.end();
                        }
                    }
                }
                self.seq += 1;
                polled.advanced = true;
                self.discard(&entry.name);
            }
        }
    }

    /// `nextBatch`: the segments that follow on from the next one, up to
    /// `concurrency`, or the end when that is what comes next.
    fn next_batch(&self, pending: &HashMap<i64, (EntryKind, Entry)>) -> Batch {
        let mut batch = Vec::new();
        for offset in 0..self.params.concurrency as i64 {
            let Some((kind, entry)) = pending.get(&(self.seq + offset)) else {
                break;
            };
            match kind {
                EntryKind::Segment => batch.push(entry.clone()),
                EntryKind::End if offset == 0 => {
                    self.discard(&entry.name);
                    return Batch::Done;
                }
                _ => break,
            }
        }
        Batch::Segments(batch)
    }

    /// `fetch`: the batch's segments, all asked for at once; the first
    /// failure in order wins.
    async fn fetch(&self, batch: &[Entry]) -> Result<Vec<Bytes>, StorageError> {
        let requests = batch.iter().map(|entry| async move {
            match &entry.inline {
                Some(inline) => Ok(inline.clone()),
                None => {
                    let name = format!("{}/{}", self.prefix, entry.name);
                    self.storage.get(&name).await
                }
            }
        });
        let fetched = tokio::select! {
            () = self.cancel.cancelled() => return Err(StorageError::Failed("the session is closed".to_owned())),
            fetched = join_all(requests) => fetched,
        };
        fetched.into_iter().collect()
    }

    /// `discard`: deletes an object it read, in the background; when too
    /// many wait already, the server's collection takes it later.
    fn discard(&self, name: &str) {
        let _ = self.discards.try_send(format!("{}/{name}", self.prefix));
    }
}

/// What one poll did: whether it took a segment, whether the direction
/// ended, and why it failed, as `poll`'s three results.
#[derive(Default)]
struct Polled {
    advanced: bool,
    eof: bool,
    error: Option<String>,
}

impl Polled {
    fn end(mut self) -> Self {
        self.eof = true;
        self
    }

    fn fail(mut self, error: String) -> Self {
        self.error = Some(error);
        self
    }
}

enum Batch {
    Segments(Vec<Entry>),
    Done,
}

/// How many reads may wait to be deleted: four times `concurrency`, as in
/// Xray-core; past that a read object is left to the server's collection.
fn discard_queue(params: &Params) -> usize {
    4 * params.concurrency
}

/// `discardLoop`: deletes what the reader read, `concurrency` at a time,
/// until the session closes.
async fn discard_loop(
    storage: Arc<dyn Storage>,
    mut names: mpsc::Receiver<String>,
    concurrency: usize,
    cancel: Cancel,
) {
    let slots = Arc::new(Semaphore::new(concurrency));
    let mut deletes = tokio::task::JoinSet::new();
    loop {
        let name = tokio::select! {
            () = cancel.cancelled() => break,
            name = names.recv() => match name {
                Some(name) => name,
                None => break,
            },
        };
        let permit = tokio::select! {
            () = cancel.cancelled() => break,
            permit = Arc::clone(&slots).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let storage = Arc::clone(&storage);
        let cancel = cancel.clone();
        deletes.spawn(async move {
            let _permit = permit;
            tokio::select! {
                () = cancel.cancelled() => {}
                _ = storage.delete(&name) => {}
            }
        });
        while deletes.try_join_next().is_some() {}
    }
    while deletes.join_next().await.is_some() {}
}

// ---- One session as a byte stream -------------------------------------------
//!
//! Xray-core v26.10.31's `Conn` in segments only: what is written goes to
//! the storage under one prefix, what is read comes from the other. (The
//! slots path of the old tree is deferred; see the module docs.)

/// How long a stream dropped without a shutdown keeps storing what it had
/// buffered and its end mark. Xray-core's `Close` blocks for as long as
/// that takes; a drop cannot block, so the work goes on in the background,
/// for this long at most.
const BACKGROUND_CLOSE: Duration = Duration::from_secs(120);

type CloseFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// A session: what is written goes to the storage under one prefix, what
/// is read comes from the other.
pub(crate) struct XdriveStream {
    writer: WalWriter,
    writer_cancel: Cancel,
    chunks: mpsc::Receiver<Bytes>,
    reader: Arc<ReaderShared>,
    reader_cancel: Cancel,
    read_buf: Bytes,
    /// The shutdown under way, until it is done.
    closing: Option<CloseFuture>,
    shut: bool,
}

impl XdriveStream {
    /// `newConn`: a session that writes `write_prefix` and reads `read_prefix`.
    pub(crate) fn new(
        storage: Arc<dyn Storage>,
        write_prefix: String,
        read_prefix: String,
        params: Params,
    ) -> Self {
        let writer_cancel = Cancel::default();
        let reader_cancel = Cancel::default();
        let writer = WalWriter::new(
            Arc::clone(&storage),
            write_prefix,
            params,
            writer_cancel.clone(),
        );
        let (chunks, reader) =
            WalReader::spawn(storage, read_prefix, params, reader_cancel.clone());
        Self {
            writer,
            writer_cancel,
            chunks,
            reader,
            reader_cancel,
            read_buf: Bytes::new(),
            closing: None,
            shut: false,
        }
    }
}

impl AsyncRead for XdriveStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.read_buf.is_empty() {
            match this.chunks.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => this.read_buf = chunk,
                Poll::Ready(None) => {
                    return Poll::Ready(match this.reader.error() {
                        Some(error) => Err(error),
                        None => Ok(()),
                    });
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        let size = this.read_buf.len().min(output.remaining());
        output.put_slice(&this.read_buf[..size]);
        this.read_buf.advance(size);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for XdriveStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = this.writer.poll_write(cx, data);
        if let Poll::Ready(Ok(_)) = written {
            this.reader.wake();
        }
        written
    }

    /// Segments go out as the writer's flush loop cuts them, as in
    /// Xray-core, whose connection has no flush either.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Ends the written direction: stores the rest and the end mark. The
    /// read direction goes on until the peer ends its own.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shut {
            return Poll::Ready(Ok(()))
        }
        let writer = this.writer.clone();
        let result = ready!(this
            .closing
            .get_or_insert_with(|| Box::pin(async move { writer.close().await }))
            .as_mut()
            .poll(cx));
        this.closing = None;
        this.shut = true;
        Poll::Ready(result)
    }
}

impl Drop for XdriveStream {
    fn drop(&mut self) {
        self.reader_cancel.cancel();
        if self.shut {
            self.writer_cancel.cancel();
            return;
        }
        let writer = self.writer.clone();
        let cancel = self.writer_cancel.clone();
        let closing = self.closing.take();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    let close = async move {
                        match closing {
                            Some(closing) => closing.await,
                            None => writer.close().await,
                        }
                    };
                    let _ = tokio::time::timeout(BACKGROUND_CLOSE, close).await;
                    cancel.cancel();
                });
            }
            Err(_) => cancel.cancel(),
        }
    }
}

impl TransportStream for XdriveStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

// ---- Go's JSON reading -------------------------------------------
mod gojson {
use serde_json::{Map, Value};

/// Go's key folding for struct fields: ASCII letters in any case, the
/// Kelvin sign as `k` and the long s as `s`.
fn fold(key: &str) -> String {
    key.chars()
        .map(|c| match c {
            '\u{212A}' => 'k',
            '\u{017F}' => 's',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// The value Go decodes into the field `name`: the exact key, else one that
/// folds to it.
pub(crate) fn field<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    object.get(name).or_else(|| {
        let folded = fold(name);
        object
            .iter()
            .filter(|(key, _)| fold(key) == folded)
            .map(|(_, value)| value)
            .next_back()
    })
}

/// A Go `string` field: `null` or absent is empty, anything else not a
/// string fails the whole decode.
pub(crate) fn string(object: &Map<String, Value>, name: &str) -> Result<String, ()> {
    match field(object, name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(()),
    }
}

/// A Go `int64` field: a whole number in range, `null` or absent is zero.
pub(crate) fn int64(object: &Map<String, Value>, name: &str) -> Result<i64, ()> {
    match field(object, name) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number.as_i64().ok_or(()),
        Some(_) => Err(()),
    }
}

/// A Go struct field: an object, `null` or absent being none.
pub(crate) fn object<'a>(
    object: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>, ()> {
    match field(object, name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(inner)) => Ok(Some(inner)),
        Some(_) => Err(()),
    }
}

/// The top-level object of a payload, as `json.Unmarshal` into a struct
/// takes it: `null` is an empty one, anything else not an object fails.
pub(crate) fn root(payload: &[u8]) -> Result<Map<String, Value>, ()> {
    match serde_json::from_str(&String::from_utf8_lossy(payload)) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(Value::Null) => Ok(Map::new()),
        _ => Err(()),
    }
}

/// `json.Marshal` of a string: quoted, with `<`, `>` and `&` escaped as
/// HTML-safe `\u00XX`, U+2028 and U+2029 escaped, and Go's short escapes.
pub(crate) fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
}

// ---- Dotted JSON paths -------------------------------------------
use serde_json::Value;

/// `jsonWalk`: the value at `path`, `None` when the payload is not JSON or
/// a step is missing or not an object. Go reads a byte that is not UTF-8 in
/// a string as U+FFFD; outside one it is a syntax error either way.
fn walk(payload: &[u8], path: &str) -> Option<Value> {
    let mut node: Value = serde_json::from_str(&String::from_utf8_lossy(payload)).ok()?;
    for key in path.split('.') {
        node = match node {
            Value::Object(mut object) => object.remove(key)?,
            _ => return None,
        };
    }
    Some(node)
}

/// `jsonString`: the string at `path`, empty for anything else.
pub(crate) fn json_string(payload: &[u8], path: &str) -> String {
    match walk(payload, path) {
        Some(Value::String(text)) => text,
        _ => String::new(),
    }
}

/// `jsonNumber`: the number at `path` cut to an integer as Go's
/// `int64(float64)` cuts it, zero for anything else.
pub(crate) fn json_number(payload: &[u8], path: &str) -> i64 {
    match walk(payload, path) {
        Some(Value::Number(number)) => number.as_f64().map(go_int64).unwrap_or(0),
        _ => 0,
    }
}

/// Go's conversion of a finite float to `int64`: toward zero, and beyond
/// the range whatever the machine gives, which the Go spec leaves to the
/// implementation. arm64, where phones and Apple's computers run Xray-core,
/// saturates, and so does this; amd64 gives the minimum on either side.
fn go_int64(value: f64) -> i64 {
    if value >= 9_223_372_036_854_775_807.0 {
        i64::MAX
    } else if value <= -9_223_372_036_854_775_808.0 {
        i64::MIN
    } else {
        value as i64
    }
}

// ---- Go RE2 patterns ---------------------------------------------
use regex::Regex;

/// Go's `maxRepeat`.
const MAX_REPEAT: u32 = 1000;

/// A compiled `namesRegex`.
#[derive(Clone, Debug)]
pub(crate) struct GoRegex {
    regex: Regex,
}

impl GoRegex {
    /// `regexp.Compile`.
    pub(crate) fn compile(pattern: &str) -> Result<Self, String> {
        let translated = translate(pattern)?;
        let regex =
            Regex::new(&translated).map_err(|error| format!("error parsing regexp: {error}"))?;
        Ok(Self { regex })
    }

    /// `NumSubexp`.
    pub(crate) fn num_subexp(&self) -> usize {
        self.regex.captures_len() - 1
    }

    /// `FindAllStringSubmatch(text, -1)`: every match, an empty one right
    /// after the previous match left out, its groups empty when unmatched.
    pub(crate) fn find_all_submatch(&self, text: &str) -> Vec<Vec<String>> {
        let mut found = Vec::new();
        let mut pos = 0;
        let mut prev_end: Option<usize> = None;
        while pos <= text.len() {
            let Some(captures) = self.regex.captures_at(text, pos) else {
                break;
            };
            let whole = captures.get(0).expect("a match");
            let mut accept = true;
            if whole.end() == pos {
                if Some(whole.start()) == prev_end {
                    accept = false;
                }
                pos += text[pos..].chars().next().map_or(1, char::len_utf8);
            } else {
                pos = whole.end();
            }
            prev_end = Some(whole.end());
            if accept {
                found.push(
                    (0..captures.len())
                        .map(|group| {
                            captures
                                .get(group)
                                .map_or_else(String::new, |m| m.as_str().to_owned())
                        })
                        .collect(),
                );
            }
        }
        found
    }
}

fn error(code: &str, expr: &str) -> String {
    format!("error parsing regexp: {code}: `{expr}`")
}

struct Translator<'a> {
    pattern: &'a str,
    chars: Vec<(usize, char)>,
    pos: usize,
    out: String,
    /// Open groups.
    depth: usize,
    /// Whether the last item was a repeat, for Go's nested-repeat check.
    /// Where the repeat operator just before the cursor began, if any.
    last_repeat: Option<usize>,
    /// Whether something stands before a repeat operator.
    has_operand: bool,
}

/// The `regex` crate pattern that matches what Go's `pattern` matches.
pub(crate) fn translate(pattern: &str) -> Result<String, String> {
    let mut translator = Translator {
        pattern,
        chars: pattern.char_indices().collect(),
        pos: 0,
        out: String::new(),
        depth: 0,
        last_repeat: None,
        has_operand: false,
    };
    translator.run()?;
    Ok(translator.out)
}

impl Translator<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).map(|(_, c)| *c)
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).map(|(_, c)| *c)
    }

    fn rest(&self) -> &str {
        match self.chars.get(self.pos) {
            Some((at, _)) => &self.pattern[*at..],
            None => "",
        }
    }

    fn operand(&mut self, text: &str) {
        self.out.push_str(text);
        self.has_operand = true;
        self.last_repeat = None;
    }

    fn run(&mut self) -> Result<(), String> {
        while let Some(c) = self.peek() {
            match c {
                '(' => self.group()?,
                ')' => {
                    if self.depth == 0 {
                        return Err(error("unexpected )", self.pattern));
                    }
                    self.depth -= 1;
                    self.pos += 1;
                    self.operand(")");
                }
                '|' => {
                    self.pos += 1;
                    self.out.push('|');
                    self.has_operand = false;
                    self.last_repeat = None;
                }
                '*' | '+' | '?' => {
                    let start = self.pos;
                    self.pos += 1;
                    self.repeat(&c.to_string(), start)?;
                }
                '{' => match self.counted()? {
                    Some(text) => {
                        let start = self.pos - text.chars().count();
                        self.repeat(&text, start)?;
                    }
                    // Perl: a brace that starts no repeat is itself.
                    None => {
                        self.pos += 1;
                        self.operand("\\{");
                    }
                },
                '[' => {
                    let class = self.class()?;
                    self.operand(&class);
                }
                '\\' => self.escape()?,
                '.' | '^' | '$' => {
                    self.pos += 1;
                    self.operand(&c.to_string());
                }
                other => {
                    self.pos += 1;
                    self.operand(&regex::escape(&other.to_string()));
                }
            }
        }
        if self.depth > 0 {
            return Err(error("missing closing )", self.pattern));
        }
        Ok(())
    }

    /// A repeat operator that began at `start`, with its lazy `?`, checked
    /// in Go's order: a repeat right after another first, then one with
    /// nothing to repeat, each error naming what Go's does.
    fn repeat(&mut self, op: &str, start: usize) -> Result<(), String> {
        let lazy = self.peek() == Some('?');
        if lazy {
            self.pos += 1;
        }
        if let Some(previous) = self.last_repeat {
            return Err(error(
                "invalid nested repetition operator",
                &self.slice(previous, self.pos),
            ));
        }
        if !self.has_operand {
            return Err(error(
                "missing argument to repetition operator",
                &self.slice(start, self.pos),
            ));
        }
        self.out.push_str(op);
        if lazy {
            self.out.push('?');
        }
        self.last_repeat = Some(start);
        Ok(())
    }

    /// `{n}`, `{n,}` or `{n,m}` at the cursor, `None` when the brace starts
    /// none of them.
    fn counted(&mut self) -> Result<Option<String>, String> {
        let rest = self.rest();
        let Some(close) = rest.find('}') else {
            return Ok(None);
        };
        let inner = &rest[1..close];
        let (min, max) = match inner.split_once(',') {
            Some((min, max)) => (min, Some(max)),
            None => (inner, None),
        };
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(min) || max.is_some_and(|m| !m.is_empty() && !digits(m)) {
            return Ok(None);
        }
        let parse = |s: &str| s.parse::<u32>().unwrap_or(u32::MAX);
        let low = parse(min);
        let high = max.filter(|m| !m.is_empty()).map(parse);
        if low > MAX_REPEAT || high.is_some_and(|h| h > MAX_REPEAT || h < low) {
            return Err(error("invalid repeat count", &rest[..=close]));
        }
        let text = rest[..=close].to_owned();
        self.pos += text.chars().count();
        Ok(Some(text))
    }

    fn group(&mut self) -> Result<(), String> {
        let rest = self.rest().to_owned();
        // Go takes a named capture only when something follows its opening.
        let named = if rest.len() > 4 && rest.starts_with("(?P<") {
            rest.strip_prefix("(?P<")
        } else if rest.len() > 3 && rest.starts_with("(?<") {
            rest.strip_prefix("(?<")
        } else {
            None
        };
        if let Some(after) = named {
            let Some(end) = after.find('>') else {
                return Err(error("invalid named capture", &rest));
            };
            let name = &after[..end];
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(error(
                    "invalid named capture",
                    &rest[..rest.len() - after.len() + end + 1],
                ));
            }
            let consumed = rest.len() - after.len() + end + 1;
            self.pos += rest[..consumed].chars().count();
            self.out.push_str(&format!("(?P<{name}>"));
            self.depth += 1;
            self.has_operand = false;
            self.last_repeat = None;
            return Ok(());
        }
        if let Some(after) = rest.strip_prefix("(?") {
            // Flags: (?flags) or (?flags:re), flags from imsU with one '-'.
            let mut seen_minus = false;
            let mut seen_flag = false;
            let mut flags = String::new();
            for (index, c) in after.char_indices() {
                match c {
                    'i' | 'm' | 's' | 'U' => {
                        seen_flag = true;
                        flags.push(c);
                    }
                    '-' if !seen_minus => {
                        seen_minus = true;
                        seen_flag = false;
                        flags.push('-');
                    }
                    ':' | ')' => {
                        if seen_minus && !seen_flag {
                            return Err(error(
                                "invalid or unsupported Perl syntax",
                                &rest[..2 + index + 1],
                            ));
                        }
                        self.pos += rest[..2 + index + 1].chars().count();
                        if c == ':' {
                            self.out.push_str(&format!("(?{flags}:"));
                            self.depth += 1;
                            self.has_operand = false;
                        } else if !flags.is_empty() {
                            self.out.push_str(&format!("(?{flags})"));
                        }
                        // An empty `(?)` sets no flag, in Go as here.
                        self.last_repeat = None;
                        return Ok(());
                    }
                    _ => {
                        return Err(error(
                            "invalid or unsupported Perl syntax",
                            &rest[..2 + index + c.len_utf8()],
                        ))
                    }
                }
            }
            return Err(error("invalid or unsupported Perl syntax", &rest));
        }
        self.pos += 1;
        self.out.push('(');
        self.depth += 1;
        self.has_operand = false;
        self.last_repeat = None;
        Ok(())
    }

    /// An escape outside a class.
    fn escape(&mut self) -> Result<(), String> {
        let Some(c) = self.peek_at(1) else {
            return Err(error("trailing backslash at end of expression", ""));
        };
        match c {
            'd' | 'D' | 's' | 'S' | 'w' | 'W' => {
                self.pos += 2;
                let class = perl_class(c);
                self.operand(&format!("[{class}]"));
            }
            'b' | 'B' => {
                self.pos += 2;
                self.operand(&format!("(?-u:\\{c})"));
            }
            'A' | 'z' => {
                self.pos += 2;
                self.operand(&format!("\\{c}"));
            }
            'p' | 'P' => {
                let class = self.unicode_class()?;
                self.operand(&class);
            }
            'Q' => {
                self.pos += 2;
                let rest = self.rest().to_owned();
                let (literal, consumed) = match rest.find("\\E") {
                    Some(end) => (&rest[..end], end + 2),
                    None => (rest.as_str(), rest.len()),
                };
                self.pos += rest[..consumed].chars().count();
                if !literal.is_empty() {
                    let escaped = regex::escape(literal);
                    self.operand(&format!("(?:{escaped})"));
                }
            }
            _ => {
                let ch = self.escaped_char()?;
                self.operand(&format!("\\x{{{:X}}}", ch as u32));
            }
        }
        Ok(())
    }

    /// `parseEscape` of a character: octal, hex, the control letters and
    /// punctuation.
    fn escaped_char(&mut self) -> Result<char, String> {
        let start = self.pos;
        self.pos += 1;
        let c = self
            .peek()
            .ok_or_else(|| error("trailing backslash at end of expression", ""))?;
        self.pos += 1;
        let invalid = |t: &Self| error("invalid escape sequence", &t.slice(start, t.pos));
        let ch = match c {
            '1'..='7' if !self.peek().is_some_and(|d| ('0'..='7').contains(&d)) => {
                return Err(invalid(self));
            }
            '0'..='7' => {
                let mut value = c as u32 - '0' as u32;
                for _ in 1..3 {
                    match self.peek() {
                        Some(d @ '0'..='7') => {
                            value = value * 8 + (d as u32 - '0' as u32);
                            self.pos += 1;
                        }
                        _ => break,
                    }
                }
                char::from_u32(value).ok_or_else(|| invalid(self))?
            }
            'x' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    let mut value: u32 = 0;
                    let mut digits = 0;
                    loop {
                        match self.peek() {
                            Some('}') if digits > 0 => {
                                self.pos += 1;
                                break;
                            }
                            Some(d) if d.is_ascii_hexdigit() => {
                                value = value.saturating_mul(16) + d.to_digit(16).unwrap();
                                if value > 0x10FFFF {
                                    return Err(invalid(self));
                                }
                                digits += 1;
                                self.pos += 1;
                            }
                            _ => return Err(invalid(self)),
                        }
                    }
                    char::from_u32(value).ok_or_else(|| invalid(self))?
                } else {
                    let (Some(hi), Some(lo)) = (self.peek(), self.peek_at(1)) else {
                        return Err(invalid(self));
                    };
                    let (Some(hi), Some(lo)) = (hi.to_digit(16), lo.to_digit(16)) else {
                        return Err(invalid(self));
                    };
                    self.pos += 2;
                    char::from_u32(hi * 16 + lo).ok_or_else(|| invalid(self))?
                }
            }
            'a' => '\u{07}',
            'f' => '\u{0C}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\u{0B}',
            c if c.is_ascii() && !c.is_ascii_alphanumeric() => c,
            _ => return Err(invalid(self)),
        };
        Ok(ch)
    }

    fn slice(&self, from: usize, to: usize) -> String {
        let start = self
            .chars
            .get(from)
            .map_or(self.pattern.len(), |(at, _)| *at);
        let end = self.chars.get(to).map_or(self.pattern.len(), |(at, _)| *at);
        self.pattern[start..end].to_owned()
    }

    /// `\pN`, `\p{Name}`, `\PN`, `\P{Name}` or `\p{^Name}`.
    fn unicode_class(&mut self) -> Result<String, String> {
        let start = self.pos;
        let negated = self.peek_at(1) == Some('P');
        self.pos += 2;
        let name = match self.peek() {
            Some('{') => {
                let rest = self.rest().to_owned();
                let end = rest.find('}').ok_or_else(|| {
                    error(
                        "invalid character class range",
                        &self.slice(start, self.chars.len()),
                    )
                })?;
                self.pos += rest[..=end].chars().count();
                rest[1..end].to_owned()
            }
            Some(c) => {
                self.pos += 1;
                c.to_string()
            }
            None => {
                return Err(error(
                    "invalid character class range",
                    &self.slice(start, self.pos),
                ))
            }
        };
        let (name, negated) = match name.strip_prefix('^') {
            Some(name) => (name.to_owned(), !negated),
            None => (name, negated),
        };
        if name != "Any" && GO_UNICODE_NAMES.binary_search(&name.as_str()).is_err() {
            return Err(error(
                "invalid character class range",
                &self.slice(start, self.pos),
            ));
        }
        Ok(format!("\\{}{{{name}}}", if negated { 'P' } else { 'p' }))
    }

    /// A class, every character written as an escape.
    fn class(&mut self) -> Result<String, String> {
        let start = self.pos;
        self.pos += 1;
        let mut out = String::from("[");
        if self.peek() == Some('^') {
            self.pos += 1;
            out.push('^');
        }
        let mut first = true;
        let mut items = 0;
        loop {
            let Some(c) = self.peek() else {
                return Err(error(
                    "missing closing ]",
                    &self.slice(start, self.chars.len()),
                ));
            };
            if c == ']' && !first {
                self.pos += 1;
                break;
            }
            first = false;
            // POSIX classes.
            if c == '[' && self.peek_at(1) == Some(':') {
                let rest = self.rest().to_owned();
                if let Some(end) = rest[2..].find(":]") {
                    let name = &rest[2..2 + end];
                    let bare = name.strip_prefix('^').unwrap_or(name);
                    if !POSIX_CLASSES.contains(&bare) {
                        return Err(error("invalid character class range", &rest[..end + 4]));
                    }
                    self.pos += rest[..end + 4].chars().count();
                    out.push_str(&format!("[:{name}:]"));
                    items += 1;
                    continue;
                }
            }
            if c == '\\' {
                match self.peek_at(1) {
                    Some(p @ ('d' | 'D' | 's' | 'S' | 'w' | 'W')) => {
                        self.pos += 2;
                        out.push_str(&format!("[{}]", perl_class(p)));
                        items += 1;
                        continue;
                    }
                    Some('p' | 'P') => {
                        let class = self.unicode_class()?;
                        out.push_str(&class);
                        items += 1;
                        continue;
                    }
                    _ => {}
                }
            }
            let range_start = self.pos;
            let low = self.class_char()?;
            let mut high = low;
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|n| n != ']') {
                self.pos += 1;
                high = self.class_char()?;
                if high < low {
                    // Go names the range alone.
                    return Err(error(
                        "invalid character class range",
                        &self.slice(range_start, self.pos),
                    ));
                }
            }
            if low == high {
                out.push_str(&format!("\\x{{{:X}}}", low as u32));
            } else {
                out.push_str(&format!("\\x{{{:X}}}-\\x{{{:X}}}", low as u32, high as u32));
            }
            items += 1;
        }
        if items == 0 {
            return Err(error("missing closing ]", &self.slice(start, self.pos)));
        }
        out.push(']');
        Ok(out)
    }

    fn class_char(&mut self) -> Result<char, String> {
        match self.peek() {
            Some('\\') => self.escaped_char(),
            Some(c) => {
                self.pos += 1;
                Ok(c)
            }
            None => Err(error("missing closing ]", self.pattern)),
        }
    }
}

/// Go's ASCII Perl classes, as class contents.
fn perl_class(c: char) -> &'static str {
    match c {
        'd' => "0-9",
        'D' => "^0-9",
        's' => "\\t\\n\\f\\r ",
        'S' => "^\\t\\n\\f\\r ",
        'w' => "0-9A-Za-z_",
        _ => "^0-9A-Za-z_",
    }
}

/// The names `\p` takes in Go 1.27: `unicode.Categories` and
/// `unicode.Scripts` of its Unicode 17.0.0 tables, besides `Any`, sorted.
const GO_UNICODE_NAMES: [&str; 212] = [
    "Adlam",
    "Ahom",
    "Anatolian_Hieroglyphs",
    "Arabic",
    "Armenian",
    "Avestan",
    "Balinese",
    "Bamum",
    "Bassa_Vah",
    "Batak",
    "Bengali",
    "Beria_Erfe",
    "Bhaiksuki",
    "Bopomofo",
    "Brahmi",
    "Braille",
    "Buginese",
    "Buhid",
    "C",
    "Canadian_Aboriginal",
    "Carian",
    "Caucasian_Albanian",
    "Cc",
    "Cf",
    "Chakma",
    "Cham",
    "Cherokee",
    "Chorasmian",
    "Cn",
    "Co",
    "Common",
    "Coptic",
    "Cs",
    "Cuneiform",
    "Cypriot",
    "Cypro_Minoan",
    "Cyrillic",
    "Deseret",
    "Devanagari",
    "Dives_Akuru",
    "Dogra",
    "Duployan",
    "Egyptian_Hieroglyphs",
    "Elbasan",
    "Elymaic",
    "Ethiopic",
    "Garay",
    "Georgian",
    "Glagolitic",
    "Gothic",
    "Grantha",
    "Greek",
    "Gujarati",
    "Gunjala_Gondi",
    "Gurmukhi",
    "Gurung_Khema",
    "Han",
    "Hangul",
    "Hanifi_Rohingya",
    "Hanunoo",
    "Hatran",
    "Hebrew",
    "Hiragana",
    "Imperial_Aramaic",
    "Inherited",
    "Inscriptional_Pahlavi",
    "Inscriptional_Parthian",
    "Javanese",
    "Kaithi",
    "Kannada",
    "Katakana",
    "Kawi",
    "Kayah_Li",
    "Kharoshthi",
    "Khitan_Small_Script",
    "Khmer",
    "Khojki",
    "Khudawadi",
    "Kirat_Rai",
    "L",
    "LC",
    "Lao",
    "Latin",
    "Lepcha",
    "Limbu",
    "Linear_A",
    "Linear_B",
    "Lisu",
    "Ll",
    "Lm",
    "Lo",
    "Lt",
    "Lu",
    "Lycian",
    "Lydian",
    "M",
    "Mahajani",
    "Makasar",
    "Malayalam",
    "Mandaic",
    "Manichaean",
    "Marchen",
    "Masaram_Gondi",
    "Mc",
    "Me",
    "Medefaidrin",
    "Meetei_Mayek",
    "Mende_Kikakui",
    "Meroitic_Cursive",
    "Meroitic_Hieroglyphs",
    "Miao",
    "Mn",
    "Modi",
    "Mongolian",
    "Mro",
    "Multani",
    "Myanmar",
    "N",
    "Nabataean",
    "Nag_Mundari",
    "Nandinagari",
    "Nd",
    "New_Tai_Lue",
    "Newa",
    "Nko",
    "Nl",
    "No",
    "Nushu",
    "Nyiakeng_Puachue_Hmong",
    "Ogham",
    "Ol_Chiki",
    "Ol_Onal",
    "Old_Hungarian",
    "Old_Italic",
    "Old_North_Arabian",
    "Old_Permic",
    "Old_Persian",
    "Old_Sogdian",
    "Old_South_Arabian",
    "Old_Turkic",
    "Old_Uyghur",
    "Oriya",
    "Osage",
    "Osmanya",
    "P",
    "Pahawh_Hmong",
    "Palmyrene",
    "Pau_Cin_Hau",
    "Pc",
    "Pd",
    "Pe",
    "Pf",
    "Phags_Pa",
    "Phoenician",
    "Pi",
    "Po",
    "Ps",
    "Psalter_Pahlavi",
    "Rejang",
    "Runic",
    "S",
    "Samaritan",
    "Saurashtra",
    "Sc",
    "Sharada",
    "Shavian",
    "Siddham",
    "Sidetic",
    "SignWriting",
    "Sinhala",
    "Sk",
    "Sm",
    "So",
    "Sogdian",
    "Sora_Sompeng",
    "Soyombo",
    "Sundanese",
    "Sunuwar",
    "Syloti_Nagri",
    "Syriac",
    "Tagalog",
    "Tagbanwa",
    "Tai_Le",
    "Tai_Tham",
    "Tai_Viet",
    "Tai_Yo",
    "Takri",
    "Tamil",
    "Tangsa",
    "Tangut",
    "Telugu",
    "Thaana",
    "Thai",
    "Tibetan",
    "Tifinagh",
    "Tirhuta",
    "Todhri",
    "Tolong_Siki",
    "Toto",
    "Tulu_Tigalari",
    "Ugaritic",
    "Vai",
    "Vithkuqi",
    "Wancho",
    "Warang_Citi",
    "Yezidi",
    "Yi",
    "Z",
    "Zanabazar_Square",
    "Zl",
    "Zp",
    "Zs",
];

/// Go's POSIX class names.
const POSIX_CLASSES: [&str; 14] = [
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
    "space", "upper", "word", "xdigit",
];

// ---- S3's XML answers --------------------------------------------
/// `s3ListPage`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ListPage {
    pub is_truncated: bool,
    pub next_continuation_token: String,
    pub keys: Vec<String>,
    pub prefixes: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Start { local: String, empty: bool },
    End { local: String },
    Text(String),
}

struct Tokenizer<'a> {
    input: &'a str,
    pos: usize,
    stack: Vec<String>,
    pending_end: Option<String>,
}

fn syntax(message: &str) -> String {
    format!("XML syntax error: {message}")
}

impl<'a> Tokenizer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            pos: 0,
            stack: Vec::new(),
            pending_end: None,
        }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    /// The next token, `None` at the end of the input.
    fn next(&mut self) -> Result<Option<Token>, String> {
        if let Some(local) = self.pending_end.take() {
            return Ok(Some(Token::End { local }));
        }
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                if self.stack.is_empty() {
                    return Ok(None);
                }
                return Err(syntax("unexpected EOF"));
            }
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                let text = decode_text(&rest[..end])?;
                self.pos += end;
                return Ok(Some(Token::Text(text)));
            }
            if let Some(body) = rest.strip_prefix("<?") {
                let end = body.find("?>").ok_or_else(|| syntax("unexpected EOF"))?;
                self.pos += 2 + end + 2;
                continue;
            }
            if let Some(body) = rest.strip_prefix("<!--") {
                let end = body.find("-->").ok_or_else(|| syntax("unexpected EOF"))?;
                if body[..end].contains("--") {
                    return Err(syntax("invalid sequence \"--\" not allowed in comments"));
                }
                self.pos += 4 + end + 3;
                continue;
            }
            if let Some(body) = rest.strip_prefix("<![CDATA[") {
                let end = body
                    .find("]]>")
                    .ok_or_else(|| syntax("unexpected EOF in CDATA section"))?;
                let text = body[..end].replace("\r\n", "\n").replace('\r', "\n");
                check_chars(&text)?;
                self.pos += 9 + end + 3;
                return Ok(Some(Token::Text(text)));
            }
            if rest.starts_with("<!") {
                self.pos += directive_len(rest)?;
                continue;
            }
            if let Some(body) = rest.strip_prefix("</") {
                let end = body.find('>').ok_or_else(|| syntax("unexpected EOF"))?;
                let name = body[..end].trim_end_matches([' ', '\t', '\r', '\n']);
                check_name(name)?;
                let local = local_name(name);
                match self.stack.pop() {
                    Some(open) if open == name => {}
                    Some(open) => {
                        return Err(syntax(&format!("element <{open}> closed by </{name}>")))
                    }
                    None => return Err(syntax(&format!("unexpected end element </{name}>"))),
                }
                self.pos += 2 + end + 1;
                return Ok(Some(Token::End { local }));
            }
            let body = &rest[1..];
            let (name, after) =
                take_name(body).ok_or_else(|| syntax("expected element name after <"))?;
            let mut cursor = &body[after..];
            loop {
                cursor = cursor.trim_start_matches([' ', '\t', '\r', '\n']);
                if let Some(after) = cursor.strip_prefix("/>") {
                    self.pos = self.input.len() - after.len();
                    self.pending_end = Some(local_name(name));
                    return Ok(Some(Token::Start {
                        local: local_name(name),
                        empty: true,
                    }));
                }
                if let Some(after) = cursor.strip_prefix('>') {
                    self.pos = self.input.len() - after.len();
                    self.stack.push(name.to_owned());
                    return Ok(Some(Token::Start {
                        local: local_name(name),
                        empty: false,
                    }));
                }
                let (_, after) = take_name(cursor)
                    .ok_or_else(|| syntax("expected attribute name in element"))?;
                cursor = cursor[after..].trim_start_matches([' ', '\t', '\r', '\n']);
                cursor = cursor
                    .strip_prefix('=')
                    .ok_or_else(|| syntax("attribute name without = in element"))?
                    .trim_start_matches([' ', '\t', '\r', '\n']);
                let quote = cursor
                    .chars()
                    .next()
                    .filter(|c| *c == '"' || *c == '\'')
                    .ok_or_else(|| syntax("unquoted or missing attribute value in element"))?;
                let value = &cursor[1..];
                let end = value.find(quote).ok_or_else(|| syntax("unexpected EOF"))?;
                if value[..end].contains('<') {
                    return Err(syntax("unescaped < inside quoted string"));
                }
                decode_text(&value[..end])?;
                cursor = &value[end + 1..];
            }
        }
    }
}

/// How long a `<!...>` directive is, its quotes and nested `<...>` included.
fn directive_len(rest: &str) -> Result<usize, String> {
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    let mut quote = None;
    for (index, &byte) in bytes.iter().enumerate() {
        match quote {
            Some(q) if byte == q => quote = None,
            Some(_) => {}
            None => match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'<' => depth += 1,
                b'>' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(index + 1);
                    }
                }
                _ => {}
            },
        }
    }
    Err(syntax("unexpected EOF"))
}

/// Go's `isName` start and rest, over the bytes a name may hold.
fn take_name(input: &str) -> Option<(&str, usize)> {
    let mut end = 0;
    for (index, ch) in input.char_indices() {
        let ok = if index == 0 {
            ch.is_alphabetic() || ch == '_' || ch == ':'
        } else {
            ch.is_alphanumeric() || matches!(ch, '_' | ':' | '.' | '-') || is_combining(ch)
        };
        if !ok {
            break;
        }
        end = index + ch.len_utf8();
    }
    (end > 0).then(|| (&input[..end], end))
}

fn is_combining(ch: char) -> bool {
    matches!(ch, '\u{00B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}')
}

fn check_name(name: &str) -> Result<(), String> {
    match take_name(name) {
        Some((_, end)) if end == name.len() => Ok(()),
        _ => Err(syntax(&format!("invalid XML name: {name}"))),
    }
}

/// The local part of a name: after its first colon, unless that colon
/// starts or ends it.
fn local_name(name: &str) -> String {
    match name.find(':') {
        Some(index) if index >= 1 && index < name.len() - 1 => name[index + 1..].to_owned(),
        _ => name.to_owned(),
    }
}

/// Character data with its entities replaced and line ends normalized.
fn decode_text(raw: &str) -> Result<String, String> {
    let raw = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw.as_str();
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let end = after
            .find(';')
            .ok_or_else(|| syntax("invalid character entity &"))?;
        let entity = &after[..end];
        let ch = match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                code.and_then(char::from_u32)
                    .filter(|ch| in_character_range(*ch))
                    .ok_or_else(|| syntax(&format!("invalid character entity &{entity};")))?
            }
        };
        out.push(ch);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    check_chars(&out)?;
    Ok(out)
}

fn in_character_range(ch: char) -> bool {
    matches!(ch, '\u{09}' | '\u{0A}' | '\u{0D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn check_chars(text: &str) -> Result<(), String> {
    match text.chars().find(|ch| !in_character_range(*ch)) {
        Some(ch) => Err(syntax(&format!(
            "illegal character code U+{:04X}",
            ch as u32
        ))),
        None => Ok(()),
    }
}

/// The root element: the first start element, whatever comes before it.
fn root(tokens: &mut Tokenizer<'_>) -> Result<String, String> {
    loop {
        match tokens.next()? {
            Some(Token::Start { local, .. }) => return Ok(local),
            Some(_) => continue,
            None => return Err("EOF".to_owned()),
        }
    }
}

/// The text of the element just opened, skipping the elements inside it.
fn text_of(tokens: &mut Tokenizer<'_>) -> Result<String, String> {
    let mut text = String::new();
    let mut depth = 0usize;
    loop {
        match tokens.next()? {
            Some(Token::Text(chunk)) if depth == 0 => text.push_str(&chunk),
            Some(Token::Text(_)) => {}
            Some(Token::Start { .. }) => depth += 1,
            Some(Token::End { .. }) if depth == 0 => return Ok(text),
            Some(Token::End { .. }) => depth -= 1,
            None => return Err(syntax("unexpected EOF")),
        }
    }
}

fn skip(tokens: &mut Tokenizer<'_>) -> Result<(), String> {
    text_of(tokens).map(|_| ())
}

/// Go's `strconv.ParseBool` of the trimmed text; empty text is false.
fn parse_bool(text: &str) -> Result<bool, String> {
    match text.trim_matches([' ', '\t', '\r', '\n']) {
        "" => Ok(false),
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        other => Err(format!(
            "strconv.ParseBool: parsing {other:?}: invalid syntax"
        )),
    }
}

/// One field struct of a slice: its one string field `field`.
fn one_field(tokens: &mut Tokenizer<'_>, field: &str) -> Result<String, String> {
    let mut value = String::new();
    loop {
        match tokens.next()? {
            Some(Token::Start { local, .. }) if local == field => value = text_of(tokens)?,
            Some(Token::Start { .. }) => skip(tokens)?,
            Some(Token::Text(_)) => {}
            Some(Token::End { .. }) => return Ok(value),
            None => return Err(syntax("unexpected EOF")),
        }
    }
}

/// `xml.Unmarshal(payload, &s3ListPage{})`.
pub(crate) fn parse_list_page(payload: &[u8]) -> Result<ListPage, String> {
    let text = std::str::from_utf8(payload).map_err(|_| syntax("invalid UTF-8"))?;
    let mut tokens = Tokenizer::new(text);
    let name = root(&mut tokens)?;
    if name != "ListBucketResult" {
        return Err(format!(
            "expected element type <ListBucketResult> but have <{name}>"
        ));
    }
    let mut page = ListPage::default();
    loop {
        match tokens.next()? {
            Some(Token::Start { local, .. }) => match local.as_str() {
                "IsTruncated" => page.is_truncated = parse_bool(&text_of(&mut tokens)?)?,
                "NextContinuationToken" => page.next_continuation_token = text_of(&mut tokens)?,
                "Contents" => page.keys.push(one_field(&mut tokens, "Key")?),
                "CommonPrefixes" => page.prefixes.push(one_field(&mut tokens, "Prefix")?),
                _ => skip(&mut tokens)?,
            },
            Some(Token::Text(_)) => {}
            Some(Token::End { .. }) => return Ok(page),
            None => return Err(syntax("unexpected EOF")),
        }
    }
}

/// `s3ErrorCode`: the `Code` of an `Error` document, empty for anything
/// else.
pub(crate) fn error_code(payload: &[u8]) -> String {
    let parse = || -> Result<String, String> {
        let text = std::str::from_utf8(payload).map_err(|_| syntax("invalid UTF-8"))?;
        let mut tokens = Tokenizer::new(text);
        if root(&mut tokens)? != "Error" {
            return Err("not an Error".to_owned());
        }
        one_field(&mut tokens, "Code")
    };
    parse().unwrap_or_default()
}

// ---- Redirects, as Go's client follows them ----------------------
use std::future::Future;

use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use xray_proxy::go_url;


/// `defaultCheckRedirect`: the most requests one call sends.
const MAX_REQUESTS: usize = 10;

/// Headers a redirect to another domain leaves behind.
const SENSITIVE: [&str; 6] = [
    "Authorization",
    "Www-Authenticate",
    "Cookie",
    "Cookie2",
    "Proxy-Authorization",
    "Proxy-Authenticate",
];

/// Headers of the body, which a redirect that drops the body leaves behind.
const BODY: [&str; 4] = [
    "Content-Encoding",
    "Content-Language",
    "Content-Location",
    "Content-Type",
];

/// A request as `http.NewRequest` holds it: the URL parsed, not yet
/// checked for a scheme and host the transport can send to.
#[derive(Clone, Debug)]
pub(crate) struct Followed {
    pub method: Method,
    pub url: go_url::Url,
    /// As `Header.Set` leaves them: one value a name, the last one set.
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub max_body: usize,
}

/// `http.NewRequest`'s reading of a URL: `url.Parse`, then an empty port
/// dropped from the host.
pub(crate) fn new_request_url(raw: &str) -> Result<go_url::Url, String> {
    let mut url = go_url::parse(raw)?;
    if url.host.rfind(':').map(|i| i as isize).unwrap_or(-1)
        > url.host.rfind(']').map(|i| i as isize).unwrap_or(-1)
        && url.host.ends_with(':')
    {
        url.host.pop();
    }
    Ok(url)
}

/// `Header.Set` over `headers`, keys canonical.
fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    let name = canonical_header_key(name);
    headers.retain(|(key, _)| *key != name);
    headers.push((name, value));
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// `redirectBehavior`: the next hop's method and whether it keeps the
/// body, or `None` when the answer is no redirect.
fn redirect_behavior(method: &Method, status: u16) -> Option<(Method, bool)> {
    match status {
        301..=303 => {
            let next = if *method == Method::GET || *method == Method::HEAD {
                method.clone()
            } else {
                Method::GET
            };
            Some((next, false))
        }
        // Every body here can be sent again, as `GetBody` of a
        // `bytes.Reader` makes it.
        307 | 308 => Some((method.clone(), true)),
        _ => None,
    }
}

/// `httpguts.PunycodeHostPort` and `ascii.ToLower` of a hostname; a name
/// that is not ASCII is not compared here, which only ever strips more.
fn canonical_host(url: &go_url::Url) -> Option<String> {
    let host = url.hostname();
    host.is_ascii().then(|| host.to_ascii_lowercase())
}

/// `isDomainOrSubdomain`.
fn is_domain_or_subdomain(sub: &str, parent: &str) -> bool {
    if sub == parent {
        return true;
    }
    if sub.contains([':', '%']) {
        return false;
    }
    sub.len() > parent.len()
        && sub.ends_with(parent)
        && sub.as_bytes()[sub.len() - parent.len() - 1] == b'.'
}

/// `shouldCopyHeaderOnRedirect`: whether `dest` is the initial host or a
/// subdomain of it.
fn should_copy_header_on_redirect(initial: &go_url::Url, dest: &go_url::Url) -> bool {
    match (canonical_host(initial), canonical_host(dest)) {
        (Some(initial), Some(dest)) => is_domain_or_subdomain(&dest, &initial),
        _ => false,
    }
}

/// `refererForURL`: the last URL without its user information, nothing
/// from `https` to `http`, a Referer set by the caller as it is.
fn referer_for(last: &go_url::Url, next: &go_url::Url, explicit: Option<&str>) -> Option<String> {
    if last.scheme == "https" && next.scheme == "http" {
        return None;
    }
    if let Some(explicit) = explicit.filter(|value| !value.is_empty()) {
        return Some(explicit.to_owned());
    }
    let mut referer = last.to_go_string();
    if last.user.is_some() {
        referer = referer.replacen(&format!("{}@", last.user_string()), "", 1);
    }
    Some(referer)
}

/// `Client.Do`: sends `initial` through `send`, then each redirect its
/// answers give, up to ten requests in all. An answer that is no redirect,
/// or one without a `Location`, is the answer.
pub(crate) async fn follow<F, Fut>(
    initial: Followed,
    mut send: F,
) -> Result<ServiceResponse, ServiceError>
where
    F: FnMut(ServiceRequest) -> Fut,
    Fut: Future<Output = Result<ServiceResponse, ServiceError>>,
{
    let mut initial_headers = Vec::with_capacity(initial.headers.len());
    for (name, value) in &initial.headers {
        set_header(&mut initial_headers, name, value.clone());
    }
    let mut method = initial.method.clone();
    let mut url = initial.url.clone();
    let mut headers = initial_headers.clone();
    let mut body = initial.body.clone();
    let mut include_body = true;
    let mut strip_sensitive = false;
    let mut sent = 0;
    loop {
        // `Client.send`: the URL's user information as Basic auth, unless the
        // request carries an Authorization of its own.
        if let Some(user) = &url.user {
            if header(&headers, "Authorization").is_none() {
                let mut pair = user.username.clone();
                pair.push(b':');
                pair.extend_from_slice(user.password.as_deref().unwrap_or_default());
                let basic = base64::engine::general_purpose::STANDARD.encode(&pair);
                set_header(&mut headers, "Authorization", format!("Basic {basic}"));
            }
        }
        let request = ServiceRequest {
            method: method.clone(),
            url: ServiceUrl::from_go(&url)?,
            headers: std::mem::take(&mut headers),
            body: std::mem::take(&mut body),
            max_body: initial.max_body,
        };
        let answer = send(request).await?;
        sent += 1;
        let Some((next_method, keeps_body)) = redirect_behavior(&method, answer.status) else {
            return Ok(answer);
        };
        // Once a hop drops the body, no later one sends it.
        include_body &= keeps_body;
        let Some(location) = answer
            .location
            .as_deref()
            .filter(|location| !location.is_empty())
        else {
            return Ok(answer);
        };
        let next = url.parse_reference(location).map_err(|error| {
            ServiceError::Request(format!(
                "failed to parse Location header {location:?}: {error}"
            ))
        })?;
        if !strip_sensitive
            && initial.url.host != next.host
            && !should_copy_header_on_redirect(&initial.url, &next)
        {
            strip_sensitive = true;
        }
        headers = initial_headers
            .iter()
            .filter(|(name, _)| {
                let sensitive = strip_sensitive && SENSITIVE.contains(&name.as_str());
                let of_body = !include_body && BODY.contains(&name.as_str());
                !(sensitive || of_body)
            })
            .cloned()
            .collect();
        if let Some(referer) = referer_for(&url, &next, header(&headers, "Referer")) {
            set_header(&mut headers, "Referer", referer);
        }
        if sent >= MAX_REQUESTS {
            return Err(ServiceError::Request(format!(
                "{location:?}: stopped after 10 redirects"
            )));
        }
        body = if include_body {
            initial.body.clone()
        } else {
            Bytes::new()
        };
        method = next_method;
        url = next;
    }
}

// ---- The HTTP client of the HTTP storages -------------------------------
//!
//! As Xray-core v26.10.31's `client.go` reaches a storage through Go's
//! `net/http` transport: one connection per host until it answers over
//! HTTP/1.1 (then up to the storage's concurrency), a shared HTTP/2
//! connection, one HTTP/3 connection per host when `alpn` is exactly
//! `["h3"]`, Chrome's `fetch` headers, transparent gzip, and a request
//! that made no progress for 60 seconds failing as stalled.
//!
//! The HTTP/1.1 framing and response parsing are hand-rolled here: the old
//! tree's `stream::http_headers` and `stream::xhttp::h1::PendingResponse`
//! went away with `stream/`. The HTTP/2 connection mirrors Go's transport
//! settings; HTTP/3 is a plain `h3` client on a Quinn connection.

/// A request that made no progress for this long fails.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// An idle HTTP/1.1 connection is kept this long.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Go reads a request body at most this much at a time.
const PROGRESS_CHUNK: usize = 16 << 10;
/// Chrome's HTTP/2 keepalive: a PING after 45 seconds without a frame.
const H2_KEEP_ALIVE: Duration = Duration::from_secs(45);
/// A PING unanswered for this long closes the HTTP/2 connection.
const PING_TIMEOUT: Duration = Duration::from_secs(15);

/// `serviceURL`: what Go's transport takes of a parsed URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServiceUrl {
    pub secure: bool,
    /// `URL.Hostname()`: without brackets or port.
    pub hostname: String,
    pub port: u16,
    /// `URL.Host`: what `Host` and `:authority` carry.
    pub authority: String,
    /// `URL.RequestURI()`.
    pub target: String,
}

impl ServiceUrl {
    /// `http.NewRequest`'s parse, and its transport's refusal of a scheme
    /// other than `http` and `https` or of a URL without a host.
    #[cfg(test)]
    pub(crate) fn parse(raw: &str) -> Result<Self, ServiceError> {
        let url = go_url::parse(raw)
            .map_err(|error| ServiceError::Request(format!("failed to build request > {error}")))?;
        Self::from_go(&url)
    }

    /// What Go's transport takes of a parsed URL, refusing one it cannot
    /// send.
    pub(crate) fn from_go(url: &go_url::Url) -> Result<Self, ServiceError> {
        let secure = match url.scheme.as_str() {
            "https" => true,
            "http" => false,
            other => {
                return Err(ServiceError::Request(format!(
                    "unsupported protocol scheme \"{other}\""
                )))
            }
        };
        if url.host.is_empty() {
            return Err(ServiceError::Request(
                "http: no Host in request URL".to_owned(),
            ));
        }
        let port = match url.port() {
            "" => {
                if secure {
                    443
                } else {
                    80
                }
            }
            digits => digits
                .parse::<u16>()
                .map_err(|_| ServiceError::Request(format!("invalid port {digits:?}")))?,
        };
        Ok(Self {
            secure,
            hostname: url.hostname().to_owned(),
            port,
            authority: url.host.clone(),
            target: url.request_uri(),
        })
    }

    fn scheme(&self) -> &'static str {
        if self.secure {
            "https"
        } else {
            "http"
        }
    }

    /// Go's connection pool key: the scheme and the host with its port.
    fn pool_key(&self) -> String {
        format!("{}://{}:{}", self.scheme(), self.hostname, self.port)
    }
}

/// One request: its method, URL, the headers Go's `Header.Set` would hold,
/// a body, and the most bytes of its answer to read before giving up.
#[derive(Clone, Debug)]
pub(crate) struct ServiceRequest {
    pub method: Method,
    pub url: ServiceUrl,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub max_body: usize,
}

/// An answer: its status, its first `Retry-After` and `Location` values and
/// the body read up to the request's limit and one byte past it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServiceResponse {
    pub status: u16,
    pub retry_after: Option<String>,
    pub location: Option<String>,
    pub body: Bytes,
}

/// Why a request failed before an answer came back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ServiceError {
    /// The request could not be built; it is never retried.
    Request(String),
    /// `errStalled`: no progress for [`STALL_TIMEOUT`].
    Stalled,
    /// The network failed: Go's `*net.OpError`, `io.EOF` and the like.
    Network(String),
    /// TLS or HTTP refused the exchange: not a network failure to Go.
    Protocol(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(message) | Self::Network(message) | Self::Protocol(message) => {
                f.write_str(message)
            }
            Self::Stalled => f.write_str("the request made no progress"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl ServiceError {
    /// Whether Xray-core's S3 client tries again after it: a stall, an
    /// ended or reset connection, a failed dial or lookup.
    pub(crate) fn retryable(&self) -> bool {
        matches!(self, Self::Stalled | Self::Network(_))
    }
}

fn transport_error(error: TransportError) -> ServiceError {
    match error {
        TransportError::Tls(io) => ServiceError::Protocol(format!("tls: {io}")),
        TransportError::TlsConfig(message) => ServiceError::Protocol(message),
        TransportError::InvalidTlsServerName(name) => {
            ServiceError::Protocol(format!("invalid TLS server name {name}"))
        }
        TransportError::UnsupportedTlsFingerprint(name)
        | TransportError::UnnegotiableTlsFingerprint(name) => {
            ServiceError::Protocol(format!("unusable TLS fingerprint {name}"))
        }
        other => ServiceError::Network(other.to_string()),
    }
}

fn net_error(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::Network(error.to_string())
}

/// Go's `http.Header` as this file holds it: one value a name, keys
/// canonical, the last one set winning.
#[derive(Clone, Debug, Default)]
pub(crate) struct HeaderMap {
    headers: Vec<(String, String)>,
}

impl HeaderMap {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set(&mut self, name: &str, value: &str) {
        let name = canonical_header_key(name);
        self.headers.retain(|(key, _)| *key != name);
        self.headers.push((name, value.to_owned()));
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        let name = canonical_header_key(name);
        self.headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn remove(&mut self, name: &str) {
        let name = canonical_header_key(name);
        self.headers.retain(|(key, _)| *key != name);
    }

    pub(crate) fn iter(&self) -> std::slice::Iter<'_, (String, String)> {
        self.headers.iter()
    }
}

/// Go's `textproto.CanonicalMIMEHeaderKey`, which `Header.Set` applies.
pub(crate) fn canonical_header_key(name: &str) -> String {
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
    {
        return name.to_owned();
    }
    let mut upper = true;
    name.bytes()
        .map(|byte| {
            let byte = if upper {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            };
            upper = byte == b'-';
            char::from(byte)
        })
        .collect()
}

/// Chrome's user agent, as the MASQUE presets spell it.
const CHROME_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

/// Chrome's `fetch` headers, as the old tree's masquerade applied them.
/// Only when the request sets no user agent of its own: a request naming
/// another browser or its own agent keeps its headers as they are.
fn apply_masquerade(headers: &mut HeaderMap, _kind: &str) {
    if headers.get("User-Agent").is_some() {
        return;
    }
    headers.set("User-Agent", CHROME_USER_AGENT);
    headers.set("Accept", "*/*");
    headers.set("Accept-Language", "en-US,en;q=0.9");
    headers.set(
        "Sec-Ch-Ua",
        "\"Chromium\";v=\"141\", \"Google Chrome\";v=\"141\", \"Not-A.Brand\";v=\"99\"",
    );
    headers.set("Sec-Ch-Ua-Mobile", "?0");
    headers.set("Sec-Ch-Ua-Platform", "\"Windows\"");
    headers.set("Sec-Fetch-Site", "cross-site");
    headers.set("Sec-Fetch-Mode", "cors");
    headers.set("Sec-Fetch-Dest", "empty");
}

/// A request with the headers Go's transport sends: Chrome's "fetch" block
/// unless the request names another browser or a user agent of its own, and
/// `Accept-Encoding: gzip` when it asks for no encoding and no range.
pub(crate) struct Prepared<'a> {
    pub request: &'a ServiceRequest,
    pub headers: HeaderMap,
    /// Whether the transport asked for gzip, and so decodes it.
    pub gzip: bool,
}

impl<'a> Prepared<'a> {
    pub(crate) fn new(request: &'a ServiceRequest) -> Self {
        let mut headers = HeaderMap::new();
        for (name, value) in &request.headers {
            headers.set(&canonical_header_key(name), value);
        }
        // net/http and http2 would send their own user agent after a hello
        // of Chrome.
        apply_masquerade(&mut headers, "fetch");
        let gzip = headers.get("Accept-Encoding").unwrap_or("").is_empty()
            && headers.get("Range").unwrap_or("").is_empty()
            && request.method != Method::HEAD;
        if gzip {
            headers.remove("Accept-Encoding");
        }
        Self {
            request,
            headers,
            gzip,
        }
    }
}

/// When a request last moved a byte of either body.
#[derive(Clone)]
pub(crate) struct Progress {
    started: Instant,
    /// Milliseconds after `started`.
    last: Arc<AtomicU64>,
}

impl Progress {
    pub(crate) fn new() -> Self {
        Self {
            started: Instant::now(),
            last: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Notes that bytes moved.
    pub(crate) fn alive(&self) {
        let elapsed = self.started.elapsed().as_millis() as u64;
        self.last.fetch_max(elapsed, Ordering::Relaxed);
    }

    /// Resolves once nothing moved for `stall`.
    async fn stalled(&self, stall: Duration) {
        loop {
            let last = self.started + Duration::from_millis(self.last.load(Ordering::Relaxed));
            let deadline = last + stall;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// A connection whose reads and writes count as the progress of the request
/// on it.
pub(crate) struct ProgressStream {
    inner: BoxedTransportStream,
    progress: Option<Progress>,
}

impl ProgressStream {
    fn new(inner: BoxedTransportStream) -> Self {
        Self {
            inner,
            progress: None,
        }
    }
}

impl AsyncRead for ProgressStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            if let Some(progress) = &self.progress {
                progress.alive();
            }
        }
        result
    }
}

impl AsyncWrite for ProgressStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(written)) = &result {
            if *written > 0 {
                if let Some(progress) = &self.progress {
                    progress.alive();
                }
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A response body as Xray-core reads it from Go's transport, through
/// `io.LimitReader(body, max+1)`: up to `limit` bytes, decoded as they
/// arrive when the transport asked for gzip and got it, with Go's gzip
/// reader's concatenated members read as one stream and an empty body
/// read as nothing.
async fn decode_body(raw: Vec<u8>, gzip: bool, limit: usize) -> Result<Vec<u8>, ServiceError> {
    let failed = |error: io::Error| ServiceError::Network(error.to_string());
    if !gzip {
        return Ok(raw.into_iter().take(limit).collect());
    }
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut decoder = GzipDecoder::new(tokio::io::BufReader::new(&raw[..]));
    decoder.multiple_members(true);
    let mut taken = Vec::new();
    decoder
        .take(limit as u64)
        .read_to_end(&mut taken)
        .await
        .map_err(failed)?;
    Ok(taken)
}

// ---- HTTP/1.1 ---------------------------------------------------------------

/// How a response body ends.
enum H1Framing {
    /// No body: HEAD, 204, 304.
    Empty,
    /// `Content-Length` bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Read until the connection closes; never reusable.
    Close,
}

/// One HTTP/1.1 exchange on `stream`, as Go's `Request.Write` writes it:
/// `Host`, `User-Agent`, the body's framing, the headers sorted, then the
/// transport's own `Accept-Encoding`.
async fn send_http1(
    mut stream: ProgressStream,
    prepared: &Prepared<'_>,
    progress: &Progress,
) -> Result<(ServiceResponse, Option<ProgressStream>), ServiceError> {
    stream.progress = Some(progress.clone());
    let request = prepared.request;
    let method = request.method.as_str();
    let body = &request.body;
    // Go's transferWriter: an explicit zero length for every empty identity
    // request but GET and HEAD.
    let head = serialize_request(prepared);
    stream.write_all(&head).await.map_err(net_error)?;
    for chunk in body.chunks(PROGRESS_CHUNK) {
        stream.write_all(chunk).await.map_err(net_error)?;
        progress.alive();
    }
    stream.flush().await.map_err(net_error)?;
    let mut reader = tokio::io::BufReader::new(stream);
    let (status, headers, framing) = read_h1_head(&mut reader, method).await?;
    let retry_after = header_value(&headers, "retry-after");
    let location = header_value(&headers, "location");
    let gzip = prepared.gzip
        && header_value(&headers, "content-encoding")
            .is_some_and(|encoding| encoding.eq_ignore_ascii_case("gzip"));
    let limit = request.max_body.saturating_add(1);
    let (raw, complete) = read_h1_body(&mut reader, framing, limit, progress).await?;
    let body = decode_body(raw, gzip, limit).await?;
    // A body read only up to the limit leaves the connection unusable, as
    // Go does not reuse one whose body was closed before its end.
    let mut stream = if complete && reader.buffer().is_empty() {
        Some(reader.into_inner())
    } else {
        None
    };
    if let Some(stream) = stream.as_mut() {
        stream.progress = None;
    }
    Ok((
        ServiceResponse {
            status,
            retry_after,
            location,
            body: Bytes::from(body),
        },
        stream,
    ))
}

/// Go's `Request.Write` for this request: the request line, `Host`,
/// `User-Agent`, the body's framing, the other headers sorted, then the
/// transport's own `Accept-Encoding`.
fn serialize_request(prepared: &Prepared<'_>) -> Vec<u8> {
    let request = prepared.request;
    let method = request.method.as_str();
    let body = &request.body;
    let mut head = Vec::new();
    head.extend_from_slice(format!("{method} {} HTTP/1.1\r\n", request.url.target).as_bytes());
    head.extend_from_slice(format!("Host: {}\r\n", request.url.authority).as_bytes());
    if let Some(agent) = prepared.headers.get("User-Agent") {
        head.extend_from_slice(format!("User-Agent: {agent}\r\n").as_bytes());
    }
    if body.is_empty() && matches!(method, "GET" | "HEAD") {
        // No framing.
    } else {
        head.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    let mut rest: Vec<&(String, String)> = prepared
        .headers
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "Host" | "User-Agent" | "Content-Length"))
        .collect();
    rest.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, value) in rest {
        head.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if prepared.gzip {
        head.extend_from_slice(b"Accept-Encoding: gzip\r\n");
    }
    head.extend_from_slice(b"\r\n");
    head
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

/// One line, CRLF or LF terminated, without the terminator.
async fn read_h1_line(
    reader: &mut tokio::io::BufReader<ProgressStream>,
) -> Result<String, ServiceError> {
    let mut line = String::new();
    let read = reader.read_line(&mut line).await.map_err(net_error)?;
    if read == 0 {
        return Err(ServiceError::Network("http1: connection closed".to_owned()));
    }
    if line.len() > 64 * 1024 {
        return Err(ServiceError::Protocol("http1: header line too long".to_owned()));
    }
    Ok(line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(&line)
        .to_owned())
}

/// The status line and headers, skipping 1xx answers but 101.
async fn read_h1_head(
    reader: &mut tokio::io::BufReader<ProgressStream>,
    method: &str,
) -> Result<(u16, Vec<(String, String)>, H1Framing), ServiceError> {
    loop {
        let status_line = read_h1_line(reader).await?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/") {
            return Err(ServiceError::Protocol(format!(
                "http1: bad status line {status_line:?}"
            )));
        }
        let status: u16 = parts
            .next()
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| {
                ServiceError::Protocol(format!("http1: bad status line {status_line:?}"))
            })?;
        let mut headers = Vec::new();
        loop {
            let line = read_h1_line(reader).await?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').ok_or_else(|| {
                ServiceError::Protocol(format!("http1: bad header line {line:?}"))
            })?;
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
        if (100..200).contains(&status) {
            if status == 101 {
                return Err(ServiceError::Protocol(
                    "http1: unexpected 101 Switching Protocols".to_owned(),
                ));
            }
            continue;
        }
        let chunked = headers.iter().any(|(name, value)| {
            name == "transfer-encoding"
                && value
                    .to_ascii_lowercase()
                    .split(',')
                    .any(|token| token.trim() == "chunked")
        });
        let length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .and_then(|(_, value)| value.trim().parse::<u64>().ok());
        let framing = if method == "HEAD" || status == 204 || status == 304 {
            H1Framing::Empty
        } else if chunked {
            H1Framing::Chunked
        } else if let Some(length) = length {
            H1Framing::Length(length)
        } else {
            H1Framing::Close
        };
        return Ok((status, headers, framing));
    }
}

/// The body under `framing`, at most `limit` bytes, and whether it ended
/// as the framing says.
async fn read_h1_body(
    reader: &mut tokio::io::BufReader<ProgressStream>,
    framing: H1Framing,
    limit: usize,
    progress: &Progress,
) -> Result<(Vec<u8>, bool), ServiceError> {
    match framing {
        H1Framing::Empty => Ok((Vec::new(), true)),
        H1Framing::Length(length) => {
            let want = length.min(limit as u64);
            let mut raw = Vec::new();
            (&mut *reader)
                .take(want)
                .read_to_end(&mut raw)
                .await
                .map_err(net_error)?;
            progress.alive();
            Ok((raw, length as usize <= limit && raw.len() as u64 == length))
        }
        H1Framing::Close => {
            let mut raw = Vec::new();
            (&mut *reader)
                .take(limit as u64)
                .read_to_end(&mut raw)
                .await
                .map_err(net_error)?;
            progress.alive();
            Ok((raw, false))
        }
        H1Framing::Chunked => {
            let mut raw = Vec::new();
            loop {
                let line = read_h1_line(reader).await?;
                let size_text = line.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                    ServiceError::Protocol(format!("http1: bad chunk size {line:?}"))
                })?;
                if size == 0 {
                    // Trailers, up to the empty line.
                    loop {
                        if read_h1_line(reader).await?.is_empty() {
                            break;
                        }
                    }
                    return Ok((raw, true));
                }
                if raw.len() + size > limit {
                    let take = limit - raw.len();
                    let mut rest = vec![0u8; take];
                    reader.read_exact(&mut rest).await.map_err(net_error)?;
                    raw.extend_from_slice(&rest);
                    return Ok((raw, false));
                }
                let start = raw.len();
                raw.resize(start + size, 0);
                reader
                    .read_exact(&mut raw[start..])
                    .await
                    .map_err(net_error)?;
                progress.alive();
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await.map_err(net_error)?;
                if &crlf != b"\r\n" {
                    return Err(ServiceError::Protocol(
                        "http1: chunk without CRLF".to_owned(),
                    ));
                }
            }
        }
    }
}

// ---- HTTP/2 -----------------------------------------------------------------

/// Xray's `keepAlive`: a PING once the connection has been silent for
/// `period`, and the connection closed when nothing arrives within
/// [`PING_TIMEOUT`] of it.
async fn keep_alive(
    mut ping_pong: h2::PingPong,
    last_frame: Arc<LastFrame>,
    period: Duration,
    connection: AbortHandle,
) {
    let tick = (period.min(PING_TIMEOUT) / 3).max(Duration::from_secs(1));
    let mut ticker = tokio::time::interval_at(Instant::now() + tick, tick);
    let mut ping_at = None;
    let mut awaiting_pong = false;
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            pong = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)), if awaiting_pong => {
                awaiting_pong = false;
                if pong.is_err() {
                    return;
                }
                continue;
            }
        }
        if let Some(at) = ping_at {
            if last_frame.at() < at {
                // Xray's `errHTTP2IdleTimeout`: stopping the driver closes
                // the connection, and the tunnel with the reader's error.
                if last_frame.since(at) >= PING_TIMEOUT {
                    connection.abort();
                    return;
                }
                continue;
            }
            ping_at = None;
        }
        if last_frame.elapsed() >= period {
            ping_at = Some(last_frame.now());
            // h2 keeps one PING outstanding; frames since the last one keep
            // the connection alive meanwhile.
            if !awaiting_pong {
                if ping_pong.send_ping(h2::Ping::opaque()).is_err() {
                    return;
                }
                awaiting_pong = true;
            }
        }
    }
}

/// When the connection last received anything, in nanoseconds since it
/// opened, as Xray's `lastFrame`.
#[derive(Debug)]
struct LastFrame {
    epoch: Instant,
    nanos: AtomicU64,
}

impl LastFrame {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            nanos: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.nanos.fetch_max(self.now(), Ordering::AcqRel);
    }

    fn at(&self) -> u64 {
        self.nanos.load(Ordering::Acquire)
    }

    /// How long ago `at` was.
    fn since(&self, at: u64) -> Duration {
        Duration::from_nanos(self.now().saturating_sub(at))
    }

    fn elapsed(&self) -> Duration {
        self.since(self.at())
    }
}

/// The connection's stream, noting each read as a frame received.
struct Watched<S> {
    io: S,
    last_frame: Arc<LastFrame>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.last_frame.touch();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Go's `transportDefaultStreamFlow`.
const STREAM_WINDOW: u32 = 4 << 20;
/// Go's `defaultMaxReadFrameSize`.
const MAX_FRAME_SIZE: u32 = 1 << 20;
/// Go's default `MAX_HEADER_LIST_SIZE`, 10 MiB.
const MAX_HEADER_LIST_SIZE: u32 = 10 << 20;
/// Go's `transportDefaultConnFlow`, the WINDOW_UPDATE that follows its
/// SETTINGS.
const CONNECTION_WINDOW_INCREMENT: u32 = 1 << 30;
/// HTTP/2's initial window, which the increment adds to.
const DEFAULT_WINDOW: u32 = 65_535;

/// A live HTTP/2 connection; clones share it.
#[derive(Clone)]
pub(crate) struct H2Connection {
    inner: Arc<H2Inner>,
}

struct H2Inner {
    send: h2::client::SendRequest<Bytes>,
    driver: JoinHandle<()>,
    tasks: Vec<AbortHandle>,
}

impl Drop for H2Inner {
    fn drop(&mut self) {
        self.driver.abort();
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl H2Connection {
    /// The client preface, SETTINGS and window on `io`, a TLS stream that
    /// negotiated `h2`.
    pub(crate) async fn handshake(
        io: BoxedTransportStream,
        keep_alive_period: Option<Duration>,
    ) -> Result<Self, ServiceError> {
        let last_frame = Arc::new(LastFrame::new());
        let io = Watched {
            io,
            last_frame: Arc::clone(&last_frame),
        };
        let (send, mut connection) = h2::client::Builder::new()
            .enable_push(false)
            .initial_window_size(STREAM_WINDOW)
            .max_frame_size(MAX_FRAME_SIZE)
            .max_header_list_size(MAX_HEADER_LIST_SIZE)
            .initial_connection_window_size(DEFAULT_WINDOW + CONNECTION_WINDOW_INCREMENT)
            .go_hpack_choices(true)
            .go_request_pseudo_order(true)
            .handshake::<_, Bytes>(io)
            .await
            .map_err(|error| ServiceError::Network(format!("http2: {error}")))?;
        let ping_pong = connection.ping_pong();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut tasks = Vec::new();
        if let (Some(period), Some(ping_pong)) = (keep_alive_period, ping_pong) {
            tasks.push(
                tokio::spawn(keep_alive(
                    ping_pong,
                    last_frame,
                    period,
                    driver.abort_handle(),
                ))
                .abort_handle(),
            );
        }
        Ok(Self {
            inner: Arc::new(H2Inner {
                send,
                driver,
                tasks,
            }),
        })
    }

    /// Whether the connection still takes requests: a GOAWAY or a failure
    /// ends its driver.
    pub(crate) fn is_live(&self) -> bool {
        !self.inner.driver.is_finished()
    }

    /// One exchange: the request's HEADERS, its body in 16 KiB steps, and
    /// the answer read up to the request's limit.
    pub(crate) async fn send(
        &self,
        prepared: &Prepared<'_>,
        progress: &Progress,
    ) -> Result<ServiceResponse, ServiceError> {
        let failed = |error: h2::Error| ServiceError::Network(format!("http2: {error}"));
        let request = build_request(prepared)?;
        let mut send = self.inner.send.clone().ready().await.map_err(failed)?;
        let body = &prepared.request.body;
        let (response, mut stream) = send
            .send_request(request, body.is_empty())
            .map_err(failed)?;
        let mut rest = body.clone();
        while !rest.is_empty() {
            stream.reserve_capacity(rest.len().min(PROGRESS_CHUNK));
            let granted = match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
                Some(capacity) => capacity.map_err(failed)?,
                None => return Err(ServiceError::Network("http2: stream closed".to_owned())),
            };
            if granted == 0 {
                continue;
            }
            let chunk = rest.split_to(granted.min(rest.len()).min(PROGRESS_CHUNK));
            stream.send_data(chunk, rest.is_empty()).map_err(failed)?;
            progress.alive();
        }
        let response = response.await.map_err(failed)?;
        progress.alive();
        let (parts, mut received) = response.into_parts();
        let header = |name| {
            parts.headers.get(name).map(|value: &http::HeaderValue| {
                String::from_utf8_lossy(value.as_bytes()).into_owned()
            })
        };
        let retry_after = header(http::header::RETRY_AFTER);
        let location = header(http::header::LOCATION);
        let gzip = prepared.gzip
            && parts
                .headers
                .get(http::header::CONTENT_ENCODING)
                .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
        let limit = prepared.request.max_body.saturating_add(1);
        let mut raw = Vec::new();
        let mut over_limit = false;
        loop {
            let polled = std::future::poll_fn(|cx| received.poll_data(cx)).await;
            match polled {
                Some(Ok(chunk)) => {
                    let _ = received.flow_control().release_capacity(chunk.len());
                    progress.alive();
                    if raw.len() >= limit {
                        over_limit = true;
                        break;
                    }
                    let take = (limit - raw.len()).min(chunk.len());
                    raw.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        over_limit = true;
                        break;
                    }
                }
                Some(Err(error)) => {
                    return Err(ServiceError::Network(format!("http2: {error}")));
                }
                None => break,
            }
        }
        // Dropped before its end, the stream is reset, as Go's transport
        // resets one whose body was closed early.
        drop(received);
        let _ = over_limit;
        let body = decode_body(raw, gzip, limit).await?;
        Ok(ServiceResponse {
            status: parts.status.as_u16(),
            retry_after,
            location,
            body: Bytes::from(body),
        })
    }
}

/// The request as Go's HTTP/2 transport writes it: the fields lowercased,
/// without those HTTP/2 refuses, `content-length` for a body or a POST,
/// PUT or PATCH, `accept-encoding` when the transport asked for gzip, and
/// the user agent last.
fn build_request(prepared: &Prepared<'_>) -> Result<Request<()>, ServiceError> {
    let request = prepared.request;
    let uri = format!("https://{}{}", request.url.authority, request.url.target);
    let mut builder = Request::builder().method(request.method.clone()).uri(uri);
    let mut user_agent = None;
    for (name, value) in prepared.headers.iter() {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "host" | "content-length" | "connection" | "proxy-connection" | "transfer-encoding"
            | "upgrade" | "keep-alive" => continue,
            "user-agent" => {
                user_agent = Some(value.to_owned());
                continue;
            }
            _ => {}
        }
        let name = HeaderName::from_bytes(lower.as_bytes())
            .map_err(|_| ServiceError::Request(format!("invalid HTTP header name {name:?}")))?;
        let value = HeaderValue::from_str(value)
            .map_err(|_| ServiceError::Request(format!("invalid HTTP header value for {name}")))?;
        builder = builder.header(name, value);
    }
    let length = request.body.len();
    if length > 0 || matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") {
        builder = builder.header(http::header::CONTENT_LENGTH, length);
    }
    if prepared.gzip {
        builder = builder.header(http::header::ACCEPT_ENCODING, "gzip");
    }
    match user_agent {
        // An empty one sends none.
        Some(agent) if agent.is_empty() => {}
        Some(agent) => {
            let value = HeaderValue::from_str(&agent)
                .map_err(|_| ServiceError::Request("invalid HTTP user agent".to_owned()))?;
            builder = builder.header(http::header::USER_AGENT, value);
        }
        None => builder = builder.header(http::header::USER_AGENT, "Go-http-client/2.0"),
    }
    builder
        .body(())
        .map_err(|error| ServiceError::Request(format!("failed to build request > {error}")))
}

// ---- HTTP/3 -----------------------------------------------------------------

/// One HTTP/3 connection: a request sender and the driver that pumps it.
/// Dropping the last clone aborts the driver, closing the connection.
pub(crate) struct H3Client {
    send_request: tokio::sync::Mutex<h3::client::SendRequest<h3_quinn::Connection, Bytes>>,
    driver: JoinHandle<()>,
}

impl Drop for H3Client {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl H3Client {
    /// A client on an established QUIC connection, as quic-go's `http3`
    /// transport sets one up: 10 MiB header sections, no grease, datagrams
    /// on.
    pub(crate) async fn connect(quinn_conn: quinn::Connection) -> Result<Self, ServiceError> {
        let h3_conn = h3_quinn::Connection::new(quinn_conn);
        let (mut driver, send_request) = h3::client::builder()
            .max_field_section_size(10 << 20)
            .send_grease(false)
            .enable_datagram(true)
            .build(h3_conn)
            .await
            .map_err(|error| ServiceError::Network(format!("http3: {error}")))?;
        let driver = tokio::spawn(async move {
            let _ = driver.await;
        });
        Ok(Self {
            send_request: tokio::sync::Mutex::new(send_request),
            driver,
        })
    }

    /// Whether the connection still takes requests.
    pub(crate) fn is_live(&self) -> bool {
        !self.driver.is_finished()
    }
}

/// One exchange on `client`: the request, its body, and the answer read
/// up to the request's limit and one byte past it.
async fn h3_send(
    client: &H3Client,
    prepared: &Prepared<'_>,
    progress: &Progress,
) -> Result<ServiceResponse, ServiceError> {
    let failed = |error: h3::error::StreamError| ServiceError::Network(format!("http3: {error}"));
    let request = build_request(prepared)?;
    let mut sender = client.send_request.lock().await;
    let mut stream = sender.send_request(request).await.map_err(failed)?;
    for chunk in prepared.request.body.chunks(PROGRESS_CHUNK) {
        stream
            .send_data(Bytes::copy_from_slice(chunk))
            .await
            .map_err(failed)?;
        progress.alive();
    }
    stream.finish().await.map_err(failed)?;
    let response = stream.recv_response().await.map_err(failed)?;
    progress.alive();
    let header = |name| {
        response
            .headers()
            .get(name)
            .map(|value: &http::HeaderValue| String::from_utf8_lossy(value.as_bytes()).into_owned())
    };
    let retry_after = header(http::header::RETRY_AFTER);
    let location = header(http::header::LOCATION);
    let gzip = prepared.gzip
        && response
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
    let limit = prepared.request.max_body.saturating_add(1);
    let mut raw = Vec::new();
    let mut over_limit = false;
    loop {
        let polled = std::future::poll_fn(|cx| stream.poll_recv_data(cx)).await;
        match polled {
            Ok(Some(mut chunk)) => {
                progress.alive();
                let chunk = chunk.copy_to_bytes(chunk.remaining());
                if raw.len() >= limit {
                    over_limit = true;
                    break;
                }
                let take = (limit - raw.len()).min(chunk.len());
                raw.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    over_limit = true;
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => return Err(ServiceError::Network(format!("http3: {error}"))),
        }
    }
    let body = decode_body(raw, gzip, limit).await?;
    // A body read only up to the limit is cancelled, as quic-go's client
    // cancels one whose body was closed early.
    if over_limit {
        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }
    Ok(ServiceResponse {
        status: response.status().as_u16(),
        retry_after,
        location,
        body: Bytes::from(body),
    })
}

// ---- The dialer -------------------------------------------------------------

/// How the connections of one storage are dialed.
#[derive(Clone)]
pub(crate) struct ServiceDialer {
    pub dialer: TransportDialer,
    /// The stream's TLS, its server name empty to take each host's.
    pub tls: TlsClientConfig,
    /// The stream's `address` and `port`: where every connection goes, the
    /// port only when nonzero.
    pub fronting: Option<(TargetAddr, u16)>,
    /// The HTTP/2 keepalive; `None` sends no PING.
    pub keep_alive: Option<Duration>,
    /// With `alpn` exactly `["h3"]`, `https` goes over HTTP/3 with these.
    pub h3: Option<H3QuicConfig>,
}

impl std::fmt::Debug for ServiceDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceDialer")
            .field("fronting", &self.fronting)
            .field("keep_alive", &self.keep_alive)
            .finish_non_exhaustive()
    }
}

impl ServiceDialer {
    /// Dials `url`'s host: TCP to the fronting address or the host, then
    /// TLS for `https`, the server name the host's unless the stream names
    /// one. True when the server picked HTTP/2.
    async fn connect(
        &self,
        url: &ServiceUrl,
    ) -> Result<(BoxedTransportStream, bool), ServiceError> {
        let (addr, port) = self.destination(url);
        let target = Target::new(addr, port, Network::Tcp);
        let candidates = self.candidates(&target).await?;
        let tls = url.secure.then(|| {
            let mut tls = self.tls.clone();
            if tls.server_name.is_empty() {
                tls.server_name = url.hostname.clone();
            }
            tls
        });
        let dial = self
            .dialer
            .connect_http_service(tls.as_ref(), &target, &candidates);
        // The dial outlives the request that started it, and a handshake that
        // hangs would keep the host's one connection to itself.
        let (stream, alpn) = tokio::time::timeout(STALL_TIMEOUT, dial)
            .await
            .map_err(|_| ServiceError::Stalled)?
            .map_err(transport_error)?;
        Ok((stream, alpn.as_deref() == Some(b"h2")))
    }

    /// Where a connection for `url` goes: the fronting address, with its
    /// port unless that is zero, or the URL's host and port.
    fn destination(&self, url: &ServiceUrl) -> (TargetAddr, u16) {
        match &self.fronting {
            Some((addr, port)) => (addr.clone(), if *port != 0 { *port } else { url.port }),
            None => match url.hostname.parse::<IpAddr>() {
                Ok(ip) => (TargetAddr::Ip(ip), url.port),
                Err(_) => (TargetAddr::Domain(url.hostname.clone()), url.port),
            },
        }
    }

    /// A QUIC connection for `url`'s host, as XHTTP's HTTP/3 dial makes
    /// one: to the fronting address or the host, the server name the host's
    /// unless the stream names one. A `realm` rendezvous runs the
    /// connection on the introduced socket; a UDP hop or any UDP mask
    /// refuses, as there is no masked-QUIC carrier in the flat modules.
    async fn connect_h3(
        &self,
        url: &ServiceUrl,
        quic: &H3QuicConfig,
    ) -> Result<H3Client, ServiceError> {
        let (addr, port) = self.destination(url);
        let target = Target::new(addr, port, Network::Udp);
        if self.dialer.is_chained() {
            return Err(ServiceError::Request(
                "a storage over HTTP/3 cannot go through another outbound".to_owned(),
            ));
        }
        if quic.udp_hop.is_active() {
            return Err(ServiceError::Request(
                "a storage over HTTP/3 does not support quicParams.udpHop in this build"
                    .to_owned(),
            ));
        }
        if quic.udp_noise.is_some()
            || quic.udp_header_custom.is_some()
            || quic.udp_sudoku.is_some()
            || quic.udp_xdns.is_some()
            || quic.udp_xicmp.is_some()
            || quic.udp_salamander.is_some()
        {
            return Err(ServiceError::Request(
                "a storage over HTTP/3 does not support UDP masks in this build".to_owned(),
            ));
        }
        let candidates = self.candidates(&target).await?;
        let mut tls = self.tls.clone();
        if tls.server_name.is_empty() {
            tls.server_name = url.hostname.clone();
        }
        let material = self
            .dialer
            .h3_dial_material(&crate::ConnectorConfig::Tls(tls), quic.chrome_parrot)
            .map_err(transport_error)?;
        let quic_config = quic
            .to_quic_config(&material.server_name, b"h3")
            .map_err(transport_error)?;
        let client_config = crate::quic::quinn_client_config(
            Arc::clone(&material.tls_config),
            &quic_config,
        )
        .map_err(transport_error)?;
        let dial = async {
            if let Some(realm) = &quic.udp_realm {
                let env = self.dialer.realm_env();
                let udp = crate::realm::RealmUdp::open(
                    realm.family,
                    material.socket_protector.as_deref(),
                )
                .map_err(transport_error)?;
                let peer = crate::realm::establish(&udp, realm, &env)
                    .await
                    .map_err(net_error)?;
                let socket = udp.into_std().map_err(net_error)?;
                let mut endpoint = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    None,
                    socket,
                    Arc::new(quinn::TokioRuntime),
                )
                .map_err(net_error)?;
                endpoint.set_default_client_config(client_config);
                let connection = endpoint
                    .connect(peer, &material.server_name)
                    .map_err(net_error)?
                    .await
                    .map_err(net_error)?;
                Ok::<(quinn::Endpoint, quinn::Connection), ServiceError>((endpoint, connection))
            } else {
                let mut last_error = None;
                for addr in &candidates {
                    match crate::quic::connect_quic(
                        *addr,
                        &material.server_name,
                        client_config.clone(),
                        material.socket_protector.as_deref(),
                    )
                    .await
                    {
                        Ok(connection) => {
                            let endpoint = connection.endpoint().clone();
                            let inner = connection.inner().clone();
                            return Ok((endpoint, inner));
                        }
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(last_error.map(transport_error).unwrap_or_else(|| {
                    ServiceError::Network(format!("no address for {}", url.hostname))
                }))
            }
        };
        let (_endpoint, connection) = tokio::time::timeout(STALL_TIMEOUT, dial)
            .await
            .map_err(|_| ServiceError::Stalled)??;
        H3Client::connect(connection).await
    }

    async fn candidates(&self, target: &Target) -> Result<Vec<SocketAddr>, ServiceError> {
        match &target.addr {
            TargetAddr::Ip(ip) => Ok(vec![SocketAddr::new(*ip, target.port)]),
            // A chain resolves the name at its far end.
            TargetAddr::Domain(_) if self.dialer.is_chained() => Ok(Vec::new()),
            TargetAddr::Domain(domain) => self
                .dialer
                .service_resolver()
                .resolve(domain, target.port)
                .await
                .map(|address| vec![address])
                .map_err(|error| ServiceError::Network(error.to_string())),
        }
    }
}

/// The hosts of one storage that answered over HTTP/1.1, which every client
/// of the storage then reaches with more than one connection.
pub(crate) type Http1Hosts = Arc<Mutex<HashSet<String>>>;

/// The connections of one XMUX connection.
pub(crate) struct ServiceClient {
    dialer: Arc<ServiceDialer>,
    http1_hosts: Http1Hosts,
    max_conns: usize,
    hosts: Mutex<HashMap<String, Arc<HostConnections>>>,
}

impl std::fmt::Debug for ServiceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceClient")
            .field("max_conns", &self.max_conns)
            .finish_non_exhaustive()
    }
}

/// One host's connections.
struct HostConnections {
    /// The host's HTTP/3 connection, over `alpn` `["h3"]`.
    h3: tokio::sync::Mutex<Option<Arc<H3Client>>>,
    /// Held while the host's one HTTP/2 connection is dialed, so the
    /// requests after the first wait for it instead of dialing their own.
    h2: tokio::sync::Mutex<Option<H2Connection>>,
    idle: Mutex<Vec<IdleConnection>>,
    /// One permit for each HTTP/1.1 request in flight.
    h1_slots: Arc<Semaphore>,
}

struct IdleConnection {
    stream: ProgressStream,
    since: Instant,
}

impl ServiceClient {
    pub(crate) fn new(
        dialer: Arc<ServiceDialer>,
        http1_hosts: Http1Hosts,
        max_conns: usize,
    ) -> Self {
        Self {
            dialer,
            http1_hosts,
            max_conns,
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// Drops every connection: the hosts' HTTP/2 and HTTP/3 drivers abort
    /// with them.
    pub(crate) fn close(&self) {
        self.hosts.lock().unwrap().clear();
    }

    /// One request, failing when it made no progress for [`STALL_TIMEOUT`].
    pub(crate) async fn send(
        &self,
        request: &ServiceRequest,
    ) -> Result<ServiceResponse, ServiceError> {
        let progress = Progress::new();
        tokio::select! {
            result = self.exchange(request, &progress) => result,
            () = progress.stalled(STALL_TIMEOUT) => Err(ServiceError::Stalled),
        }
    }

    async fn exchange(
        &self,
        request: &ServiceRequest,
        progress: &Progress,
    ) -> Result<ServiceResponse, ServiceError> {
        let prepared = Prepared::new(request);
        let host = self.host(&request.url);
        let http1 = !request.url.secure
            || self
                .http1_hosts
                .lock()
                .unwrap()
                .contains(&request.url.authority);
        if let Some(quic) = self.dialer.h3.as_ref().filter(|_| request.url.secure) {
            let mut slot = host.h3.lock().await;
            let client = match slot.as_ref().filter(|client| client.is_live()) {
                Some(client) => Arc::clone(client),
                None => {
                    let client = Arc::new(self.dialer.connect_h3(&request.url, quic).await?);
                    *slot = Some(Arc::clone(&client));
                    client
                }
            };
            drop(slot);
            return h3_send(&client, &prepared, progress).await;
        }
        if http1 {
            return self.http1(&host, &prepared, None, progress).await;
        }
        let mut slot = host.h2.lock().await;
        if let Some(connection) = slot.as_ref().filter(|connection| connection.is_live()) {
            let connection = connection.clone();
            drop(slot);
            return connection.send(&prepared, progress).await;
        }
        let (stream, h2) = self.dialer.connect(&request.url).await?;
        if h2 {
            let connection = H2Connection::handshake(stream, self.dialer.keep_alive).await?;
            *slot = Some(connection.clone());
            drop(slot);
            return connection.send(&prepared, progress).await;
        }
        drop(slot);
        // A host that answers over HTTP/1.1 moves to more connections.
        self.http1_hosts
            .lock()
            .unwrap()
            .insert(request.url.authority.clone());
        self.http1(&host, &prepared, Some(stream), progress).await
    }

    async fn http1(
        &self,
        host: &HostConnections,
        prepared: &Prepared<'_>,
        fresh: Option<BoxedTransportStream>,
        progress: &Progress,
    ) -> Result<ServiceResponse, ServiceError> {
        let _slot = Arc::clone(&host.h1_slots)
            .acquire_owned()
            .await
            .map_err(|_| ServiceError::Network("the client is closed".to_owned()))?;
        let stream = match fresh {
            Some(stream) => ProgressStream::new(stream),
            None => match take_idle(host) {
                Some(stream) => stream,
                None => {
                    let (stream, _) = self.dialer.connect(&prepared.request.url).await?;
                    ProgressStream::new(stream)
                }
            },
        };
        let (response, reusable) = send_http1(stream, prepared, progress).await?;
        if let Some(stream) = reusable {
            host.idle.lock().unwrap().push(IdleConnection {
                stream,
                since: Instant::now(),
            });
        }
        Ok(response)
    }

    fn host(&self, url: &ServiceUrl) -> Arc<HostConnections> {
        let key = url.pool_key();
        let mut hosts = self.hosts.lock().unwrap();
        hosts
            .entry(key)
            .or_insert_with(|| {
                Arc::new(HostConnections {
                    h3: tokio::sync::Mutex::new(None),
                    h2: tokio::sync::Mutex::new(None),
                    idle: Mutex::new(Vec::new()),
                    h1_slots: Arc::new(Semaphore::new(self.max_conns.max(1))),
                })
            })
            .clone()
    }
}

fn take_idle(host: &HostConnections) -> Option<ProgressStream> {
    let mut idle = host.idle.lock().unwrap();
    while let Some(connection) = idle.pop() {
        if connection.since.elapsed() < IDLE_TIMEOUT {
            return Some(connection.stream);
        }
    }
    None
}

// ---- What the HTTP storages of one outbound share --------------------------
//!
//! The connections every session's requests go over, and a client apart
//! for tokens, which no session's connection carries. Unlike the old tree
//! there is no per-session XMUX lease rotation here: sessions share one
//! client, and a connection is retired only when it stops answering. The
//! `xmux` numbers are still read (and a zero `hKeepAlivePeriod` still
//! means Chrome's 45 seconds, through [`keep_alive_for`]).

/// The connections of one outbound's storage.
pub(crate) struct HttpShared {
    session: Arc<ServiceClient>,
    token: ServiceClient,
}

impl std::fmt::Debug for HttpShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpShared").finish_non_exhaustive()
    }
}

impl HttpShared {
    /// `max_conns` is how many HTTP/1.1 connections a host takes.
    pub(crate) fn new(dialer: ServiceDialer, _xmux: XhttpXmuxPolicy, max_conns: usize) -> Self {
        let dialer = Arc::new(dialer);
        let http1_hosts: Http1Hosts = Arc::default();
        let token = ServiceClient::new(Arc::clone(&dialer), Arc::clone(&http1_hosts), max_conns);
        let session = Arc::new(ServiceClient::new(dialer, http1_hosts, max_conns));
        Self { session, token }
    }

    /// The connections one session's requests take.
    pub(crate) fn session(&self) -> SessionHttp {
        SessionHttp {
            client: Arc::clone(&self.session),
        }
    }

    /// A request for a token, over a connection no session uses, its
    /// redirects followed.
    pub(crate) async fn send_token(
        &self,
        request: Followed,
    ) -> Result<ServiceResponse, ServiceError> {
        follow(request, |hop| async move { self.token.send(&hop).await }).await
    }
}

/// `sessionTransport`: one session's requests over the shared client.
pub(crate) struct SessionHttp {
    client: Arc<ServiceClient>,
}

impl std::fmt::Debug for SessionHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHttp").finish_non_exhaustive()
    }
}

impl SessionHttp {
    pub(crate) async fn send(
        &self,
        request: &ServiceRequest,
    ) -> Result<ServiceResponse, ServiceError> {
        self.client.send(request).await
    }

    /// A request begun at `began` timed out; with no per-session lease to
    /// retire, there is nothing to mark.
    pub(crate) fn stalled(&self, _began: Instant) {}

    /// A request and the redirects its answers give, each hop over the
    /// connection the session holds then.
    pub(crate) async fn send_following(
        &self,
        request: Followed,
    ) -> Result<ServiceResponse, ServiceError> {
        follow(request, |hop| async move { self.send(&hop).await }).await
    }
}

/// When a token handed out at `now` for `lifetime` seconds runs out, as
/// `time.Now().Add(time.Duration(lifetime) * time.Second)` in `drive.go` and
/// `template.go` puts it: the product wraps as Go's `int64` does, so a
/// lifetime past 292 years lands somewhere else, perhaps in the past,
/// where `Instant + Duration` would panic. An expiry `Instant` can't hold
/// (none within 292 years on the platforms here) counts as now: the token
/// is fetched again on its next use.
pub(crate) fn token_expiry(now: Instant, lifetime: i64) -> Instant {
    let nanos = lifetime.wrapping_mul(1_000_000_000);
    let span = Duration::from_nanos(nanos.unsigned_abs());
    if nanos >= 0 {
        now.checked_add(span)
    } else {
        now.checked_sub(span)
    }
    .unwrap_or(now)
}

// ---- The s3 service ----------------------------------------------
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::Method;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use xray_proxy::go_url::{self, Encoding};
use zeroize::Zeroizing;


/// Xray-core's `driveMaxAttempts`.
pub(crate) const MAX_ATTEMPTS: usize = 8;
/// Xray-core's `driveMaxBackoff`.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(8);
/// Xray-core's `driveInitialBackoff`.
pub(crate) const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
/// Xray-core's `driveMaxInflight`: requests one session keeps in flight.
/// Xray-core's `maxSegmentBytes`: the largest successful answer read.
const S3_MAX_ANSWER: usize = 16 * 1024 * 1024;
/// The largest error answer read.
const MAX_ERROR_ANSWER: usize = 64 << 10;
/// `s3.go`'s object key limit.
const MAX_KEY: usize = 1024;

/// An `s3` service's settings, checked by the configuration as Xray-core's
/// `ValidateS3Config` checks them.
#[derive(Clone, PartialEq, Eq)]
pub struct XdriveS3 {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub path_style: bool,
    pub remote_folder: String,
    pub access_key: Zeroizing<String>,
    pub secret_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for XdriveS3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XdriveS3")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("remote_folder", &self.remote_folder)
            .finish_non_exhaustive()
    }
}

/// What every session of one bucket shares: where requests go and how they
/// are signed.
#[derive(Debug)]
pub(crate) struct S3Shared {
    secure: bool,
    hostname: String,
    port: u16,
    authority: String,
    /// The escaped path every key follows, ending with `/`.
    base_path: String,
    prefix: String,
    region: String,
    keys: S3Keys,
    pub backoff: Duration,
}

struct S3Keys {
    access: Zeroizing<String>,
    secret: Zeroizing<String>,
    token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for S3Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("S3Keys(<redacted>)")
    }
}

/// `s3Region`.
fn s3_region(region: &str) -> &str {
    if region.is_empty() {
        "us-east-1"
    } else {
        region
    }
}

/// `s3EscapePath`: SigV4's escaping, `%20` for spaces, uppercase escapes,
/// and `/` kept.
pub(crate) fn s3_escape_path(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

impl S3Shared {
    /// `newS3Storage`'s addressing: the endpoint's path re-escaped segment by
    /// segment for SigV4, without turning an escaped slash into a separator,
    /// then the bucket in the path or in the host.
    pub(crate) fn new(config: &XdriveS3) -> Result<Self, String> {
        let base = go_url::parse(&config.endpoint).map_err(|error| error.to_string())?;
        let segments: Vec<String> = base
            .escaped_path()
            .split('/')
            .map(|segment| {
                let decoded = go_url::unescape_bytes(segment.as_bytes(), Encoding::PathSegment)
                    .unwrap_or_default();
                s3_escape_path(&String::from_utf8_lossy(&decoded)).replace('/', "%2F")
            })
            .collect();
        let mut base_path = segments.join("/");
        if !base_path.ends_with('/') {
            base_path.push('/');
        }
        let secure = base.scheme == "https";
        let mut hostname = base.hostname().to_owned();
        let mut authority = base.host.clone();
        if config.path_style {
            base_path.push_str(&s3_escape_path(&config.bucket));
            base_path.push('/');
        } else {
            hostname = format!("{}.{}", config.bucket, base.hostname());
            authority = match base.port() {
                "" => hostname.clone(),
                port if hostname.contains(':') => format!("[{hostname}]:{port}"),
                port => format!("{hostname}:{port}"),
            };
        }
        let port = match base.port() {
            "" => {
                if secure {
                    443
                } else {
                    80
                }
            }
            digits => digits
                .parse()
                .map_err(|_| "invalid S3 endpoint port".to_owned())?,
        };
        Ok(Self {
            secure,
            hostname,
            port,
            authority,
            base_path,
            prefix: format!(
                "{}/",
                config
                    .remote_folder
                    .strip_suffix('/')
                    .unwrap_or(&config.remote_folder)
            ),
            region: s3_region(&config.region).to_owned(),
            keys: S3Keys {
                access: config.access_key.clone(),
                secret: config.secret_key.clone(),
                token: config
                    .session_token
                    .clone()
                    .filter(|token| !token.is_empty()),
            },
            backoff: INITIAL_BACKOFF,
        })
    }

    /// `target`: the URL of `key` with `query`, the query encoded with `%20`
    /// for spaces.
    pub(crate) fn url(&self, key: &str, query: &[(&str, &str)]) -> ServiceUrl {
        let mut target = format!("{}{}", self.base_path, s3_escape_path(key));
        let query = go_url::encode_values(query).replace('+', "%20");
        if !query.is_empty() {
            target.push('?');
            target.push_str(&query);
        }
        ServiceUrl {
            secure: self.secure,
            hostname: self.hostname.clone(),
            port: self.port,
            authority: self.authority.clone(),
            target,
        }
    }

    /// `sign`: the SigV4 headers of a request to `url`, as Xray-core writes
    /// them, at `now`.
    pub(crate) fn sign(
        &self,
        method: &Method,
        url: &ServiceUrl,
        content_type: Option<&str>,
        payload_hash: &str,
        now: SystemTime,
    ) -> Vec<(String, String)> {
        let (stamp, date) = amz_date(now);
        let mut headers = vec![
            ("X-Amz-Date".to_owned(), stamp.clone()),
            ("X-Amz-Content-Sha256".to_owned(), payload_hash.to_owned()),
        ];
        let mut canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{stamp}\n",
            url.authority
        );
        let mut signed = String::from("host;x-amz-content-sha256;x-amz-date");
        if let Some(content_type) = content_type.filter(|value| !value.is_empty()) {
            headers.push(("Content-Type".to_owned(), content_type.to_owned()));
            canonical_headers = format!("content-type:{content_type}\n{canonical_headers}");
            signed = format!("content-type;{signed}");
        }
        if let Some(token) = &self.keys.token {
            headers.push(("X-Amz-Security-Token".to_owned(), token.to_string()));
            let folded: Vec<&str> = token.split_ascii_whitespace().collect();
            canonical_headers.push_str(&format!("x-amz-security-token:{}\n", folded.join(" ")));
            signed.push_str(";x-amz-security-token");
        }
        let (path, query) = match url.target.split_once('?') {
            Some((path, query)) => (path, query),
            None => (url.target.as_str(), ""),
        };
        let canonical = format!(
            "{}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{payload_hash}",
            method.as_str()
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let mut key = hmac(
            format!("AWS4{}", self.keys.secret.as_str()).as_bytes(),
            &date,
        );
        key = hmac(&key, &self.region);
        key = hmac(&key, "s3");
        key = hmac(&key, "aws4_request");
        headers.push((
            "Authorization".to_owned(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",
                self.keys.access.as_str(),
                hex(&hmac(&key, &to_sign))
            ),
        ));
        headers
    }

    /// `objectKey`.
    pub(super) fn object_key(&self, name: &str) -> Result<String, StorageError> {
        if !valid_s3_name(name) {
            return Err(StorageError::Failed(
                "invalid relative S3 object name".to_owned(),
            ));
        }
        let key = format!("{}{name}", self.prefix);
        if key.len() > MAX_KEY {
            return Err(StorageError::Failed(
                "S3 object key exceeds 1024 bytes".to_owned(),
            ));
        }
        Ok(key)
    }
}

fn hmac(key: &[u8], value: &str) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key");
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `20060102T150405Z` and `20060102` of `now` in UTC.
fn amz_date(now: SystemTime) -> (String, String) {
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let date = format!("{year:04}{month:02}{day:02}");
    (
        format!(
            "{date}T{:02}{:02}{:02}Z",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        ),
        date,
    )
}

/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Howard Hinnant's `days_from_civil`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let month = i64::from(month);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Xray-core's `validS3Name`.
fn valid_s3_name(name: &str) -> bool {
    !name
        .chars()
        .any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}' || ch == '\\')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Xray-core's `retryableStatus`.
pub(crate) fn s3_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// `jitter`: from half the backoff up to, not including, all of it.
pub(crate) fn jitter(backoff: Duration) -> Duration {
    let half = backoff / 2;
    if half.is_zero() {
        return backoff;
    }
    let nanos = half.as_nanos().min(u128::from(u64::MAX)) as u64;
    half + Duration::from_nanos(rand::random::<u64>() % nanos.max(1))
}

/// What `Retry-After` asks, as Xray-core reads it: whole seconds, or an
/// HTTP date, up to eight seconds either way.
pub(crate) fn retry_after(raw: &str, now: SystemTime) -> Duration {
    if let Ok(seconds) = raw.parse::<i32>() {
        if seconds > 0 {
            return Duration::from_secs(seconds as u64).min(MAX_BACKOFF);
        }
    }
    if let Some((secs, nanos)) = parse_http_date(raw) {
        // A date before 1970 has passed, as has any before now.
        let at = u64::try_from(secs)
            .ok()
            .and_then(|secs| std::time::UNIX_EPOCH.checked_add(Duration::new(secs, nanos)));
        let until = at
            .and_then(|at| at.duration_since(now).ok())
            .unwrap_or(Duration::ZERO);
        return until.min(MAX_BACKOFF);
    }
    Duration::ZERO
}

/// One piece of a `time.Parse` layout, as far as `http.ParseTime`'s three
/// need them.
#[derive(Clone, Copy)]
enum DatePart {
    /// Text to match as is, where a space takes any run of spaces.
    Text(&'static [u8]),
    /// `Mon` or `Monday`: a day's name, not held against the date.
    Weekday(&'static [&'static str]),
    /// `Jan`.
    Month,
    /// `02`, or with `_2` one digit or two.
    Day { fixed: bool },
    /// `2006`: four digits.
    Year,
    /// `06`: two characters as `atoi` reads them, 69 to 99 in the 1900s.
    ShortYear,
    /// `15`: one digit or two, below 24.
    Hour,
    /// `04`: two digits below 60.
    Minute,
    /// `05`: two digits below 60, and a fraction the layout does not name.
    Second,
    /// `MST`: a zone's abbreviation.
    Zone,
}

const SHORT_DAYS: &[&str] = &["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const LONG_DAYS: &[&str] = &[
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: &[&str] = &[
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `http.TimeFormat`, `time.RFC850` and `time.ANSIC`, in the order
/// `http.ParseTime` tries them.
const HTTP_DATE_LAYOUTS: [&[DatePart]; 3] = {
    use DatePart::*;
    [
        // Mon, 02 Jan 2006 15:04:05 GMT
        &[
            Weekday(SHORT_DAYS),
            Text(b", "),
            Day { fixed: true },
            Text(b" "),
            Month,
            Text(b" "),
            Year,
            Text(b" "),
            Hour,
            Text(b":"),
            Minute,
            Text(b":"),
            Second,
            Text(b" GMT"),
        ],
        // Monday, 02-Jan-06 15:04:05 MST
        &[
            Weekday(LONG_DAYS),
            Text(b", "),
            Day { fixed: true },
            Text(b"-"),
            Month,
            Text(b"-"),
            ShortYear,
            Text(b" "),
            Hour,
            Text(b":"),
            Minute,
            Text(b":"),
            Second,
            Text(b" "),
            Zone,
        ],
        // Mon Jan _2 15:04:05 2006
        &[
            Weekday(SHORT_DAYS),
            Text(b" "),
            Month,
            Text(b" "),
            Day { fixed: false },
            Text(b" "),
            Hour,
            Text(b":"),
            Minute,
            Text(b":"),
            Second,
            Text(b" "),
            Year,
        ],
    ]
};

/// Go's `http.ParseTime`: the Unix seconds and nanoseconds of the first of
/// its layouts the text fits, each read as `time.Parse` reads it. A zone's
/// abbreviation leaves the time as UTC's, as Go leaves it for any zone but
/// the machine's own.
pub(super) fn parse_http_date(raw: &str) -> Option<(i64, u32)> {
    HTTP_DATE_LAYOUTS
        .iter()
        .find_map(|layout| parse_date_layout(raw.as_bytes(), layout))
}

fn parse_date_layout(mut value: &[u8], layout: &[DatePart]) -> Option<(i64, u32)> {
    let (mut year, mut month, mut day) = (0, 0, 0);
    let (mut hour, mut minute, mut second, mut nanos) = (0, 0, 0, 0);
    for part in layout {
        match *part {
            DatePart::Text(text) => value = skip_layout_text(value, text)?,
            DatePart::Weekday(names) => value = lookup_name(names, value)?.1,
            DatePart::Month => {
                let (index, rest) = lookup_name(MONTHS, value)?;
                (month, value) = (index as u32 + 1, rest);
            }
            DatePart::Day { fixed } => {
                let digits = match value {
                    [b' ', rest @ ..] if !fixed => rest,
                    _ => value,
                };
                (day, value) = take_number(digits, fixed)?;
            }
            DatePart::Year => {
                if value.len() < 4 || !value[0].is_ascii_digit() {
                    return None;
                }
                (year, value) = (go_atoi(&value[..4])?, &value[4..]);
            }
            DatePart::ShortYear => {
                let short = go_atoi(value.get(..2)?)?;
                year = if short >= 69 {
                    short + 1900
                } else {
                    short + 2000
                };
                value = &value[2..];
            }
            DatePart::Hour => {
                (hour, value) = take_number(value, false)?;
                if hour >= 24 {
                    return None;
                }
            }
            DatePart::Minute => {
                (minute, value) = take_number(value, true)?;
                if minute >= 60 {
                    return None;
                }
            }
            DatePart::Second => {
                (second, value) = take_number(value, true)?;
                if second >= 60 {
                    return None;
                }
                if let [b'.' | b',', first, ..] = value {
                    if first.is_ascii_digit() {
                        let digits = value[1..].iter().take_while(|b| b.is_ascii_digit()).count();
                        // The first nine digits count; the rest are read past.
                        let kept = &value[1..1 + digits.min(9)];
                        let read = kept
                            .iter()
                            .fold(0u32, |n, digit| n * 10 + u32::from(digit - b'0'));
                        nanos = read * 10u32.pow(9 - kept.len() as u32);
                        value = &value[1 + digits..];
                    }
                }
            }
            DatePart::Zone => value = &value[zone_length(value)?..],
        }
    }
    if !value.is_empty() || day < 1 || day > days_in_month(month, year) {
        return None;
    }
    let secs =
        days_from_civil(year, month, day as u32) * 86_400 + hour * 3600 + minute * 60 + second;
    Some((secs, nanos))
}

/// The `time` package's `skip`: the layout's own text, where a space takes
/// any run of spaces, or none at the end of the value.
fn skip_layout_text<'a>(mut value: &'a [u8], mut text: &[u8]) -> Option<&'a [u8]> {
    let spaces = |s: &[u8]| s.iter().take_while(|&&b| b == b' ').count();
    while let Some(&want) = text.first() {
        if want == b' ' {
            if value.first().is_some_and(|&b| b != b' ') {
                return None;
            }
            text = &text[spaces(text)..];
            value = &value[spaces(value)..];
            continue;
        }
        if value.first() != Some(&want) {
            return None;
        }
        (text, value) = (&text[1..], &value[1..]);
    }
    Some(value)
}

/// The `time` package's `lookup`: the first of `names` the value starts
/// with, its letters in any case.
fn lookup_name<'a>(names: &[&str], value: &'a [u8]) -> Option<(usize, &'a [u8])> {
    let same = |a: u8, b: u8| a == b || (a | 0x20 == b | 0x20 && (a | 0x20).is_ascii_lowercase());
    let index = names.iter().position(|name| {
        value.len() >= name.len() && value.iter().zip(name.bytes()).all(|(&a, b)| same(a, b))
    })?;
    Some((index, &value[names[index].len()..]))
}

/// The `time` package's `getnum`: one digit or two, exactly two when
/// `fixed`.
fn take_number(value: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    let digit = |i: usize| {
        value
            .get(i)
            .filter(|b| b.is_ascii_digit())
            .map(|b| i64::from(b - b'0'))
    };
    let first = digit(0)?;
    match digit(1) {
        Some(second) => Some((first * 10 + second, &value[2..])),
        None if fixed => None,
        None => Some((first, &value[1..])),
    }
}

/// The `time` package's `atoi`: a sign or none, then digits to the end, as
/// few as none.
fn go_atoi(text: &[u8]) -> Option<i64> {
    let (negative, digits) = match text {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, text),
    };
    let mut number: i64 = 0;
    for &digit in digits {
        if !digit.is_ascii_digit() {
            return None;
        }
        number = number
            .checked_mul(10)?
            .checked_add(i64::from(digit - b'0'))?;
    }
    Some(if negative { -number } else { number })
}

/// How much of the value a zone takes, as `time.Parse` reads `MST`: `UTC`,
/// or `parseTimeZone`'s abbreviations, `GMT` with hours, and signed hours.
fn zone_length(value: &[u8]) -> Option<usize> {
    if value.starts_with(b"UTC") {
        return Some(3);
    }
    if value.len() < 3 {
        return None;
    }
    if value.starts_with(b"ChST") || value.starts_with(b"MeST") {
        return Some(4);
    }
    if value.starts_with(b"GMT") {
        return Some(3 + signed_hours_length(&value[3..]));
    }
    if matches!(value[0], b'+' | b'-') {
        return Some(signed_hours_length(value)).filter(|&n| n > 0);
    }
    let upper = value
        .iter()
        .take(6)
        .take_while(|b| b.is_ascii_uppercase())
        .count();
    match upper {
        5 if value[4] == b'T' => Some(5),
        4 if value[3] == b'T' || value.starts_with(b"WITA") => Some(4),
        3 => Some(3),
        _ => None,
    }
}

/// `parseSignedOffset`: the length of a sign and hours up to 23, or zero.
fn signed_hours_length(value: &[u8]) -> usize {
    let [b'+' | b'-', rest @ ..] = value else {
        return 0;
    };
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let hours = rest[..digits].iter().try_fold(0u64, |n, digit| {
        n.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    });
    match hours {
        Some(hours) if digits > 0 && hours <= 23 => 1 + digits,
        _ => 0,
    }
}

/// `daysIn`.
fn days_in_month(month: u32, year: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `s3Missing`.
fn missing(status: u16, payload: &[u8]) -> bool {
    status == 404 && matches!(error_code(payload).as_str(), "NoSuchKey" | "NotFound")
}

/// `s3ResponseError`.
fn response_error(method: &str, status: u16, payload: &[u8]) -> StorageError {
    match error_code(payload).as_str() {
        "" => StorageError::Failed(format!("S3 {method} answered {status}")),
        code => StorageError::Failed(format!("S3 {method} answered {status} ({code:?})")),
    }
}

/// One session's view of a bucket.
#[derive(Debug)]
pub(crate) struct S3Storage {
    shared: Arc<S3Shared>,
    http: SessionHttp,
    inflight: Semaphore,
}

impl S3Storage {
    pub(crate) fn new(shared: Arc<S3Shared>, http: SessionHttp) -> Self {
        Self {
            shared,
            http,
            inflight: Semaphore::new(MAX_INFLIGHT),
        }
    }

    /// `do`: tries again with fresh signatures after a network failure or a
    /// status worth retrying, each try holding an in-flight slot.
    async fn exchange(
        &self,
        method: Method,
        key: &str,
        query: &[(&str, &str)],
        body: Bytes,
    ) -> Result<(u16, Bytes), StorageError> {
        let payload_hash = hex(&Sha256::digest(&body));
        let mut backoff = self.shared.backoff;
        let mut last: Option<StorageError> = None;
        let mut wait_after = Duration::ZERO;
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                let delay = jitter(backoff).max(wait_after);
                tokio::time::sleep(delay.min(MAX_BACKOFF)).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            let permit = self.inflight.acquire().await.map_err(|_| closed())?;
            let outcome = self
                .attempt(&method, key, query, &body, &payload_hash)
                .await;
            drop(permit);
            match outcome {
                Err(error) => {
                    let retry = match &error {
                        Attempt::Failed { error, .. } => error.retryable(),
                        Attempt::Unreadable { .. } => false,
                    };
                    if !retry {
                        return Err(error.into_storage());
                    }
                    last = Some(error.into_storage());
                    wait_after = Duration::ZERO;
                }
                Ok(answer) => {
                    if !s3_retryable_status(answer.status) {
                        return Ok((answer.status, answer.body));
                    }
                    wait_after = answer
                        .retry_after
                        .as_deref()
                        .map(|raw| retry_after(raw, SystemTime::now()))
                        .unwrap_or(Duration::ZERO);
                    last = Some(response_error(method.as_str(), answer.status, &answer.body));
                }
            }
        }
        Err(last.unwrap_or_else(closed))
    }

    async fn attempt(
        &self,
        method: &Method,
        key: &str,
        query: &[(&str, &str)],
        body: &Bytes,
        payload_hash: &str,
    ) -> Result<ServiceResponse, Attempt> {
        let url = self.shared.url(key, query);
        let content_type = (*method == Method::PUT).then_some("application/octet-stream");
        let headers = self
            .shared
            .sign(method, &url, content_type, payload_hash, SystemTime::now());
        let request = ServiceRequest {
            method: method.clone(),
            url,
            headers,
            body: body.clone(),
            max_body: S3_MAX_ANSWER,
        };
        let answer = self
            .http
            .send(&request)
            .await
            .map_err(|error| Attempt::Failed { error })?;
        let limit = if (200..300).contains(&answer.status) {
            S3_MAX_ANSWER
        } else {
            MAX_ERROR_ANSWER
        };
        if answer.body.len() > limit {
            return Err(Attempt::Unreadable {
                message: "S3 response exceeds size limit".to_owned(),
            });
        }
        Ok(answer)
    }

    /// `list`: every page of a listing, its keys checked against `prefix`
    /// before any is used.
    async fn list_pages(
        &self,
        prefix: &str,
        delimiter: &str,
        mut visit: impl FnMut(&ListPage),
    ) -> Result<(), StorageError> {
        let mut seen = HashSet::new();
        let mut token = String::new();
        loop {
            let mut query = vec![("list-type", "2"), ("prefix", prefix), ("max-keys", "1000")];
            if !delimiter.is_empty() {
                query.push(("delimiter", delimiter));
            }
            if !token.is_empty() {
                query.push(("continuation-token", token.as_str()));
            }
            let (status, payload) = self.exchange(Method::GET, "", &query, Bytes::new()).await?;
            if status != 200 {
                return Err(response_error("LIST", status, &payload));
            }
            let page = parse_list_page(&payload)
                .map_err(|_| StorageError::Failed("invalid S3 list response".to_owned()))?;
            if page.keys.iter().any(|key| !key.starts_with(prefix)) {
                return Err(StorageError::Failed(
                    "S3 returned an object outside the requested prefix".to_owned(),
                ));
            }
            if page.prefixes.iter().any(|item| !item.starts_with(prefix)) {
                return Err(StorageError::Failed(
                    "S3 returned a directory outside the requested prefix".to_owned(),
                ));
            }
            if page.is_truncated
                && (page.next_continuation_token.is_empty()
                    || !seen.insert(page.next_continuation_token.clone()))
            {
                return Err(StorageError::Failed(
                    "S3 list pagination did not advance".to_owned(),
                ));
            }
            visit(&page);
            if !page.is_truncated {
                return Ok(());
            }
            token = page.next_continuation_token;
        }
    }

    async fn delete_object(&self, key: &str) -> Result<(), StorageError> {
        let (status, payload) = self
            .exchange(Method::DELETE, key, &[], Bytes::new())
            .await?;
        if status != 204 && status != 200 && !missing(status, &payload) {
            return Err(response_error("DELETE", status, &payload));
        }
        Ok(())
    }
}

enum Attempt {
    Failed { error: ServiceError },
    Unreadable { message: String },
}

impl Attempt {
    fn into_storage(self) -> StorageError {
        match self {
            Self::Failed { error } => StorageError::Failed(format!("S3 request failed > {error}")),
            Self::Unreadable { message } => StorageError::Failed(message),
        }
    }
}

fn closed() -> StorageError {
    StorageError::Failed("the session is closed".to_owned())
}

#[async_trait]
impl Storage for S3Storage {
    async fn put(&self, name: &str, data: Bytes) -> Result<(), StorageError> {
        let key = self.shared.object_key(name)?;
        let (status, payload) = self.exchange(Method::PUT, &key, &[], data).await?;
        if status != 200 {
            return Err(response_error("PUT", status, &payload));
        }
        Ok(())
    }

    async fn get(&self, name: &str) -> Result<Bytes, StorageError> {
        let key = self.shared.object_key(name)?;
        let (status, payload) = self.exchange(Method::GET, &key, &[], Bytes::new()).await?;
        if missing(status, &payload) {
            return Err(StorageError::NotFound);
        }
        if status != 200 {
            return Err(response_error("GET", status, &payload));
        }
        Ok(payload)
    }

    /// The trailing `/` keeps `streams/abc` from deleting `streams/abcd`.
    async fn delete(&self, name: &str) -> Result<(), StorageError> {
        let key = self.shared.object_key(name)?;
        self.delete_object(&key).await?;
        let mut children = Vec::new();
        self.list_pages(&format!("{key}/"), "", |page| {
            children.extend(page.keys.iter().cloned());
        })
        .await?;
        for child in children {
            self.delete_object(&child).await?;
        }
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Entry>, StorageError> {
        let key = format!("{}/", self.shared.object_key(prefix)?);
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        self.list_pages(&key, "/", |page| {
            for full in page.keys.iter().chain(&page.prefixes) {
                let rest = full.strip_prefix(key.as_str()).unwrap_or(full);
                let name = rest.split('/').next().unwrap_or_default();
                if !name.is_empty() && valid_s3_name(name) && seen.insert(name.to_owned()) {
                    entries.push(Entry::named(name));
                }
            }
        })
        .await?;
        Ok(entries)
    }
}

// ---- The google-drive service ------------------------------------
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use xray_proxy::go_url::{self, Encoding};
use zeroize::Zeroizing;


pub(crate) const DRIVE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub(crate) const DRIVE_FILES_URL: &str = "https://www.googleapis.com/drive/v3/files";
pub(crate) const DRIVE_UPLOAD_URL: &str =
    "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name";
const FLAT_SEPARATOR: &str = "~";
const BOUNDARY: &str = "xdrive-boundary";
const PAGE_SIZE: usize = 1000;
/// `driveMaxInflight`: requests in flight a session, and HTTP/1.1
/// connections a host.
pub(crate) const MAX_INFLIGHT: usize = 64;
/// The largest object that goes in a description instead of a body.
const INLINE_LIMIT: usize = 12000;
/// `driveMaxResponse`: the largest answer read; a larger one fails the
/// request.
const MAX_ANSWER: usize = 32 << 20;
/// `driveReservedInflight`: requests in flight a session keeps for the slot
/// reads and writes that must not wait behind bodies -- watermarks, the head
/// and its acks.
const RESERVED_INFLIGHT: usize = 8;
/// `driveCooldown`: how long every request of the storage waits, jittered,
/// once Drive throttled one.
const COOLDOWN: Duration = Duration::from_secs(2);
/// `driveSlotRead`: one try of a slot description read.
const SLOT_READ_TIMEOUT: Duration = Duration::from_secs(3);
/// `driveSlotWrite`: one try of a slot write without a body.
#[allow(dead_code)]
const SLOT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// `tokenRefreshBackoff` and `maxTokenBackoff`: how long a failed token fetch
/// keeps the next one off, doubling.
const TOKEN_REFRESH_BACKOFF: Duration = Duration::from_secs(30);
const MAX_TOKEN_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// A token fetch shared by every waiter ends after this long.
const TOKEN_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Files a deletion removes at once.
const DELETE_WORKERS: usize = 8;
const MAX_TOKEN_ANSWER: usize = 1 << 20;
const JSON: &str = "application/json; charset=UTF-8";

/// Where a storage's requests go, Google's own unless a test says otherwise.
#[derive(Clone, Debug)]
pub(crate) struct DriveUrls {
    pub token: String,
    pub files: String,
    pub upload: String,
}

impl Default for DriveUrls {
    fn default() -> Self {
        Self {
            token: DRIVE_TOKEN_URL.to_owned(),
            files: DRIVE_FILES_URL.to_owned(),
            upload: DRIVE_UPLOAD_URL.to_owned(),
        }
    }
}

/// What the sessions of one storage share: the folder, the secrets, the
/// connections, the token and the ids found so far.
pub(crate) struct DriveShared {
    folder: String,
    client_id: Zeroizing<String>,
    client_secret: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    pub http: Arc<HttpShared>,
    pub urls: DriveUrls,
    pub backoff: Duration,
    /// [`COOLDOWN`], or less in tests.
    pub cooldown: Duration,
    token: Mutex<TokenState>,
    /// One foreground fetch at a time; waiters read what it stored.
    token_lock: tokio::sync::Mutex<()>,
    ids: Mutex<HashMap<String, String>>,
    /// Until when every request waits after Drive throttled one.
    cool_until: Mutex<Option<Instant>>,
}

/// The access token and what the last fetches left: `token`, `tokenExpiry`,
/// `tokenLifetime`, `refreshing`, `authErr`, `tokenRetryAt`, `tokenBackoff`
/// and `lastTokenErr`.
#[derive(Default)]
struct TokenState {
    token: Option<(Zeroizing<String>, Instant)>,
    lifetime: Duration,
    refreshing: bool,
    /// Google refused the credentials themselves; nothing retries them.
    auth_err: Option<String>,
    retry_at: Option<Instant>,
    backoff: Duration,
    last_err: Option<String>,
}

/// Why no access token came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TokenError {
    /// `authError`: Google refused the client or the refresh token.
    Auth(String),
    Failed(String),
}

impl std::fmt::Debug for DriveShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriveShared")
            .field("folder", &self.folder)
            .finish_non_exhaustive()
    }
}

impl DriveShared {
    /// `newDriveStorage`: a folder and three secrets, none empty.
    pub(crate) fn new(
        folder: &str,
        secrets: &[Zeroizing<String>],
        http: Arc<HttpShared>,
    ) -> Result<Self, String> {
        if folder.is_empty() {
            return Err(r#"empty "remoteFolder", it must be a Google Drive folder id"#.to_owned());
        }
        if secrets.len() != 3 {
            return Err(
                "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                    .to_owned(),
            );
        }
        if let Some(index) = secrets.iter().position(|secret| secret.is_empty()) {
            return Err(format!("Google Drive secret {index} is empty"));
        }
        Ok(Self {
            folder: folder.to_owned(),
            client_id: secrets[0].clone(),
            client_secret: secrets[1].clone(),
            refresh_token: secrets[2].clone(),
            http,
            urls: DriveUrls::default(),
            backoff: INITIAL_BACKOFF,
            cooldown: COOLDOWN,
            token: Mutex::new(TokenState::default()),
            token_lock: tokio::sync::Mutex::new(()),
            ids: Mutex::new(HashMap::new()),
            cool_until: Mutex::new(None),
        })
    }

    fn remember(&self, name: &str, id: &str) {
        self.ids
            .lock()
            .unwrap()
            .insert(name.to_owned(), id.to_owned());
    }

    fn forget(&self, name: &str) {
        self.ids.lock().unwrap().remove(name);
    }

    fn cached(&self, name: &str) -> Option<String> {
        self.ids.lock().unwrap().get(name).cloned()
    }

    /// `invalidateToken`: drops the token a 401 answered, unless a newer one
    /// already took its place.
    pub(crate) fn invalidate_token(&self, used: &str) {
        let mut state = self.token.lock().unwrap();
        if state
            .token
            .as_ref()
            .is_some_and(|(token, _)| token.as_str() == used)
        {
            state.token = None;
        }
    }

    /// The cached token if it is still good, starting a background refresh
    /// once a fifth of its lifetime is left; the refused credentials' error
    /// if Google refused them.
    fn cached_token(self: &Arc<Self>) -> Option<Result<Zeroizing<String>, TokenError>> {
        let mut state = self.token.lock().unwrap();
        if let Some(error) = &state.auth_err {
            return Some(Err(TokenError::Auth(error.clone())));
        }
        let now = Instant::now();
        let (token, expiry) = state.token.clone().filter(|(_, expiry)| now < *expiry)?;
        let lifetime = state.lifetime;
        if !lifetime.is_zero()
            && expiry.saturating_duration_since(now) < lifetime / 5
            && !state.refreshing
            && state.retry_at.is_none_or(|at| now >= at)
        {
            state.refreshing = true;
            let shared = Arc::clone(self);
            tokio::spawn(async move { shared.refresh_in_background().await });
        }
        Some(Ok(token))
    }

    /// `accessToken`: the cached token, or one a single fetch gets for every
    /// waiter. A failed fetch holds the next one off for a while, and Google's
    /// refusal of the credentials holds every request off for good.
    pub(crate) async fn access_token(self: &Arc<Self>) -> Result<Zeroizing<String>, TokenError> {
        if let Some(cached) = self.cached_token() {
            return cached;
        }
        let _flight = self.token_lock.lock().await;
        if let Some(cached) = self.cached_token() {
            return cached;
        }
        {
            let state = self.token.lock().unwrap();
            if let (Some(at), Some(error)) = (state.retry_at, &state.last_err) {
                if Instant::now() < at {
                    return Err(TokenError::Failed(error.clone()));
                }
            }
        }
        // The fetch outlives a waiter that gives up, as Xray-core's shared
        // flight does, and stores what it found for the next one.
        let shared = Arc::clone(self);
        let fetched = tokio::spawn(async move {
            let result = tokio::time::timeout(TOKEN_FETCH_TIMEOUT, shared.fetch_token())
                .await
                .unwrap_or_else(|_| {
                    Err(TokenError::Failed(
                        "failed to refresh the access token > timed out".to_owned(),
                    ))
                });
            shared.settle_fetch(&result);
            result
        })
        .await
        .unwrap_or_else(|_| Err(TokenError::Failed("the token fetch stopped".to_owned())))?;
        Ok(fetched.0)
    }

    /// What a fetch leaves behind, for the foreground and the background
    /// alike.
    fn settle_fetch(&self, result: &Result<(Zeroizing<String>, Duration), TokenError>) {
        let mut state = self.token.lock().unwrap();
        match result {
            Ok((token, lifetime)) => {
                if state.auth_err.is_none() {
                    let expiry = if *lifetime > Duration::from_secs(60) {
                        *lifetime - Duration::from_secs(60)
                    } else {
                        *lifetime
                    };
                    let expiry = Instant::now()
                        .checked_add(expiry)
                        .unwrap_or_else(Instant::now);
                    state.token = Some((token.clone(), expiry));
                    state.lifetime = *lifetime;
                    state.backoff = Duration::ZERO;
                    state.retry_at = None;
                    state.last_err = None;
                }
            }
            Err(error) => {
                let message = match error {
                    TokenError::Auth(message) => {
                        state.auth_err.get_or_insert_with(|| message.clone());
                        message
                    }
                    TokenError::Failed(message) => message,
                };
                state.last_err = Some(message.clone());
                // `noteTokenFailure`.
                state.backoff = if state.backoff.is_zero() {
                    TOKEN_REFRESH_BACKOFF
                } else {
                    (2 * state.backoff).min(MAX_TOKEN_BACKOFF)
                };
                state.retry_at = Instant::now().checked_add(state.backoff);
            }
        }
    }

    /// `refreshTokenBackground`.
    async fn refresh_in_background(self: Arc<Self>) {
        let result = tokio::time::timeout(TOKEN_FETCH_TIMEOUT, self.fetch_token())
            .await
            .unwrap_or_else(|_| {
                Err(TokenError::Failed(
                    "failed to refresh the access token > timed out".to_owned(),
                ))
            });
        self.settle_fetch(&result);
        self.token.lock().unwrap().refreshing = false;
    }

    /// `fetchToken`: a token and its lifetime from the refresh token. Google
    /// refusing the client or the refresh token is an [`TokenError::Auth`].
    async fn fetch_token(&self) -> Result<(Zeroizing<String>, Duration), TokenError> {
        let form = Zeroizing::new(go_url::encode_values(&[
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("refresh_token", self.refresh_token.as_str()),
            ("grant_type", "refresh_token"),
        ]));
        let url = new_request_url(&self.urls.token).map_err(|error| {
            TokenError::Failed(format!("failed to build the token request > {error}"))
        })?;
        let answer = self
            .http
            .send_token(Followed {
                method: Method::POST,
                url,
                headers: vec![(
                    "Content-Type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                )],
                body: Bytes::copy_from_slice(form.as_bytes()),
                max_body: MAX_TOKEN_ANSWER,
            })
            .await
            .map_err(|error| {
                TokenError::Failed(format!("failed to refresh the access token > {error}"))
            })?;
        let body = &answer.body[..answer.body.len().min(MAX_TOKEN_ANSWER)];
        if answer.status != 200 {
            if let Ok(code) = gojson::root(body).and_then(|root| gojson::string(&root, "error")) {
                if matches!(
                    code.as_str(),
                    "invalid_grant" | "invalid_client" | "unauthorized_client"
                ) {
                    return Err(TokenError::Auth(format!(
                        "Google rejected the OAuth credentials ({code}); create a new refresh token, see the XDRIVE setup guide"
                    )));
                }
            }
            return Err(TokenError::Failed(format!(
                "the token endpoint answered {}: {}",
                answer.status,
                String::from_utf8_lossy(body)
            )));
        }
        let parsed = gojson::root(body).and_then(|object| {
            Ok((
                gojson::string(&object, "access_token")?,
                gojson::int64(&object, "expires_in")?,
            ))
        });
        let Ok((token, lifetime)) = parsed else {
            return Err(TokenError::Failed(
                "failed to parse the token response".to_owned(),
            ));
        };
        if token.is_empty() {
            return Err(TokenError::Failed(
                "the token endpoint returned no access token".to_owned(),
            ));
        }
        let lifetime =
            token_expiry(Instant::now(), lifetime).saturating_duration_since(Instant::now());
        Ok((Zeroizing::new(token), lifetime))
    }

    /// `waitCool`: the wait every request makes while Drive throttles.
    async fn wait_cool(&self) {
        let until = *self.cool_until.lock().unwrap();
        if let Some(until) = until {
            tokio::time::sleep_until(until).await;
        }
    }

    /// `cool`: Drive throttled a request; every request waits a jittered
    /// two seconds.
    fn cool(&self) {
        *self.cool_until.lock().unwrap() = Instant::now().checked_add(jitter(self.cooldown));
    }
}

/// `rateLimited`: whether a 403's JSON names one of Drive's rate limits.
pub(crate) fn rate_limited(payload: &[u8]) -> bool {
    let parsed = gojson::root(payload).and_then(|root| {
        let Some(error) = gojson::object(&root, "error")? else {
            return Ok((String::new(), Vec::new()));
        };
        let status = gojson::string(error, "status")?;
        let reasons = match gojson::field(error, "errors") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .map(|item| match item {
                    serde_json::Value::Object(item) => gojson::string(item, "reason"),
                    serde_json::Value::Null => Ok(String::new()),
                    _ => Err(()),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(()),
        };
        Ok((status, reasons))
    });
    let Ok((status, reasons)) = parsed else {
        return false;
    };
    reasons.iter().any(|reason| {
        matches!(
            reason.as_str(),
            "rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded"
        )
    }) || status == "RESOURCE_EXHAUSTED"
}

/// `retryableStatus`.
fn retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// `quoteDriveValue`: a value inside the single quotes of a Drive query.
pub(crate) fn quote_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// `multipartBody`: an upload's metadata and data.
pub(crate) fn multipart_body(metadata: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(metadata.len() + data.len() + 160);
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(metadata);
    body.extend_from_slice(
        format!("\r\n--{BOUNDARY}\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// The metadata `json.Marshal` gives a map: keys sorted.
fn metadata(name: Option<&str>, description: Option<&str>, parent: Option<&str>) -> String {
    let mut fields = Vec::new();
    if let Some(description) = description {
        fields.push(format!("\"description\":{}", gojson::quote(description)));
    }
    if let Some(name) = name {
        fields.push(format!("\"name\":{}", gojson::quote(name)));
    }
    if let Some(parent) = parent {
        fields.push(format!("\"parents\":[{}]", gojson::quote(parent)));
    }
    format!("{{{}}}", fields.join(","))
}

/// One session's view of the folder: its connections and its requests in
/// flight, with the token and ids of the storage.
#[derive(Debug)]
pub(crate) struct DriveStorage {
    shared: Arc<DriveShared>,
    http: SessionHttp,
    inflight: Semaphore,
    /// `reserved`: the lane of watermarks, the head and acks.
    reserved: Semaphore,
}

/// Which requests a slot read or write goes with: [`Lane::Reserved`] keeps
/// watermarks, the head and acks off the queue bodies wait in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Lane {
    Bulk,
    Reserved,
}

/// A file a listing found.
struct DriveFile {
    id: String,
    description: String,
}

impl DriveStorage {
    pub(crate) fn new(shared: Arc<DriveShared>, http: SessionHttp) -> Self {
        Self {
            shared,
            http,
            inflight: Semaphore::new(MAX_INFLIGHT),
            reserved: Semaphore::new(RESERVED_INFLIGHT),
        }
    }

    fn file_url(&self, id: &str, query: &str) -> String {
        format!(
            "{}/{}?{query}",
            self.shared.urls.files,
            go_url::escape(id.as_bytes(), Encoding::PathSegment)
        )
    }

    /// `do`: up to eight tries with a growing jittered pause, after a failed
    /// request, a rejected token, a 403 for a rate limit or a status worth
    /// another try. Every try first waits out a cooldown Drive's throttling
    /// started; `timeout` bounds one try, and a try it ends tells the session
    /// its connection stalled. Refused credentials end every try at once.
    async fn exchange(
        &self,
        method: Method,
        target: &str,
        content_type: &str,
        body: Option<Bytes>,
    ) -> Result<ServiceResponse, StorageError> {
        self.exchange_on(Lane::Bulk, None, method, target, content_type, body)
            .await
    }

    async fn exchange_on(
        &self,
        lane: Lane,
        timeout: Option<Duration>,
        method: Method,
        target: &str,
        content_type: &str,
        body: Option<Bytes>,
    ) -> Result<ServiceResponse, StorageError> {
        let url = new_request_url(target).map_err(|error| {
            StorageError::Failed(format!("failed to build a Drive request > {error}"))
        })?;
        let mut backoff = self.shared.backoff;
        let mut last = String::new();
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(jitter(backoff)).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            self.shared.wait_cool().await;
            let token = match self.shared.access_token().await {
                Ok(token) => token,
                Err(TokenError::Auth(error)) => return Err(StorageError::Auth(error)),
                Err(TokenError::Failed(error)) => {
                    last = error;
                    continue;
                }
            };
            let mut headers = vec![(
                "Authorization".to_owned(),
                format!("Bearer {}", token.as_str()),
            )];
            if !content_type.is_empty() {
                headers.push(("Content-Type".to_owned(), content_type.to_owned()));
            }
            let pool = match lane {
                Lane::Bulk => &self.inflight,
                Lane::Reserved => &self.reserved,
            };
            let permit = pool
                .acquire()
                .await
                .map_err(|_| StorageError::Failed("the session is closed".to_owned()))?;
            let began = Instant::now();
            let request = self.http.send_following(Followed {
                method: method.clone(),
                url: url.clone(),
                headers,
                body: body.clone().unwrap_or_default(),
                max_body: MAX_ANSWER,
            });
            let answer = match timeout {
                None => request.await,
                Some(limit) => match tokio::time::timeout(limit, request).await {
                    Ok(answer) => answer,
                    Err(_) => {
                        drop(permit);
                        self.http.stalled(began);
                        last = format!("Drive request timed out after {limit:?}");
                        continue;
                    }
                },
            };
            drop(permit);
            let answer = match answer {
                Ok(answer) => answer,
                Err(error) => {
                    last = format!("Drive request failed > {error}");
                    continue;
                }
            };
            if answer.body.len() > MAX_ANSWER {
                return Err(StorageError::Failed(format!(
                    "Drive response exceeds the {MAX_ANSWER} byte cap"
                )));
            }
            if answer.status == 401 {
                self.shared.invalidate_token(&token);
                last = "Drive rejected the access token".to_owned();
                continue;
            }
            if answer.status == 403 && rate_limited(&answer.body) {
                last = format!(
                    "Drive is rate limiting: {}",
                    String::from_utf8_lossy(&answer.body)
                );
                self.shared.cool();
                continue;
            }
            if retryable_status(answer.status) {
                last = format!(
                    "Drive answered {}: {}",
                    answer.status,
                    String::from_utf8_lossy(&answer.body)
                );
                if answer.status == 429 {
                    self.shared.cool();
                }
                continue;
            }
            return Ok(answer);
        }
        Err(StorageError::Failed(last))
    }

    /// `query`: every file of the folder that meets `condition`, by name,
    /// page after page, their ids remembered.
    async fn query(&self, condition: &str) -> Result<HashMap<String, DriveFile>, StorageError> {
        let mut found = HashMap::new();
        let mut page_token = String::new();
        let q = format!(
            "'{}' in parents and trashed = false and {condition}",
            quote_value(&self.shared.folder)
        );
        let page_size = PAGE_SIZE.to_string();
        loop {
            let mut params = vec![
                ("q", q.as_str()),
                ("fields", "nextPageToken,files(id,name,description)"),
                ("pageSize", page_size.as_str()),
                ("supportsAllDrives", "true"),
                ("includeItemsFromAllDrives", "true"),
            ];
            if !page_token.is_empty() {
                params.push(("pageToken", page_token.as_str()));
            }
            let target = format!(
                "{}?{}",
                self.shared.urls.files,
                go_url::encode_values(&params)
            );
            let answer = self.exchange(Method::GET, &target, "", None).await?;
            if answer.status != 200 {
                return Err(StorageError::Failed(format!(
                    "Drive listing answered {}: {}",
                    answer.status,
                    String::from_utf8_lossy(&answer.body)
                )));
            }
            let parsed = gojson::root(&answer.body).and_then(|root| {
                let next = gojson::string(&root, "nextPageToken")?;
                let files = match gojson::field(&root, "files") {
                    None | Some(serde_json::Value::Null) => Vec::new(),
                    Some(serde_json::Value::Array(items)) => items
                        .iter()
                        .map(|item| match item {
                            serde_json::Value::Object(file) => Ok((
                                gojson::string(file, "id")?,
                                gojson::string(file, "name")?,
                                gojson::string(file, "description")?,
                            )),
                            serde_json::Value::Null => Ok(Default::default()),
                            _ => Err(()),
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    Some(_) => return Err(()),
                };
                Ok((next, files))
            });
            let Ok((next, files)) = parsed else {
                return Err(StorageError::Failed(
                    "failed to parse the Drive listing".to_owned(),
                ));
            };
            for (id, name, description) in files {
                self.shared.remember(&name, &id);
                found.insert(name, DriveFile { id, description });
            }
            if next.is_empty() {
                return Ok(found);
            }
            page_token = next;
        }
    }

    /// `resolveID`: a name's file id, remembered or looked up.
    async fn resolve_id(&self, flat: &str) -> Result<String, StorageError> {
        if let Some(id) = self.shared.cached(flat) {
            return Ok(id);
        }
        let found = self
            .query(&format!("name = '{}'", quote_value(flat)))
            .await?;
        found
            .get(flat)
            .map(|file| file.id.clone())
            .ok_or(StorageError::NotFound)
    }

    /// `create`: a file with a description and no body; its id.
    async fn create(&self, name: &str, description: &str) -> Result<String, StorageError> {
        let flat = flatten(name);
        let body = metadata(Some(&flat), Some(description), Some(&self.shared.folder));
        let target = format!("{}?fields=id", self.shared.urls.files);
        let answer = self
            .exchange(Method::POST, &target, JSON, Some(Bytes::from(body)))
            .await?;
        if answer.status != 200 {
            return Err(StorageError::Failed(format!(
                "Drive rejected the inline upload of {name} with {}: {}",
                answer.status,
                String::from_utf8_lossy(&answer.body)
            )));
        }
        let id = parse_id(&answer.body)?;
        if !id.is_empty() {
            self.shared.remember(&flat, &id);
        }
        Ok(id)
    }

    /// `putMedia`: a file with a body, uploaded with its metadata.
    async fn put_media(&self, name: &str, data: &[u8]) -> Result<(), StorageError> {
        let flat = flatten(name);
        let body = multipart_body(
            metadata(Some(&flat), None, Some(&self.shared.folder)).as_bytes(),
            data,
        );
        let content_type = format!("multipart/related; boundary={BOUNDARY}");
        let answer = self
            .exchange(
                Method::POST,
                &self.shared.urls.upload.clone(),
                &content_type,
                Some(Bytes::from(body)),
            )
            .await?;
        if answer.status != 200 {
            return Err(StorageError::Failed(format!(
                "Drive upload of {name} answered {}: {}",
                answer.status,
                String::from_utf8_lossy(&answer.body)
            )));
        }
        let id = parse_id(&answer.body)?;
        if !id.is_empty() {
            self.shared.remember(&flat, &id);
        }
        Ok(())
    }

    /// `getInline`: the object a description holds in base64.
    async fn get_inline(&self, id: &str) -> Result<Bytes, StorageError> {
        let description = self.description(Lane::Bulk, id).await?;
        if description.is_empty() {
            return Ok(Bytes::new());
        }
        base64::engine::general_purpose::STANDARD
            .decode(&description)
            .map(Bytes::from)
            .map_err(|error| {
                StorageError::Failed(format!("the inline data is not valid base64 > {error}"))
            })
    }

    /// `deleteID`: a file gone, a missing one too.
    async fn delete_id(&self, flat: &str, id: &str) -> Result<(), StorageError> {
        let target = self.file_url(id, "supportsAllDrives=true");
        let answer = self.exchange(Method::DELETE, &target, "", None).await?;
        self.shared.forget(flat);
        match answer.status {
            200 | 204 | 404 => Ok(()),
            status => Err(StorageError::Failed(format!(
                "Drive deletion of {flat} answered {status}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }
}

/// The `id` of an answer, as `json.Unmarshal` into `struct{ID string}`.
fn parse_id(payload: &[u8]) -> Result<String, StorageError> {
    gojson::root(payload)
        .and_then(|root| gojson::string(&root, "id"))
        .map_err(|()| StorageError::Failed("failed to parse the Drive upload response".to_owned()))
}

#[async_trait]
impl Storage for DriveStorage {
    async fn put(&self, name: &str, data: Bytes) -> Result<(), StorageError> {
        if data.len() <= INLINE_LIMIT {
            let description = base64::engine::general_purpose::STANDARD.encode(&data);
            return self.create(name, &description).await.map(|_| ());
        }
        self.put_media(name, &data).await
    }

    async fn get(&self, name: &str) -> Result<Bytes, StorageError> {
        let flat = flatten(name);
        let id = self.resolve_id(&flat).await?;
        let payload = match self.read_body(&id).await {
            Err(StorageError::NotFound) => {
                self.shared.forget(&flat);
                return Err(StorageError::NotFound);
            }
            other => other?,
        };
        if !payload.is_empty() {
            return Ok(payload);
        }
        self.get_inline(&id).await
    }

    async fn delete(&self, name: &str) -> Result<(), StorageError> {
        let flat = flatten(name);
        match self.resolve_id(&flat).await {
            Ok(id) => self.delete_id(&flat, &id).await?,
            Err(StorageError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let children = self
            .query(&format!(
                "name contains '{}'",
                quote_value(&format!("{flat}{FLAT_SEPARATOR}"))
            ))
            .await?;
        // Up to eight at once; every one is tried, and the first failure is
        // the answer, as Xray-core's workers do.
        let mut names: Vec<&String> = children.keys().collect();
        names.sort();
        let gate = Semaphore::new(DELETE_WORKERS);
        let deletions: Vec<_> = names
            .into_iter()
            .map(|name| {
                let gate = &gate;
                let id = &children[name].id;
                async move {
                    let _turn = gate.acquire().await;
                    self.delete_id(name, id).await
                }
            })
            .collect();
        futures_util::future::join_all(deletions)
            .await
            .into_iter()
            .find_map(Result::err)
            .map_or(Ok(()), Err)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Entry>, StorageError> {
        let flat = format!("{}{FLAT_SEPARATOR}", flatten(prefix));
        let found = self
            .query(&format!("name contains '{}'", quote_value(&flat)))
            .await?;
        let mut names: Vec<&String> = found.keys().collect();
        names.sort();
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for name in names {
            // Xray-core trims the prefix only when a name has it.
            let rest = name.strip_prefix(flat.as_str()).unwrap_or(name);
            if rest.is_empty() {
                continue;
            }
            let (rest, direct) = match rest.split_once(FLAT_SEPARATOR) {
                Some((first, _)) => (first, false),
                None => (rest, true),
            };
            if !seen.insert(rest.to_owned()) {
                continue;
            }
            let mut entry = Entry::named(rest);
            let file = &found[name];
            if direct && !file.description.is_empty() {
                entry.inline = base64::engine::general_purpose::STANDARD
                    .decode(&file.description)
                    .ok()
                    .map(Bytes::from);
            }
            entries.push(entry);
        }
        Ok(entries)
    }
}


impl DriveStorage {
    async fn read_body(&self, id: &str) -> Result<Bytes, StorageError> {
        let target = self.file_url(id, "alt=media&supportsAllDrives=true");
        let answer = self.exchange(Method::GET, &target, "", None).await?;
        match answer.status {
            200 => Ok(answer.body),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive answered {status} for the body of {id}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }

    /// `readDescription`: three seconds a try.
    async fn description(&self, lane: Lane, id: &str) -> Result<String, StorageError> {
        let target = self.file_url(id, "fields=description&supportsAllDrives=true");
        let answer = self
            .exchange_on(
                lane,
                Some(SLOT_READ_TIMEOUT),
                Method::GET,
                &target,
                "",
                None,
            )
            .await?;
        match answer.status {
            200 => gojson::root(&answer.body)
                .and_then(|root| gojson::string(&root, "description"))
                .map_err(|()| {
                    StorageError::Failed(format!("failed to parse the description of {id}"))
                }),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive answered {status} for the description of {id}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }
}

// ---- The template service ----------------------------------------
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use zeroize::Zeroizing;


/// Xray-core's `flatSeparator`.
/// Xray-core's `driveMaxInflight`, the default concurrency.
const TEMPLATE_DEFAULT_CONCURRENCY: usize = MAX_INFLIGHT;
/// Xray-core's `maxTemplateConcurrency`.
const TEMPLATE_MAX_CONCURRENCY: usize = 256;
/// A template answer is read whole by Xray-core; here at most this much.
const TEMPLATE_MAX_ANSWER: usize = 64 << 20;
/// A token answer is read up to 1 MiB.
const TEMPLATE_MAX_TOKEN_ANSWER: usize = 1 << 20;

/// `authTemplate`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthTemplate {
    pub kind: String,
    pub header: Vec<(String, String)>,
    pub username: String,
    pub password: String,
    pub token_url: String,
    pub form: Vec<(String, String)>,
    pub token_path: String,
    pub expiry_path: String,
}

/// `opTemplate`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpTemplate {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub names_regex: String,
    pub href_path: String,
    pub href_method: String,
}

/// `storageTemplate`, decoded and checked as `newTemplateStorage` checks it.
#[derive(Clone, Debug)]
pub(crate) struct StorageTemplate {
    pub flatten: bool,
    pub concurrency: usize,
    pub auth: AuthTemplate,
    pub put: OpTemplate,
    pub get: OpTemplate,
    pub delete: OpTemplate,
    pub list: OpTemplate,
    pub retry_status: Vec<i64>,
    pub rate_reason: String,
    names: GoRegex,
}

/// Go's `encoding/json` key folding for struct fields: ASCII letters in any
/// case, the Kelvin sign as `k` and the long s as `s`.
fn fold(key: &str) -> String {
    key.chars()
        .map(|c| match c {
            '\u{212A}' => 'k',
            '\u{017F}' => 's',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// A field of the object Go would decode into: the exact name, else one
/// that folds to it.
fn field<'a>(object: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    object.get(name).or_else(|| {
        let folded = fold(name);
        object
            .iter()
            .filter(|(key, _)| fold(key) == folded)
            .map(|(_, value)| value)
            .next_back()
    })
}

fn type_error(path: &str, want: &str) -> String {
    format!("json: cannot unmarshal into Go struct field {path} of type {want}")
}

fn decode_string(value: Option<&Value>, path: &str) -> Result<String, String> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(type_error(path, "string")),
    }
}

fn decode_bool(value: Option<&Value>, path: &str) -> Result<bool, String> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(type_error(path, "bool")),
    }
}

fn decode_int(value: &Value, path: &str) -> Result<i64, String> {
    match value {
        Value::Null => Ok(0),
        Value::Number(number) => number.as_i64().ok_or_else(|| type_error(path, "int")),
        _ => Err(type_error(path, "int")),
    }
}

/// A Go `map[string]string`: null reads as none, a null value as empty.
fn decode_map(value: Option<&Value>, path: &str) -> Result<Vec<(String, String)>, String> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(object)) => object
            .iter()
            .map(|(key, value)| match value {
                Value::String(text) => Ok((key.clone(), text.clone())),
                Value::Null => Ok((key.clone(), String::new())),
                _ => Err(type_error(path, "string")),
            })
            .collect(),
        Some(_) => Err(type_error(path, "map[string]string")),
    }
}

fn decode_object<'a>(
    value: Option<&'a Value>,
    path: &str,
) -> Result<Option<&'a serde_json::Map<String, Value>>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(object)) => Ok(Some(object)),
        Some(_) => Err(type_error(path, "object")),
    }
}

fn decode_op(value: Option<&Value>, path: &str) -> Result<OpTemplate, String> {
    let Some(object) = decode_object(value, path)? else {
        return Ok(OpTemplate::default());
    };
    Ok(OpTemplate {
        method: decode_string(field(object, "method"), path)?,
        url: decode_string(field(object, "url"), path)?,
        headers: decode_map(field(object, "headers"), path)?,
        body: decode_string(field(object, "body"), path)?,
        names_regex: decode_string(field(object, "namesRegex"), path)?,
        href_path: decode_string(field(object, "hrefPath"), path)?,
        href_method: decode_string(field(object, "hrefMethod"), path)?,
    })
}

impl StorageTemplate {
    /// `newTemplateStorage`'s reading of `template`: Go's JSON decoding,
    /// then the four operations, the list's regexp with one group, and the
    /// concurrency between 1 and 256.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let root: Value =
            serde_json::from_str(text).map_err(|error| format!("invalid template > {error}"))?;
        let invalid = |error: String| format!("invalid template > {error}");
        let empty = serde_json::Map::new();
        let object = match &root {
            Value::Null => &empty,
            Value::Object(object) => object,
            _ => return Err(invalid(type_error("storageTemplate", "object"))),
        };
        let auth = match decode_object(field(object, "auth"), "auth").map_err(invalid)? {
            None => AuthTemplate::default(),
            Some(auth) => AuthTemplate {
                kind: decode_string(field(auth, "type"), "auth.type").map_err(invalid)?,
                header: decode_map(field(auth, "header"), "auth.header").map_err(invalid)?,
                username: decode_string(field(auth, "username"), "auth.username")
                    .map_err(invalid)?,
                password: decode_string(field(auth, "password"), "auth.password")
                    .map_err(invalid)?,
                token_url: decode_string(field(auth, "tokenUrl"), "auth.tokenUrl")
                    .map_err(invalid)?,
                form: decode_map(field(auth, "form"), "auth.form").map_err(invalid)?,
                token_path: decode_string(field(auth, "tokenPath"), "auth.tokenPath")
                    .map_err(invalid)?,
                expiry_path: decode_string(field(auth, "expiryPath"), "auth.expiryPath")
                    .map_err(invalid)?,
            },
        };
        let (retry_status, rate_reason) =
            match decode_object(field(object, "retry"), "retry").map_err(invalid)? {
                None => (Vec::new(), String::new()),
                Some(retry) => {
                    let status = match field(retry, "status") {
                        None | Some(Value::Null) => Vec::new(),
                        Some(Value::Array(items)) => items
                            .iter()
                            .map(|item| decode_int(item, "retry.status"))
                            .collect::<Result<_, _>>()
                            .map_err(invalid)?,
                        Some(_) => return Err(invalid(type_error("retry.status", "[]int"))),
                    };
                    (
                        status,
                        decode_string(field(retry, "rateReason"), "retry.rateReason")
                            .map_err(invalid)?,
                    )
                }
            };
        let concurrency = match field(object, "concurrency") {
            None => 0,
            Some(value) => decode_int(value, "concurrency").map_err(invalid)?,
        };
        let put = decode_op(field(object, "put"), "put").map_err(invalid)?;
        let get = decode_op(field(object, "get"), "get").map_err(invalid)?;
        let delete = decode_op(field(object, "delete"), "delete").map_err(invalid)?;
        let list = decode_op(field(object, "list"), "list").map_err(invalid)?;
        let flatten = decode_bool(field(object, "flatten"), "flatten").map_err(invalid)?;
        if put.url.is_empty() || get.url.is_empty() || list.url.is_empty() || delete.url.is_empty()
        {
            return Err("template needs put, get, list and delete operations".to_owned());
        }
        if list.names_regex.is_empty() {
            return Err("template list needs a namesRegex".to_owned());
        }
        let names = GoRegex::compile(&list.names_regex)
            .map_err(|error| format!("bad namesRegex > {error}"))?;
        if names.num_subexp() < 1 {
            return Err("namesRegex needs one capture group".to_owned());
        }
        let concurrency = if concurrency <= 0 {
            TEMPLATE_DEFAULT_CONCURRENCY
        } else {
            (concurrency as u64).min(TEMPLATE_MAX_CONCURRENCY as u64) as usize
        };
        Ok(Self {
            flatten,
            concurrency,
            auth,
            put,
            get,
            delete,
            list,
            retry_status,
            rate_reason,
            names,
        })
    }
}

/// `flatten`: a name with its separators made flat.
pub(crate) fn flatten(name: &str) -> String {
    name.replace('/', FLAT_SEPARATOR)
}

/// `subst`: every `{key}` replaced by its value. Xray-core replaces in Go's
/// random map order; here in the order of the keys.
pub(crate) fn subst(template: &str, vars: &[(String, Zeroizing<String>)]) -> String {
    if template.is_empty() || !template.contains('{') {
        return template.to_owned();
    }
    let mut out = template.to_owned();
    for (key, value) in vars {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

/// What every session of one template storage shares.
pub(crate) struct TemplateShared {
    pub template: StorageTemplate,
    folder: String,
    secrets: Vec<Zeroizing<String>>,
    pub http: Arc<HttpShared>,
    token: Mutex<Option<(Zeroizing<String>, Instant)>>,
    token_lock: tokio::sync::Mutex<()>,
    pub backoff: Duration,
}

impl std::fmt::Debug for TemplateShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemplateShared")
            .field("folder", &self.folder)
            .field("secrets", &self.secrets.len())
            .finish_non_exhaustive()
    }
}

impl TemplateShared {
    pub(crate) fn new(
        template: StorageTemplate,
        folder: String,
        secrets: Vec<Zeroizing<String>>,
        http: Arc<HttpShared>,
    ) -> Self {
        Self {
            template,
            folder,
            secrets,
            http,
            token: Mutex::new(None),
            token_lock: tokio::sync::Mutex::new(()),
            backoff: INITIAL_BACKOFF,
        }
    }

    /// `baseVars`: `{folder}` and `{secretN}`.
    fn base_vars(&self) -> Vec<(String, Zeroizing<String>)> {
        let mut vars = vec![("folder".to_owned(), Zeroizing::new(self.folder.clone()))];
        for (index, secret) in self.secrets.iter().enumerate() {
            vars.push((format!("secret{index}"), secret.clone()));
        }
        vars
    }

    fn stored_name(&self, name: &str) -> String {
        if self.template.flatten {
            flatten(name)
        } else {
            name.to_owned()
        }
    }

    /// `retryable`: a status the template lists, or a 403 whose answer
    /// names a reason at `rateReason`.
    fn retryable(&self, status: u16, payload: &[u8]) -> bool {
        self.template
            .retry_status
            .iter()
            .any(|code| *code == i64::from(status))
            || (status == 403
                && !self.template.rate_reason.is_empty()
                && !json_string(payload, &self.template.rate_reason).is_empty())
    }

    /// `accessToken`: the cached token, or a new one from `tokenUrl`.
    async fn access_token(&self) -> Result<Zeroizing<String>, String> {
        let _guard = self.token_lock.lock().await;
        if let Some((token, expiry)) = self.token.lock().unwrap().as_ref() {
            if !token.is_empty() && Instant::now() < *expiry {
                return Ok(token.clone());
            }
        }
        let vars = self.base_vars();
        // Xray-core writes the form unescaped, in Go's random map order;
        // here in the template's order.
        let body: Vec<String> = self
            .template
            .auth
            .form
            .iter()
            .map(|(key, value)| format!("{key}={}", subst(value, &vars).as_str()))
            .collect();
        let url = new_request_url(&self.template.auth.token_url)
            .map_err(|error| format!("failed to build the token request > {error}"))?;
        let request = Followed {
            method: Method::POST,
            url,
            headers: vec![(
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            )],
            body: Bytes::from(body.join("&")),
            max_body: TEMPLATE_MAX_TOKEN_ANSWER,
        };
        let answer = self
            .http
            .send_token(request)
            .await
            .map_err(|error| format!("failed to fetch the token > {error}"))?;
        let payload = &answer.body[..answer.body.len().min(TEMPLATE_MAX_TOKEN_ANSWER)];
        if answer.status != 200 {
            return Err(format!(
                "the token endpoint answered {}: {}",
                answer.status,
                String::from_utf8_lossy(payload)
            ));
        }
        let path = if self.template.auth.token_path.is_empty() {
            "access_token"
        } else {
            &self.template.auth.token_path
        };
        let token = json_string(payload, path);
        if token.is_empty() {
            return Err(format!("the token response has no token at {path}"));
        }
        let mut lifetime = 3600;
        if !self.template.auth.expiry_path.is_empty() {
            let n = json_number(payload, &self.template.auth.expiry_path);
            if n > 0 {
                lifetime = n;
            }
        }
        if lifetime > 60 {
            lifetime -= 60;
        }
        let token = Zeroizing::new(token);
        *self.token.lock().unwrap() = Some((token.clone(), token_expiry(Instant::now(), lifetime)));
        Ok(token)
    }

    fn invalidate_token(&self) {
        *self.token.lock().unwrap() = None;
    }

    /// `authHeaders`.
    async fn auth_headers(
        &self,
        vars: &mut Vec<(String, Zeroizing<String>)>,
    ) -> Result<Vec<(String, String)>, String> {
        match self.template.auth.kind.as_str() {
            "" | "none" => Ok(Vec::new()),
            kind @ ("static" | "oauth2") => {
                if kind == "oauth2" {
                    let token = self.access_token().await?;
                    vars.retain(|(key, _)| key != "token");
                    vars.push(("token".to_owned(), token));
                }
                Ok(self
                    .template
                    .auth
                    .header
                    .iter()
                    .map(|(key, value)| (key.clone(), subst(value, vars)))
                    .collect())
            }
            "basic" => {
                let user = subst(&self.template.auth.username, vars);
                let pass = subst(&self.template.auth.password, vars);
                let pair = Zeroizing::new(format!("{user}:{pass}"));
                Ok(vec![(
                    "Authorization".to_owned(),
                    format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
                    ),
                )])
            }
            other => Err(format!("unsupported auth type: {other}")),
        }
    }
}

/// One session's view of a template storage.
#[derive(Debug)]
pub(crate) struct TemplateStorage {
    shared: Arc<TemplateShared>,
    http: SessionHttp,
    inflight: Semaphore,
}

/// An operation to send: the template's, or the presigned one an `href`
/// gives, which takes neither auth nor headers.
struct Op<'a> {
    method: &'a str,
    url: String,
    headers: &'a [(String, String)],
    presigned: bool,
}

impl TemplateStorage {
    pub(crate) fn new(shared: Arc<TemplateShared>, http: SessionHttp) -> Self {
        let concurrency = shared.template.concurrency;
        Self {
            shared,
            http,
            inflight: Semaphore::new(concurrency),
        }
    }

    /// `do`: up to eight tries, a growing jittered pause between them.
    async fn exchange(
        &self,
        op: &Op<'_>,
        vars: &[(String, Zeroizing<String>)],
        body: Option<Bytes>,
    ) -> Result<ServiceResponse, StorageError> {
        let mut backoff = self.shared.backoff;
        let mut last = None;
        let url_text = if op.presigned {
            op.url.clone()
        } else {
            subst(&op.url, vars)
        };
        let method = if op.method.is_empty() {
            "GET"
        } else {
            op.method
        };
        // `http.NewRequest` refuses a bad method or URL before any try; a
        // scheme or host the transport cannot reach fails each try instead.
        let built =
            |error: String| StorageError::Failed(format!("failed to build request > {error}"));
        let method =
            Method::from_bytes(method.as_bytes()).map_err(|error| built(error.to_string()))?;
        let url = new_request_url(&url_text).map_err(built)?;
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(jitter(backoff)).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            let mut vars = vars.to_vec();
            let auth = if op.presigned {
                Vec::new()
            } else {
                match self.shared.auth_headers(&mut vars).await {
                    Ok(headers) => headers,
                    Err(error) => {
                        last = Some(error);
                        continue;
                    }
                }
            };
            let mut headers = auth;
            for (key, value) in op.headers {
                headers.push((key.clone(), subst(value, &vars)));
            }
            let request = Followed {
                method: method.clone(),
                url: url.clone(),
                headers,
                body: body.clone().unwrap_or_default(),
                max_body: TEMPLATE_MAX_ANSWER,
            };
            let permit = self
                .inflight
                .acquire()
                .await
                .map_err(|_| StorageError::Failed("the session is closed".to_owned()))?;
            let answer = self.http.send_following(request).await;
            drop(permit);
            let answer = match answer {
                Ok(answer) => answer,
                Err(error) => {
                    last = Some(format!("request failed > {error}"));
                    continue;
                }
            };
            if answer.status == 401 && self.shared.template.auth.kind == "oauth2" && !op.presigned {
                self.shared.invalidate_token();
                last = Some("the service rejected the token".to_owned());
                continue;
            }
            if self.shared.retryable(answer.status, &answer.body) {
                last = Some(format!("the service answered {}", answer.status));
                continue;
            }
            return Ok(answer);
        }
        Err(StorageError::Failed(last.unwrap_or_default()))
    }

    /// `run`: the operation, through the URL its answer gives at `hrefPath`
    /// when it has one.
    async fn run(
        &self,
        op: &OpTemplate,
        vars: &[(String, Zeroizing<String>)],
        body: Option<Bytes>,
    ) -> Result<ServiceResponse, StorageError> {
        let first = Op {
            method: &op.method,
            url: op.url.clone(),
            headers: &op.headers,
            presigned: false,
        };
        if op.href_path.is_empty() {
            return self.exchange(&first, vars, body).await;
        }
        let answer = self.exchange(&first, vars, None).await?;
        if !(200..300).contains(&answer.status) {
            return Ok(answer);
        }
        let href = json_string(&answer.body, &op.href_path);
        if href.is_empty() {
            return Err(StorageError::Failed(format!(
                "the response has no href at {}",
                op.href_path
            )));
        }
        let second = Op {
            method: &op.href_method,
            url: href,
            headers: &[],
            presigned: true,
        };
        self.exchange(&second, vars, body).await
    }

    fn vars_with(&self, key: &str, value: String) -> Vec<(String, Zeroizing<String>)> {
        let mut vars = self.shared.base_vars();
        vars.push((key.to_owned(), Zeroizing::new(value)));
        vars
    }
}

fn answered(what: &str, name: &str, answer: &ServiceResponse) -> StorageError {
    StorageError::Failed(format!(
        "{what} of {name} answered {}: {}",
        answer.status,
        String::from_utf8_lossy(&answer.body)
    ))
}

#[async_trait]
impl Storage for TemplateStorage {
    async fn put(&self, name: &str, data: Bytes) -> Result<(), StorageError> {
        let mut vars = self.vars_with("name", self.shared.stored_name(name));
        let template = &self.shared.template;
        let body = if template.put.body.is_empty() {
            data
        } else {
            vars.push((
                "data".to_owned(),
                Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&data)),
            ));
            Bytes::from(subst(&template.put.body, &vars))
        };
        let answer = self.run(&template.put, &vars, Some(body)).await?;
        if !(200..300).contains(&answer.status) {
            return Err(answered("put", name, &answer));
        }
        Ok(())
    }

    async fn get(&self, name: &str) -> Result<Bytes, StorageError> {
        let vars = self.vars_with("name", self.shared.stored_name(name));
        let answer = self.run(&self.shared.template.get, &vars, None).await?;
        match answer.status {
            200..=299 => Ok(answer.body),
            404 => Err(StorageError::NotFound),
            _ => Err(answered("get", name, &answer)),
        }
    }

    async fn delete(&self, name: &str) -> Result<(), StorageError> {
        let vars = self.vars_with("name", self.shared.stored_name(name));
        let answer = self.run(&self.shared.template.delete, &vars, None).await?;
        if answer.status == 404 || (200..300).contains(&answer.status) {
            return Ok(());
        }
        Err(answered("delete", name, &answer))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Entry>, StorageError> {
        let flat = self.shared.stored_name(prefix);
        let vars = self.vars_with("prefix", flat.clone());
        let template = &self.shared.template;
        let answer = self.run(&template.list, &vars, None).await?;
        if answer.status == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&answer.status) {
            return Err(answered("list", prefix, &answer));
        }
        let text = String::from_utf8_lossy(&answer.body);
        let matches = template.names.find_all_submatch(&text);
        if !template.flatten {
            return Ok(matches
                .into_iter()
                .map(|groups| Entry::named(groups.into_iter().nth(1).unwrap_or_default()))
                .collect());
        }
        let want = format!("{flat}{FLAT_SEPARATOR}");
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for groups in matches {
            let name = groups.get(1).map(String::as_str).unwrap_or_default();
            let Some(rest) = name.strip_prefix(want.as_str()) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            let rest = rest.split(FLAT_SEPARATOR).next().unwrap_or_default();
            if seen.insert(rest.to_owned()) {
                entries.push(Entry::named(rest));
            }
        }
        Ok(entries)
    }
}

// ---- The transport ----------------------------------------------------------

/// Opens XDRIVE sessions: each stream is a session of its own.
#[derive(Clone)]
pub struct XdriveTransport {
    backend: Arc<Backend>,
    params: Params,
}

/// An HTTP storage: what Xray-core checks when it first builds one, kept
/// with its error, since Xray-core fails every dial with it rather than
/// the configuration.
enum Backend {
    Local(String),
    S3 {
        shared: Result<Arc<S3Shared>, String>,
        http: XdriveHttpConfig,
        built: OnceLock<Arc<HttpShared>>,
    },
    Template {
        /// Boxed: a template is far larger than the other variants.
        template: Result<Box<StorageTemplate>, String>,
        config: XdriveTemplate,
        http: XdriveHttpConfig,
        built: OnceLock<Arc<TemplateShared>>,
    },
    Drive {
        folder: String,
        secrets: Vec<Zeroizing<String>>,
        http: XdriveHttpConfig,
        built: OnceLock<Result<Arc<DriveShared>, String>>,
    },
}

impl fmt::Debug for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(folder) => f.debug_tuple("Local").field(folder).finish(),
            Self::S3 { http, .. } => f
                .debug_struct("S3")
                .field("http", http)
                .finish_non_exhaustive(),
            Self::Template { config, http, .. } => f
                .debug_struct("Template")
                .field("config", config)
                .field("http", http)
                .finish_non_exhaustive(),
            Self::Drive { folder, http, .. } => f
                .debug_struct("Drive")
                .field("folder", folder)
                .field("http", http)
                .finish_non_exhaustive(),
        }
    }
}

impl fmt::Debug for XdriveTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XdriveTransport")
            .field("backend", &self.backend)
            .field("params", &self.params)
            .finish()
    }
}

fn service_dialer(dialer: &TransportDialer, http: &XdriveHttpConfig) -> ServiceDialer {
    ServiceDialer {
        dialer: dialer.clone(),
        tls: http.tls.clone(),
        fronting: http.fronting.clone(),
        keep_alive: http.keep_alive,
        h3: http.h3.clone(),
    }
}

impl XdriveTransport {
    pub fn new(config: XdriveConfig) -> Self {
        let backend = match config.storage {
            XdriveStorageConfig::Local { folder } => Backend::Local(folder),
            XdriveStorageConfig::S3 { s3, http } => Backend::S3 {
                shared: S3Shared::new(&s3).map(Arc::new),
                http,
                built: OnceLock::new(),
            },
            XdriveStorageConfig::GoogleDrive {
                folder,
                secrets,
                http,
            } => Backend::Drive {
                folder,
                secrets,
                http,
                built: OnceLock::new(),
            },
            XdriveStorageConfig::Template { template, http } => Backend::Template {
                template: StorageTemplate::parse(&template.template).map(Box::new),
                config: template,
                http,
                built: OnceLock::new(),
            },
        };
        Self {
            params: Params::from_tuning(&config.tuning),
            backend: Arc::new(backend),
        }
    }

    /// Xray-core's `Dial`: announces a new session and returns it as a
    /// stream. The server address of the outbound plays no part: the storage
    /// is where both ends meet. `dialer` reaches an HTTP storage; the first
    /// dial's serves every later one, as Xray-core keeps the storage it
    /// first built.
    pub async fn open_stream(
        &self,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, TransportError> {
        let storage = open_storage(&self.backend, dialer).await?;
        let session = new_session_id();
        storage
            .put(
                &announce_name(&session, SystemTime::now()),
                Bytes::new(),
            )
            .await
            .map_err(|error| {
                TransportError::Xdrive(format!("failed to announce session {session} > {error}"))
            })?;
        Ok(Box::new(XdriveStream::new(
            storage,
            uplink_prefix(&session),
            downlink_prefix(&session),
            self.params,
        )))
    }
}

/// The storage of one session.
async fn open_storage(
    backend: &Backend,
    dialer: &TransportDialer,
) -> Result<Arc<dyn Storage>, TransportError> {
    match backend {
        Backend::Local(folder) => {
            let storage = LocalStorage::open(folder).await.map_err(storage_error)?;
            Ok(Arc::new(storage))
        }
        Backend::Drive {
            folder,
            secrets,
            http,
            built,
        } => {
            let shared = built
                .get_or_init(|| {
                    let connections = HttpShared::new(
                        service_dialer(dialer, http),
                        http.xmux,
                        MAX_INFLIGHT,
                    );
                    DriveShared::new(folder, secrets, Arc::new(connections)).map(Arc::new)
                })
                .as_ref()
                .map_err(|error| TransportError::Xdrive(error.clone()))?;
            let session = shared.http.session();
            Ok(Arc::new(DriveStorage::new(Arc::clone(shared), session)))
        }
        Backend::S3 {
            shared,
            http,
            built,
        } => {
            let shared = shared
                .as_ref()
                .map_err(|error| TransportError::Xdrive(error.clone()))?;
            let connections = built.get_or_init(|| {
                Arc::new(HttpShared::new(
                    service_dialer(dialer, http),
                    http.xmux,
                    MAX_INFLIGHT,
                ))
            });
            Ok(Arc::new(S3Storage::new(
                Arc::clone(shared),
                connections.session(),
            )))
        }
        Backend::Template {
            template,
            config,
            http,
            built,
        } => {
            let template = template
                .as_ref()
                .map_err(|error| TransportError::Xdrive(error.clone()))?;
            let shared = built.get_or_init(|| {
                let connections = HttpShared::new(
                    service_dialer(dialer, http),
                    http.xmux,
                    template.concurrency,
                );
                Arc::new(TemplateShared::new(
                    (**template).clone(),
                    config.folder.clone(),
                    config.secrets.clone(),
                    Arc::new(connections),
                ))
            });
            let session = shared.http.session();
            Ok(Arc::new(TemplateStorage::new(Arc::clone(shared), session)))
        }
    }
}

fn storage_error(error: StorageError) -> TransportError {
    TransportError::Xdrive(error.to_string())
}

/// Test scaffolding, not API: the far end of a session, the way Xray-core's
/// listener takes one, for tests that run both ends in one process.
#[doc(hidden)]
pub mod test_only {
    use super::*;

    /// `parseEntry`'s number of an entry name, when it has one.
    pub fn entry_seq(name: &str) -> Option<i64> {
        parse_entry(name).map(|(seq, _)| seq)
    }

    /// `objectName`.
    pub fn object_name(prefix: &str, seq: i64, suffix: &str) -> String {
        super::object_name(prefix, seq, suffix)
    }

    /// Takes the oldest announced session in `folder`, deletes its
    /// announcement and returns its server end, or `None` when nothing is
    /// announced.
    pub async fn accept_local(
        folder: &str,
        tuning: XdriveTuning,
    ) -> Result<Option<BoxedTransportStream>, TransportError> {
        let storage: Arc<dyn Storage> =
            Arc::new(LocalStorage::open(folder).await.map_err(storage_error)?);
        let listed = storage
            .list(SESSIONS_DIR)
            .await
            .map_err(storage_error)?;
        let Some(entry) = listed.into_iter().find(|entry| entry.name.contains('-')) else {
            return Ok(None);
        };
        let (_, session) = entry.name.split_once('-').expect("a dash");
        let session = session.to_owned();
        storage
            .delete(&format!("{}/{}", SESSIONS_DIR, entry.name))
            .await
            .map_err(storage_error)?;
        Ok(Some(Box::new(XdriveStream::new(
            storage,
            downlink_prefix(&session),
            uplink_prefix(&session),
            Params::from_tuning(&tuning),
        ))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn tuning_defaults_follow_xray() {
        let params = Params::from_tuning(&XdriveTuning::default());
        assert_eq!(params.segment_bytes, 512 * 1024);
        assert_eq!(params.flush_interval, Duration::from_millis(20));
        assert_eq!(params.min_poll_interval, Duration::from_millis(50));
        assert_eq!(params.max_poll_interval, Duration::from_millis(500));
        assert_eq!(params.eager_window, Duration::from_secs(2));
        assert_eq!(params.hole_timeout, Duration::from_secs(30));
        assert_eq!(params.session_ttl, Duration::from_secs(300));
        assert_eq!(params.concurrency, 8);
        // A max poll below the min poll is raised to the min poll.
        let params = Params::from_tuning(&XdriveTuning {
            poll_interval_ms: 400,
            max_poll_interval_ms: 100,
            ..XdriveTuning::default()
        });
        assert_eq!(params.max_poll_interval, Duration::from_millis(400));
        // Caps: 16 MiB segments, 256 in flight.
        let params = Params::from_tuning(&XdriveTuning {
            segment_bytes: u32::MAX,
            concurrency: 1000,
            ..XdriveTuning::default()
        });
        assert_eq!(params.segment_bytes, 16 * 1024 * 1024);
        assert_eq!(params.concurrency, 256);
    }

    #[test]
    fn names_round_trip() {
        let name = object_name("streams/abc/c2s", 7, SEG_SUFFIX);
        assert_eq!(name, "streams/abc/c2s/000000007.seg");
        assert_eq!(parse_entry("000000007.seg"), Some((7, EntryKind::Segment)));
        assert_eq!(parse_entry("000000007.end"), Some((7, EntryKind::End)));
        let announced = announce_name("abcdef0123456789abcdef0123456789", SystemTime::now());
        assert!(announced.starts_with("sessions/"));
        assert!(announced.contains('-'));
        assert_eq!(uplink_prefix("abc"), "streams/abc/c2s");
        assert_eq!(downlink_prefix("abc"), "streams/abc/s2c");
    }

    #[test]
    fn urls_read_as_go_reads_them() {
        let url = ServiceUrl::parse("https://bucket.s3.example/key%20one?x=1").unwrap();
        assert_eq!(
            url,
            ServiceUrl {
                secure: true,
                hostname: "bucket.s3.example".to_owned(),
                port: 443,
                authority: "bucket.s3.example".to_owned(),
                target: "/key%20one?x=1".to_owned(),
            }
        );
        let url = ServiceUrl::parse("http://[::1]:9000").unwrap();
        assert_eq!(
            (
                url.hostname.as_str(),
                url.port,
                url.authority.as_str(),
                url.target.as_str()
            ),
            ("::1", 9000, "[::1]:9000", "/")
        );
        assert!(matches!(
            ServiceUrl::parse("ftp://host/x"),
            Err(ServiceError::Request(_))
        ));
        assert!(ServiceUrl::parse("https:///x").is_err());
        assert!(ServiceUrl::parse("https://host:99999/").is_err());
        assert!(ServiceUrl::parse("https://host/%zz").is_err());
    }

    #[test]
    fn header_keys_canonicalize_as_go_does() {
        assert_eq!(canonical_header_key("content-type"), "Content-Type");
        assert_eq!(canonical_header_key("X-AMZ-DATE"), "X-Amz-Date");
        assert_eq!(canonical_header_key("dnt"), "Dnt");
        assert_eq!(canonical_header_key("bad key"), "bad key");
    }

    #[test]
    fn the_transport_asks_for_gzip_unless_the_request_says_otherwise() {
        let request = |headers: &[(&str, &str)], method: Method| ServiceRequest {
            method,
            url: ServiceUrl::parse("https://host/").unwrap(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            body: Bytes::new(),
            max_body: 1,
        };
        let gzip =
            |headers: &[(&str, &str)], method| Prepared::new(&request(headers, method)).gzip;
        assert!(gzip(&[], Method::GET));
        assert!(gzip(&[("accept-encoding", "")], Method::GET));
        assert!(!gzip(&[("Accept-Encoding", "br")], Method::GET));
        assert!(!gzip(&[("range", "bytes=0-1")], Method::GET));
        assert!(!gzip(&[], Method::HEAD));
        let put = request(&[("x-custom", "1")], Method::PUT);
        let prepared = Prepared::new(&put);
        assert_eq!(prepared.headers.get("X-Custom"), Some("1"));
    }

    fn s3_config(endpoint: &str, path_style: bool) -> XdriveS3 {
        XdriveS3 {
            endpoint: endpoint.to_owned(),
            region: String::new(),
            bucket: "my-bucket".to_owned(),
            path_style,
            remote_folder: "root/".to_owned(),
            access_key: Zeroizing::new("AKIDEXAMPLE".to_owned()),
            secret_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned()),
            session_token: None,
        }
    }

    #[test]
    fn s3_addressing_follows_xray() {
        let shared = S3Shared::new(&s3_config("https://s3.example/a%2Fb/c%20d", true)).unwrap();
        let url = shared.url("root/x y.seg", &[("prefix", "a b"), ("list-type", "2")]);
        assert_eq!(url.authority, "s3.example");
        assert_eq!(
            url.target,
            "/a%2Fb/c%20d/my-bucket/root/x%20y.seg?list-type=2&prefix=a%20b"
        );
        let shared = S3Shared::new(&s3_config("http://s3.example:9000", false)).unwrap();
        let url = shared.url("root/k", &[]);
        assert_eq!(
            (
                url.secure,
                url.hostname.as_str(),
                url.port,
                url.authority.as_str()
            ),
            (
                false,
                "my-bucket.s3.example",
                9000,
                "my-bucket.s3.example:9000"
            )
        );
        assert_eq!(url.target, "/root/k");
        assert_eq!(shared.region, "us-east-1");
        assert_eq!(shared.prefix, "root/");
    }

    #[test]
    fn s3_dates_and_backoff_follow_go() {
        let at = std::time::UNIX_EPOCH + Duration::from_secs(1_440_938_160);
        assert_eq!(
            amz_date(at),
            ("20150830T123600Z".to_owned(), "20150830".to_owned())
        );
        let now = std::time::UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(retry_after("3", now), Duration::from_secs(3));
        assert_eq!(retry_after("30", now), MAX_BACKOFF);
        assert_eq!(retry_after("0", now), Duration::ZERO);
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:49:42 GMT", now),
            Duration::from_secs(5)
        );
        assert_eq!(
            retry_after("Sunday, 06-Nov-94 08:49:41 GMT", now),
            Duration::from_secs(4)
        );
        assert_eq!(
            retry_after("Sun Nov  6 08:49:40 1994", now),
            Duration::from_secs(3)
        );
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:49:30 GMT", now),
            Duration::ZERO
        );
        assert_eq!(retry_after("soon", now), Duration::ZERO);
        for _ in 0..100 {
            let pause = jitter(Duration::from_millis(200));
            assert!(pause >= Duration::from_millis(100) && pause < Duration::from_millis(200));
        }
    }

    #[test]
    fn token_lifetimes_wrap_as_go_multiplies_them() {
        let now = Instant::now();
        let before = |seconds| now.checked_sub(Duration::from_secs(seconds)).unwrap_or(now);
        assert_eq!(token_expiry(now, 3540), now + Duration::from_secs(3540));
        assert_eq!(token_expiry(now, 0), now);
        assert_eq!(token_expiry(now, -5), before(5));
        // (2^63 - 61) x 10^9 is -61 x 10^9 in int64: a lifetime of 1e300,
        // saturated as arm64 converts it and less the minute's margin, ran
        // out a minute ago.
        assert_eq!(token_expiry(now, i64::MAX - 60), before(61));
        assert_eq!(token_expiry(now, i64::MAX), before(1));
        assert_eq!(token_expiry(now, i64::MIN), now);
        // 9223372037 seconds is past the int64 nanoseconds Go holds and
        // wraps to 292 years ago.
        assert!(token_expiry(now, 9_223_372_037) <= now);
    }

    #[test]
    fn json_paths_walk_objects_only() {
        let payload =
            br#"{"access_token":"tok","a":{"b":{"c":"deep"}},"n":3599.9,"arr":[1],"s":"7"}"#;
        assert_eq!(json_string(payload, "access_token"), "tok");
        assert_eq!(json_string(payload, "a.b.c"), "deep");
        assert_eq!(json_string(payload, "a.b"), "");
        assert_eq!(json_string(payload, "arr.0"), "");
        assert_eq!(json_string(payload, "missing"), "");
        assert_eq!(json_string(b"not json", "x"), "");
        assert_eq!(json_number(payload, "n"), 3599);
        assert_eq!(json_number(payload, "s"), 0);
        assert_eq!(json_number(br#"{"n":-2.7}"#, "n"), -2);
        assert_eq!(json_number(br#"{"n":1e300}"#, "n"), i64::MAX);
        assert_eq!(json_number(br#"{"n":-1e300}"#, "n"), i64::MIN);
    }

    #[test]
    fn templates_decode_and_substitute() {
        const DAV: &str = r#"{"flatten": true,
            "auth": {"type": "basic", "username": "{secret0}", "password": "{secret1}"},
            "put": {"method": "PUT", "url": "https://dav.example/{folder}/{name}"},
            "get": {"method": "GET", "url": "https://dav.example/{folder}/{name}"},
            "delete": {"method": "DELETE", "url": "https://dav.example/{folder}/{name}"},
            "list": {"method": "GET", "url": "https://dav.example/{folder}/{prefix}", "namesRegex": "([a-z0-9~]+)"}}"#;
        let template = StorageTemplate::parse(DAV).unwrap();
        assert!(template.flatten);
        assert_eq!(template.auth.kind, "basic");
        assert_eq!(template.put.method, "PUT");
        assert_eq!(template.list.names_regex, "([a-z0-9~]+)");
        let vars = vec![
            ("folder".to_owned(), Zeroizing::new("root".to_owned())),
            ("secret0".to_owned(), Zeroizing::new("user".to_owned())),
            ("name".to_owned(), Zeroizing::new("a~b.seg".to_owned())),
        ];
        assert_eq!(
            subst(&template.put.url, &vars),
            "https://dav.example/root/a~b.seg"
        );
        assert_eq!(flatten("streams/abc/c2s"), "streams~abc~c2s");
        assert!(StorageTemplate::parse("{}").is_err());
        assert!(StorageTemplate::parse(r#"{"put":{"url":"x"},"get":{"url":"x"},"delete":{"url":"x"},"list":{"url":"x"}}"#).is_err());
    }

    #[test]
    fn regex_names_follow_go() {
        let re = GoRegex::compile("([a-z]+)\\.seg").unwrap();
        assert_eq!(re.num_subexp(), 1);
        let found = re.find_all_submatch("abc.seg 12 def.seg");
        assert_eq!(
            found,
            vec![
                vec!["abc.seg".to_owned(), "abc".to_owned()],
                vec!["def.seg".to_owned(), "def".to_owned()],
            ]
        );
        assert!(GoRegex::compile("([a-z]").is_err());
    }

    #[tokio::test]
    async fn local_session_round_trips() {
        let dir = std::env::temp_dir().join(format!("xdrive-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let folder = dir.to_str().unwrap().to_owned();
        let transport = XdriveTransport::new(XdriveConfig {
            storage: XdriveStorageConfig::Local {
                folder: folder.clone(),
            },
            tuning: XdriveTuning::default(),
        });
        let dialer = TransportDialer::system();
        let mut client = transport.open_stream(&dialer).await.unwrap();
        let mut server = test_only::accept_local(&folder, XdriveTuning::default())
            .await
            .unwrap()
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut buf = Vec::new();
        server.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello");
        server.write_all(b"world").await.unwrap();
        server.shutdown().await.unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"world");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
