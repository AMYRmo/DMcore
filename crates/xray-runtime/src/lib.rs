//! Runtime glue for DMcore: the Tokio runtime the FFI crate owns, the
//! lifecycle helpers it calls, and isolated system-DNS lookups.
//!
//! The FFI crate builds exactly one runtime, named `xray-ffi`, and hands it
//! to every async component. Two rules hold everywhere in this crate:
//!
//! * The runtime is built once and dropped through [`RuntimeGuard`], which
//!   cancels the tasks it spawned before the runtime goes away, so dropping
//!   the runtime never waits on a stuck task.
//! * System-DNS lookups never run on the FFI runtime. [`SystemDns`] owns a
//!   dedicated OS thread with its own current-thread runtime, so a slow or
//!   hung resolver can never block `xray_core_free` (or any other FFI call
//!   that waits on the runtime to drain).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle as TokioJoinHandle;

/// The Tokio runtime the FFI crate owns. One multi-thread runtime, named
/// `xray-ffi` so it shows up under that name in thread dumps and profilers.
pub fn build_ffi_runtime() -> std::io::Result<Runtime> {
    Builder::new_multi_thread()
        .thread_name("xray-ffi")
        .enable_all()
        .build()
}

/// A [`watch::Receiver`] that reports whether the owner is shutting down.
///
/// This is the runtime crate's shutdown signal: the core hands out a
/// `Shutdown` to every long-lived task, and every task stops cleanly when
/// it is signalled instead of being abandoned when its handle is dropped.
/// The same struct owns both ends, so a single `Shutdown::new()` is all a
/// caller needs: keep it, hand out receivers with [`Shutdown::subscribe`],
/// and call [`Shutdown::signal`] to stop everything.
#[derive(Debug)]
pub struct Shutdown {
    sender: watch::Sender<bool>,
    receiver: watch::Receiver<bool>,
}

impl Shutdown {
    /// Creates a new, unsignalled shutdown.
    pub fn new() -> Self {
        let (sender, receiver) = watch::channel(false);
        Self { sender, receiver }
    }

    /// Signals shutdown to every receiver derived from this `Shutdown`.
    /// Idempotent: calling it twice is a no-op.
    pub fn signal(&self) {
        let _ = self.sender.send(true);
    }

    /// Returns `true` once [`Shutdown::signal`] has been called.
    pub fn is_shutdown(&self) -> bool {
        *self.receiver.borrow()
    }

    /// Waits until [`Shutdown::signal`] has been called.
    pub async fn wait(&mut self) {
        if *self.receiver.borrow() {
            return;
        }
        let _ = self.receiver.changed().await;
    }

    /// A receiver that reports shutdown, for `select!` arms that wait on
    /// shutdown alongside other futures.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.receiver.clone()
    }

    /// Alias for [`Shutdown::subscribe`].
    pub fn receiver(&self) -> watch::Receiver<bool> {
        self.subscribe()
    }
}

impl Clone for Shutdown {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            receiver: self.receiver.clone(),
        }
    }
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

/// Owns a Tokio runtime plus the tasks spawned on it, so the FFI crate can
/// tear the whole runtime down in one place.
///
/// Dropping a `RuntimeGuard` cancels every task it spawned (each task
/// receives a `Shutdown` first and gets a bounded grace period to exit,
/// then is aborted), then drops the runtime. Nothing the guard spawned can
/// keep the process alive or block `xray_core_free` waiting for a stuck
/// task.
pub struct RuntimeGuard {
    runtime: Option<Runtime>,
    shutdown: Shutdown,
    tasks: Mutex<Vec<TokioJoinHandle<()>>>,
    closed: AtomicBool,
}

impl RuntimeGuard {
    /// Builds the FFI runtime and takes ownership of it.
    pub fn new() -> std::io::Result<Self> {
        let runtime = build_ffi_runtime()?;
        Ok(Self {
            runtime: Some(runtime),
            shutdown: Shutdown::new(),
            tasks: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
        })
    }

    /// The runtime's handle, for spawning and for `block_on`.
    pub fn handle(&self) -> Handle {
        self.runtime
            .as_ref()
            .expect("RuntimeGuard handle called after close")
            .handle()
            .clone()
    }

    /// A `Shutdown` that fires when this guard closes.
    pub fn shutdown(&self) -> Shutdown {
        self.shutdown.clone()
    }

    /// Spawns `future` on the runtime and tracks it for shutdown. The task
    /// receives a `Shutdown` that fires when this guard closes; the future
    /// is expected to select on it and exit promptly.
    pub fn spawn<F>(&self, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut shutdown = self.shutdown();
        let handle = self.handle().spawn(async move {
            tokio::select! {
                () = future => {}
                () = shutdown.wait() => {}
            }
        });
        self.tasks.lock().expect("RuntimeGuard tasks poisoned").push(handle);
    }

    /// Signals shutdown, waits briefly for the spawned tasks to exit, aborts
    /// any that do not, and drops the runtime. Idempotent.
    pub fn close(&mut self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shutdown.signal();
        if let Some(runtime) = self.runtime.take() {
            let mut tasks =
                std::mem::take(&mut *self.tasks.lock().expect("RuntimeGuard tasks poisoned"));
            runtime.block_on(async move {
                // Bounded grace: tasks that respect `Shutdown` exit here;
                // anything still running after it is aborted, never waited on.
                let deadline = tokio::time::sleep(std::time::Duration::from_secs(2));
                tokio::pin!(deadline);
                let all_done = async {
                    for task in tasks.iter_mut() {
                        if task.is_finished() {
                            continue;
                        }
                        let _ = task.await;
                    }
                };
                tokio::select! {
                    () = all_done => {}
                    () = &mut deadline => {}
                }
                for task in tasks {
                    task.abort();
                }
            });
            drop(runtime);
        }
    }
}

impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        self.close();
    }
}

/// A hostname resolution that never touches the FFI runtime.
///
/// `SystemDns` owns a dedicated OS thread running its own current-thread
/// Tokio runtime. Every lookup runs on that thread, at most
/// [`SystemDns::MAX_CONCURRENT`] at once, so a slow or hung system resolver
/// (a broken DNS server, a captive portal, a VPN that never answers) can
/// never block `xray_core_free` or any other FFI call that waits on the
/// runtime to drain. Dropping a `SystemDns` never joins the thread — the
/// thread is detached and exits on its own when its runtime is dropped.
pub struct SystemDns {
    handle: Handle,
    semaphore: Arc<Semaphore>,
    // The resolver thread is intentionally detached for the process
    // lifetime; this handle only keeps the thread object alive and is
    // never joined on drop, by design (see the type docs).
    _thread: Option<JoinHandle<()>>,
}

impl SystemDns {
    /// Maximum concurrent system-DNS lookups. Bounded so a flood of lookups
    /// cannot starve the resolver thread itself.
    pub const MAX_CONCURRENT: usize = 64;

    /// Starts the dedicated resolver thread and its runtime.
    pub fn new() -> std::io::Result<Self> {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Handle>(1);
        let thread = thread::Builder::new()
            .name("xray-system-dns".to_owned())
            .spawn(move || {
                let runtime = match Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime,
                    Err(_) => return,
                };
                let handle = runtime.handle().clone();
                if sender.send(handle).is_err() {
                    return;
                }
                // The runtime lives for the life of this thread, and the
                // thread lives for the life of the process: it is detached
                // on purpose, so dropping a `SystemDns` can never block on
                // a resolver that is mid-lookup.
                runtime.block_on(async {
                    std::future::pending::<()>().await;
                });
            })
            .map_err(|err| std::io::Error::new(err.kind(), err))?;
        let handle = receiver
            .recv()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "system DNS thread exited during startup"))?;
        Ok(Self {
            handle,
            semaphore: Arc::new(Semaphore::new(Self::MAX_CONCURRENT)),
            _thread: Some(thread),
        })
    }

    /// Resolves `host` to socket addresses on the dedicated thread, bounded
    /// by the concurrency semaphore. Returns an empty vec if the host does
    /// not resolve.
    pub async fn lookup(&self, host: &str, port: u16) -> Vec<SocketAddr> {
        let Ok(_permit) = self.semaphore.clone().acquire_owned().await else {
            return Vec::new();
        };
        let host = host.to_owned();
        let join = self.handle.spawn(async move {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(|addrs| addrs.collect::<Vec<SocketAddr>>())
                .unwrap_or_default()
        });
        join.await.unwrap_or_default()
    }

    /// Number of lookups currently in flight (for diagnostics).
    pub fn in_flight(&self) -> usize {
        Self::MAX_CONCURRENT - self.semaphore.available_permits()
    }
}

impl Default for SystemDns {
    fn default() -> Self {
        Self::new().expect("system DNS thread must start")
    }
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
