//! Host-fd TUN pump: moves packets between an OS file descriptor and a
//! [`TunEndpoint`].
//!
//! The app (`VpnService` on Android, `NEPacketTunnelProvider` on Apple)
//! owns the interface and hands the core a *borrowed* fd: the service keeps
//! owning and closing it. The pump therefore duplicates the fd with
//! `F_DUPFD_CLOEXEC` and registers the duplicate with Tokio's reactor; the
//! original is never closed by the core unless the close policy says
//! [`TunFdClosePolicy::Owned`].
//!
//! Packet formats: [`TunFdPacketFormat::RawIp`] is a bare IP packet (Android
//! TUN, Linux tun); [`TunFdPacketFormat::DarwinUtun`] prefixes a 4-byte
//! address-family header (Apple utun). Reconfiguring the same numeric fd
//! transfers format and close policy without closing it; replacing it with a
//! different fd closes the old fd when its previous policy was `Owned` —
//! that ownership bookkeeping lives in the FFI layer, this pump only ever
//! sees one config at a time.
//!
//! The pumps never give up on transient I/O errors: nobody supervises these
//! tasks, so a returned loop would leave the host reporting a connected but
//! dead tunnel. Only a dead descriptor (EBADF/ENXIO/ENOTCONN/EOF) stops a
//! loop, and the exit is recorded in the endpoint stats.

use std::sync::Arc;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use libc::c_int;

use crate::endpoint::{TunEndpoint, TunError};

const MAX_IP_PACKET_SIZE: usize = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunFdPacketFormat {
    RawIp,
    DarwinUtun,
}

impl TunFdPacketFormat {
    /// Parses the names the FFI, the CLI env vars and the app accept.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "raw-ip" | "raw_ip" | "raw" => Some(Self::RawIp),
            "darwin-utun" | "darwin_utun" | "utun" => Some(Self::DarwinUtun),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunFdClosePolicy {
    Borrowed,
    Owned,
}

impl TunFdClosePolicy {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "borrowed" => Some(Self::Borrowed),
            "owned" => Some(Self::Owned),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunFdConfig {
    fd: c_int,
    packet_format: TunFdPacketFormat,
    close_policy: TunFdClosePolicy,
}

impl TunFdConfig {
    pub fn new(
        fd: c_int,
        packet_format: TunFdPacketFormat,
        close_policy: TunFdClosePolicy,
    ) -> Self {
        Self {
            fd,
            packet_format,
            close_policy,
        }
    }

    pub fn fd(&self) -> c_int {
        self.fd
    }

    pub fn packet_format(&self) -> TunFdPacketFormat {
        self.packet_format
    }

    pub fn close_policy(&self) -> TunFdClosePolicy {
        self.close_policy
    }

    /// Closes the fd when the policy says the core owns it. A no-op for a
    /// borrowed fd: the host keeps owning and closing it.
    pub fn close_if_owned(&self) {
        if self.close_policy == TunFdClosePolicy::Owned && self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

/// The 4-byte address-family header a Darwin utun packet carries. The bytes
/// are `[0, 0, 0, family]` with `family` = `AF_INET` (2) or `AF_INET6`
/// (30), exactly as the old core wrote them; the read path strips the header
/// without interpreting it.
pub const DARWIN_UTUN_HEADER_LEN: usize = 4;

/// The address family a packet's IP version maps to, for the utun header.
pub fn packet_address_family(packet: &[u8]) -> Option<c_int> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Some(libc::AF_INET),
        Some(6) => Some(libc::AF_INET6),
        _ => None,
    }
}

/// Encodes one packet for the fd: a bare IP packet for `RawIp`, the 4-byte
/// family header plus the packet for `DarwinUtun`. A non-IP packet is
/// rejected — a raw-IP device refuses it with `EINVAL`, which says nothing
/// about the descriptor.
pub fn encode_packet(
    packet_format: TunFdPacketFormat,
    packet: &[u8],
) -> std::io::Result<EncodedPacket<'_>> {
    EncodedPacket::new(packet_format, packet)
}

/// One packet ready to write to the fd.
pub enum EncodedPacket<'a> {
    RawIp(&'a [u8]),
    DarwinUtun { header: [u8; 4], payload: &'a [u8] },
}

impl<'a> EncodedPacket<'a> {
    pub fn new(packet_format: TunFdPacketFormat, packet: &'a [u8]) -> std::io::Result<Self> {
        // Checked for both formats: a raw-IP device refuses anything else
        // with `EINVAL`, which says nothing about the descriptor.
        let family = packet_address_family(packet).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "tun packet is not IPv4 or IPv6",
            )
        })?;
        match packet_format {
            TunFdPacketFormat::RawIp => Ok(Self::RawIp(packet)),
            TunFdPacketFormat::DarwinUtun => Ok(Self::DarwinUtun {
                header: [0, 0, 0, family as u8],
                payload: packet,
            }),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Self::RawIp(packet) => packet.len(),
            Self::DarwinUtun { payload, .. } => DARWIN_UTUN_HEADER_LEN + payload.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn header(&self) -> Option<[u8; 4]> {
        match self {
            Self::RawIp(_) => None,
            Self::DarwinUtun { header, .. } => Some(*header),
        }
    }

    pub fn payload(&self) -> &'a [u8] {
        match self {
            Self::RawIp(packet) => packet,
            Self::DarwinUtun { payload, .. } => payload,
        }
    }
}

#[cfg(unix)]
mod platform {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::{Buf, BufMut, Bytes, BytesMut};
    use tokio::io::unix::AsyncFd;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    use super::{EncodedPacket, TunFdConfig, MAX_IP_PACKET_SIZE};
    use crate::endpoint::{TunEndpoint, TunError};
    use crate::fd::{TunFdClosePolicy, TunFdPacketFormat, DARWIN_UTUN_HEADER_LEN};

    const TUN_FD_WRITE_BATCH_MAX_PACKETS: usize = 128;
    /// Smallest read arena. One allocation serves roughly 40 MTU-sized
    /// packets, and never exceeds the single maximum-size packet buffer the
    /// per-packet path used to allocate, which bounds what one long-lived
    /// packet can pin. A larger MTU raises it to hold one whole read.
    const TUN_FD_READ_ARENA_MIN: usize = 64 * 1024;

    pub struct TunFdRuntime {
        shutdown: watch::Sender<bool>,
        read_task: JoinHandle<()>,
        write_task: JoinHandle<()>,
    }

    impl TunFdRuntime {
        pub fn start(config: TunFdConfig, tun: Arc<TunEndpoint>) -> io::Result<Self> {
            if let Err(err) = set_nonblocking(config.fd) {
                config.close_if_owned();
                return Err(err);
            }
            let packet_format = config.packet_format;
            let inner = TunFd::new(config)?;
            // SAFETY: TunFd owns a private duplicate. Its AsRawFd always returns
            // that descriptor, which stays open until AsyncFd drops the owner.
            let fd = Arc::new(unsafe { AsyncFd::register(inner) }?);
            let (shutdown, shutdown_rx) = watch::channel(false);
            let read_task = tokio::spawn(read_loop(
                Arc::clone(&fd),
                Arc::clone(&tun),
                shutdown_rx.clone(),
                packet_format,
            ));
            let write_task = tokio::spawn(write_loop(fd, tun, shutdown_rx, packet_format));

            Ok(Self {
                shutdown,
                read_task,
                write_task,
            })
        }

        pub async fn stop(self) {
            let _ = self.shutdown.send(true);
            self.read_task.abort();
            self.write_task.abort();
            let _ = self.read_task.await;
            let _ = self.write_task.await;
        }
    }

    struct TunFd {
        fd: OwnedFd,
        config: TunFdConfig,
    }

    impl TunFd {
        fn new(config: TunFdConfig) -> io::Result<Self> {
            // A raw descriptor supplied by a host cannot guarantee AsyncFd's
            // lifetime. Duplicate it atomically with CLOEXEC so the registration
            // has its own owner even when the original is borrowed.
            let fd = unsafe { libc::fcntl(config.fd, libc::F_DUPFD_CLOEXEC, 0) };
            if fd < 0 {
                let error = io::Error::last_os_error();
                config.close_if_owned();
                return Err(error);
            }
            // SAFETY: fcntl returned a new open descriptor that we alone own.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            Ok(Self { fd, config })
        }
    }

    impl AsRawFd for TunFd {
        fn as_raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }
    }

    impl Drop for TunFd {
        fn drop(&mut self) {
            self.config.close_if_owned();
        }
    }

    /// Transient fd failures start with a short retry delay so brief network
    /// transitions recover quickly, then back off to a bounded one-second poll.
    /// The pump must not give up on them: nobody supervises these tasks, so a
    /// returned loop would leave the host reporting a connected but dead tunnel.
    const TUN_FD_IO_RETRY_INITIAL_BACKOFF: Duration = Duration::from_millis(10);
    const TUN_FD_IO_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(1);
    const TUN_FD_IO_RETRY_MAX_SHIFT: u32 = 7;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TunFdIoDisposition {
        /// The syscall was interrupted and should be reissued at once. Not a
        /// failure: it neither backs off nor advances the retry state.
        RetryImmediately,
        /// The payload cannot be encoded and never will be. Dropping it is the
        /// only progress available, and it says nothing about the descriptor.
        DropPacket,
        Retry,
        Fatal,
    }

    /// Classifies a pump I/O error. Everything is retryable except conditions
    /// that mean the descriptor itself is gone, because a tunnel that stops
    /// moving packets is far worse than one that retries a doomed read.
    fn io_disposition(error: &io::Error) -> TunFdIoDisposition {
        if error.kind() == io::ErrorKind::Interrupted {
            return TunFdIoDisposition::RetryImmediately;
        }
        if error.kind() == io::ErrorKind::InvalidData {
            return TunFdIoDisposition::DropPacket;
        }
        if error.kind() == io::ErrorKind::UnexpectedEof {
            return TunFdIoDisposition::Fatal;
        }
        match error.raw_os_error() {
            Some(libc::EBADF) | Some(libc::ENXIO) | Some(libc::ENOTCONN) => {
                TunFdIoDisposition::Fatal
            }
            _ => TunFdIoDisposition::Retry,
        }
    }

    /// Classifies a failed write of one packet. `EINVAL` and `EMSGSIZE` are
    /// the kernel refusing that packet, not the descriptor: it would refuse
    /// it again, and the packets queued behind it would wait for ever.
    fn write_io_disposition(error: &io::Error) -> TunFdIoDisposition {
        match error.raw_os_error() {
            Some(libc::EINVAL) | Some(libc::EMSGSIZE) => TunFdIoDisposition::DropPacket,
            _ => io_disposition(error),
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TunFdLoopAction {
        Continue,
        BackOff,
        Stop,
    }

    #[derive(Debug)]
    struct PacketBatchWriteError {
        error: io::Error,
        written_packets: usize,
    }

    impl PacketBatchWriteError {
        fn new(written_packets: usize, error: io::Error) -> Self {
            Self {
                error,
                written_packets,
            }
        }
    }

    trait PacketBatchWriter {
        async fn write_batch(
            &mut self,
            packet_format: TunFdPacketFormat,
            packets: &[Bytes],
        ) -> Result<(), PacketBatchWriteError>;
    }

    struct AsyncFdPacketBatchWriter<'a> {
        fd: &'a AsyncFd<TunFd>,
    }

    impl PacketBatchWriter for AsyncFdPacketBatchWriter<'_> {
        async fn write_batch(
            &mut self,
            packet_format: TunFdPacketFormat,
            packets: &[Bytes],
        ) -> Result<(), PacketBatchWriteError> {
            write_packet_batch(self.fd, packet_format, packets).await
        }
    }

    /// Advances the consecutive-failure state for one I/O outcome and reports
    /// what the pump should do next. Only `Retry` advances the backoff: an
    /// interrupt is not a failure, and an unencodable packet says nothing about
    /// the fd. Transient failures never stop an unsupervised pump.
    fn advance_failure_state(
        disposition: TunFdIoDisposition,
        consecutive_errors: &mut u32,
    ) -> TunFdLoopAction {
        match disposition {
            TunFdIoDisposition::RetryImmediately | TunFdIoDisposition::DropPacket => {
                TunFdLoopAction::Continue
            }
            TunFdIoDisposition::Fatal => TunFdLoopAction::Stop,
            TunFdIoDisposition::Retry => {
                *consecutive_errors = (*consecutive_errors).saturating_add(1);
                TunFdLoopAction::BackOff
            }
        }
    }

    fn retry_backoff(consecutive_errors: u32) -> Duration {
        let shift = consecutive_errors
            .saturating_sub(1)
            .min(TUN_FD_IO_RETRY_MAX_SHIFT);
        TUN_FD_IO_RETRY_INITIAL_BACKOFF
            .saturating_mul(1_u32 << shift)
            .min(TUN_FD_IO_RETRY_MAX_BACKOFF)
    }

    /// Classifies one pump I/O failure, records it, and advances its backoff
    /// state. Only a `Retry` reflects on the descriptor, so it is the only
    /// disposition the stats see: an interrupt is not a failure and an
    /// unencodable packet is a data defect. The exit counters stay with the
    /// loops, which are the only ones that know which direction gave up.
    fn observe_io_failure(
        tun: &TunEndpoint,
        disposition: TunFdIoDisposition,
        consecutive_errors: &mut u32,
    ) -> TunFdLoopAction {
        if disposition == TunFdIoDisposition::Retry {
            tun.record_tun_fd_transient_io_error();
        }
        advance_failure_state(disposition, consecutive_errors)
    }

    async fn read_loop(
        fd: Arc<AsyncFd<TunFd>>,
        tun: Arc<TunEndpoint>,
        mut shutdown: watch::Receiver<bool>,
        packet_format: TunFdPacketFormat,
    ) {
        let mut reader = PacketReader::new(packet_format, tun.mtu());
        let mut consecutive_errors: u32 = 0;

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                packet = reader.read_packet(&fd) => {
                    match packet {
                        Ok(Some(packet)) => {
                            consecutive_errors = 0;
                            match tun.push_inbound(packet).await {
                                Ok(())
                                | Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {}
                                Err(TunError::QueueClosed) => break,
                            }
                        }
                        Ok(None) => {
                            consecutive_errors = 0;
                        }
                        Err(err) => {
                            let disposition = io_disposition(&err);
                            match observe_io_failure(&tun, disposition, &mut consecutive_errors) {
                                TunFdLoopAction::Continue => {}
                                TunFdLoopAction::BackOff => {
                                    tokio::time::sleep(retry_backoff(consecutive_errors)).await;
                                }
                                TunFdLoopAction::Stop => {
                                    tun.record_tun_fd_read_loop_exit();
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn write_loop(
        fd: Arc<AsyncFd<TunFd>>,
        tun: Arc<TunEndpoint>,
        mut shutdown: watch::Receiver<bool>,
        packet_format: TunFdPacketFormat,
    ) {
        let mut batch = Vec::with_capacity(TUN_FD_WRITE_BATCH_MAX_PACKETS);
        let mut next_packet = 0;
        let mut written_packets_in_batch = 0;
        let mut consecutive_errors: u32 = 0;
        let mut writer = AsyncFdPacketBatchWriter { fd: fd.as_ref() };

        loop {
            if next_packet < batch.len() {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    action = write_pending_packet_batch(
                        &mut writer,
                        &tun,
                        packet_format,
                        &batch,
                        &mut next_packet,
                        &mut written_packets_in_batch,
                        &mut consecutive_errors,
                    ) => {
                        match action {
                            TunFdLoopAction::Continue => {}
                            TunFdLoopAction::BackOff => {
                                tokio::time::sleep(retry_backoff(consecutive_errors)).await;
                            }
                            TunFdLoopAction::Stop => {
                                tun.record_tun_fd_write_loop_exit();
                                break;
                            }
                        }
                    }
                }
                continue;
            }

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                result = tun.poll_outbound_batch_into(
                    TUN_FD_WRITE_BATCH_MAX_PACKETS,
                    &mut batch,
                ) => {
                    match result {
                        Ok(()) => {
                            next_packet = 0;
                            written_packets_in_batch = 0;
                        }
                        Err(TunError::QueueClosed) => break,
                        Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {}
                    }
                }
            }
        }
    }

    /// Attempts the currently unwritten slice of one dequeued batch. Progress
    /// is committed to `next_packet` before an error is classified, so the
    /// following loop iteration retries only the unwritten tail and never polls
    /// a new batch over it.
    async fn write_pending_packet_batch<W: PacketBatchWriter>(
        writer: &mut W,
        tun: &TunEndpoint,
        packet_format: TunFdPacketFormat,
        batch: &[Bytes],
        next_packet: &mut usize,
        written_packets_in_batch: &mut usize,
        consecutive_errors: &mut u32,
    ) -> TunFdLoopAction {
        let pending_packets = &batch[*next_packet..];
        match writer.write_batch(packet_format, pending_packets).await {
            Ok(()) => {
                *written_packets_in_batch += pending_packets.len();
                *next_packet = batch.len();
                finish_tun_fd_write_batch(tun, written_packets_in_batch);
                *consecutive_errors = 0;
                TunFdLoopAction::Continue
            }
            Err(PacketBatchWriteError {
                error,
                written_packets,
            }) => {
                let written_packets = written_packets.min(pending_packets.len());
                if written_packets > 0 {
                    *written_packets_in_batch += written_packets;
                    *next_packet += written_packets;
                    *consecutive_errors = 0;
                }

                if *next_packet == batch.len() {
                    finish_tun_fd_write_batch(tun, written_packets_in_batch);
                    return TunFdLoopAction::Continue;
                }

                let disposition = write_io_disposition(&error);
                let action = observe_io_failure(tun, disposition, consecutive_errors);
                if disposition == TunFdIoDisposition::DropPacket {
                    tun.record_tun_fd_outbound_drops(1);
                    *next_packet += 1;
                    if *next_packet == batch.len() {
                        finish_tun_fd_write_batch(tun, written_packets_in_batch);
                    }
                } else if action == TunFdLoopAction::Stop {
                    tun.record_tun_fd_outbound_drops(batch.len() - *next_packet);
                    *next_packet = batch.len();
                    finish_tun_fd_write_batch(tun, written_packets_in_batch);
                }
                action
            }
        }
    }

    fn finish_tun_fd_write_batch(tun: &TunEndpoint, written_packets_in_batch: &mut usize) {
        if *written_packets_in_batch > 0 {
            tun.record_tun_fd_write_batch(*written_packets_in_batch);
            *written_packets_in_batch = 0;
        }
    }

    /// Carves inbound packets out of a shared arena so a packet reaches the
    /// queue without a per-packet allocation and without a copy: the read
    /// lands directly in the arena's spare capacity and the packet is split
    /// off it, sharing the allocation with its neighbours.
    struct PacketReader {
        arena: BytesMut,
        /// Bytes offered to one `read`: one MTU-sized packet plus the format
        /// header, plus one byte. That extra byte is what makes an oversized
        /// packet observable — it comes back one byte over the MTU and
        /// `push_inbound` rejects it, exactly as it did when the whole
        /// oversized packet was read and rejected.
        single_read: usize,
        arena_len: usize,
        header_len: usize,
    }

    impl PacketReader {
        fn new(packet_format: TunFdPacketFormat, mtu: usize) -> Self {
            let header_len = match packet_format {
                TunFdPacketFormat::RawIp => 0,
                TunFdPacketFormat::DarwinUtun => DARWIN_UTUN_HEADER_LEN,
            };
            let single_read = mtu
                .min(MAX_IP_PACKET_SIZE)
                .saturating_add(header_len)
                .saturating_add(1);
            let arena_len = single_read.max(TUN_FD_READ_ARENA_MIN);
            Self {
                arena: BytesMut::with_capacity(arena_len),
                single_read,
                arena_len,
                header_len,
            }
        }

        /// Reads one packet, returning `None` for a read that carries no
        /// payload once the format header is stripped.
        async fn read_packet(&mut self, fd: &AsyncFd<TunFd>) -> io::Result<Option<Bytes>> {
            loop {
                // A packet is split off whole, so the arena is always empty
                // here and its capacity is what is left of the allocation.
                // The exhausted arena is released rather than recycled: the
                // packets carved from it keep it alive until the stack has
                // consumed them, so it is never exclusively owned at this
                // point and `try_reclaim` would always fail.
                if self.arena.capacity() < self.single_read {
                    self.arena = BytesMut::with_capacity(self.arena_len);
                }

                let mut guard = fd.readable().await?;
                let spare = self.arena.spare_capacity_mut();
                let result = guard.try_io(|inner| {
                    // SAFETY: the arena reserved at least `self.single_read`
                    // spare bytes above, and nothing else references them
                    // until they are split off.
                    let read = unsafe {
                        libc::read(
                            inner.get_ref().as_raw_fd(),
                            spare.as_mut_ptr().cast(),
                            self.single_read,
                        )
                    };
                    if read < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(read as usize)
                    }
                });

                match result {
                    Ok(Ok(0)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "tun fd reached EOF",
                        ))
                    }
                    Ok(Ok(len)) => return Ok(self.split_packet(len)),
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Ok(Err(err)) => return Err(err),
                    Err(_) => continue,
                }
            }
        }

        /// Splits the `len` bytes just read off the arena and strips the
        /// format header.
        fn split_packet(&mut self, len: usize) -> Option<Bytes> {
            // SAFETY: `read` reported `len` bytes written into the spare
            // capacity, so they are initialized.
            unsafe { self.arena.advance_mut(len) };
            let mut packet = self.arena.split_to(len);
            if packet.len() <= self.header_len {
                return None;
            }
            packet.advance(self.header_len);
            Some(packet.freeze())
        }
    }

    async fn write_packet_batch(
        fd: &AsyncFd<TunFd>,
        packet_format: TunFdPacketFormat,
        packets: &[Bytes],
    ) -> Result<(), PacketBatchWriteError> {
        let mut packet_index = 0;

        while packet_index < packets.len() {
            let mut guard = fd
                .writable()
                .await
                .map_err(|error| PacketBatchWriteError::new(packet_index, error))?;

            loop {
                let packet = EncodedPacket::new(packet_format, packets[packet_index].as_ref())
                    .map_err(|error| PacketBatchWriteError::new(packet_index, error))?;

                let result = guard.try_io(|inner| {
                    let written = packet.write_to_fd(inner.get_ref().as_raw_fd());
                    if written < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if written as usize != packet.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!(
                                "short tun fd write: wrote {written} of {} bytes",
                                packet.len()
                            ),
                        ));
                    }
                    Ok(())
                });

                match result {
                    Ok(Ok(())) => {
                        packet_index += 1;
                        if packet_index == packets.len() {
                            return Ok(());
                        }
                    }
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Ok(Err(err)) => {
                        return Err(PacketBatchWriteError::new(packet_index, err));
                    }
                    Err(_) => break,
                }
            }
        }

        Ok(())
    }

    fn set_nonblocking(fd: RawFd) -> io::Result<()> {
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tun fd must be non-negative",
            ));
        }

        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }

        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }
}

#[cfg(unix)]
pub use platform::TunFdRuntime;

#[cfg(not(unix))]
mod non_unix {
    use std::io;
    use std::sync::Arc;

    use super::TunFdConfig;
    use crate::endpoint::TunEndpoint;

    /// No host fd exists on non-unix targets; the CLI and the FFI report
    /// `Unsupported` instead of silently running without a tunnel.
    pub struct TunFdRuntime;

    impl TunFdRuntime {
        pub fn start(_config: TunFdConfig, _tun: Arc<TunEndpoint>) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tun fd pump is only available on unix",
            ))
        }

        pub async fn stop(self) {}
    }
}

#[cfg(not(unix))]
pub use non_unix::TunFdRuntime;

impl EncodedPacket<'_> {
    fn write_to_fd(&self, fd: c_int) -> libc::ssize_t {
        match self {
            Self::RawIp(packet) => unsafe {
                libc::write(fd, packet.as_ptr().cast(), packet.len())
            },
            Self::DarwinUtun { header, payload } => {
                let iov = [
                    libc::iovec {
                        iov_base: header.as_ptr().cast_mut().cast(),
                        iov_len: header.len(),
                    },
                    libc::iovec {
                        iov_base: payload.as_ptr().cast_mut().cast(),
                        iov_len: payload.len(),
                    },
                ];
                unsafe { libc::writev(fd, iov.as_ptr(), iov.len() as c_int) }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_ip_encoding_is_identity() {
        let packet = [0x45, 0, 0, 20];
        let encoded = encode_packet(TunFdPacketFormat::RawIp, &packet).unwrap();
        assert!(encoded.header().is_none());
        assert_eq!(encoded.payload(), &packet);
        assert_eq!(encoded.len(), 4);
    }

    #[test]
    fn darwin_utun_encoding_prefixes_family() {
        let v4 = [0x45, 0, 0, 20];
        let encoded = encode_packet(TunFdPacketFormat::DarwinUtun, &v4).unwrap();
        assert_eq!(encoded.header(), Some([0, 0, 0, libc::AF_INET as u8]));
        assert_eq!(encoded.len(), 8);
        let v6 = [0x60, 0, 0, 0];
        let encoded = encode_packet(TunFdPacketFormat::DarwinUtun, &v6).unwrap();
        assert_eq!(encoded.header(), Some([0, 0, 0, libc::AF_INET6 as u8]));
    }

    #[test]
    fn non_ip_packets_are_rejected() {
        assert!(encode_packet(TunFdPacketFormat::RawIp, &[0x00]).is_err());
        assert!(encode_packet(TunFdPacketFormat::DarwinUtun, &[]).is_err());
    }

    #[test]
    fn fd_format_and_policy_names_parse() {
        assert_eq!(
            TunFdPacketFormat::parse("darwin-utun"),
            Some(TunFdPacketFormat::DarwinUtun)
        );
        assert_eq!(TunFdPacketFormat::parse("nope"), None);
        assert_eq!(
            TunFdClosePolicy::parse("owned"),
            Some(TunFdClosePolicy::Owned)
        );
        assert_eq!(TunFdClosePolicy::parse("nope"), None);
    }
}
