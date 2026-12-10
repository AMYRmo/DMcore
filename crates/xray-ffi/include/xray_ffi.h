#ifndef XRAY_FFI_H
#define XRAY_FFI_H

#include <stddef.h>
#include <stdint.h>

/* ABI version. Compile-time check: reject any other major before
 * interpreting the minor. Within major 1 a newer minor only adds symbols,
 * capability bits, enum values, or size-negotiated struct tails. The
 * runtime getters xray_ffi_version_major() / xray_ffi_version_minor()
 * report the same values. */
#define XRAY_FFI_ABI_MAJOR 1
#define XRAY_FFI_ABI_MINOR 19

#ifdef __cplusplus
extern "C" {
#endif

typedef enum XrayStatus {
  XRAY_STATUS_OK = 0,
  XRAY_STATUS_NULL_ARGUMENT = 1,
  XRAY_STATUS_INVALID_UTF8 = 2,
  XRAY_STATUS_CONFIG_ERROR = 3,
  XRAY_STATUS_CORE_NOT_LOADED = 4,
  XRAY_STATUS_RUNTIME_ERROR = 5,
  XRAY_STATUS_NO_PACKET = 6,
  XRAY_STATUS_BUFFER_TOO_SMALL = 7,
  XRAY_STATUS_TUN_ERROR = 8,
  XRAY_STATUS_INVALID_ARGUMENT = 9,
  XRAY_STATUS_PANIC = 255
} XrayStatus;

typedef struct XrayTunStats {
  /* Set to the writable allocation size before calling xray_tun_stats. ABI
   * major 1 accepts the original prefix through
   * tun_fd_write_batch_max_packets and never writes more than this size. */
  size_t struct_size;
  uint64_t inbound_packets;
  uint64_t outbound_packets;
  uint64_t dropped_packets;
  uint64_t inbound_dropped_packets;
  uint64_t outbound_dropped_packets;
  uint64_t tcp_stack_to_remote_bytes;
  uint64_t tcp_remote_written_bytes;
  uint64_t tcp_remote_read_bytes;
  uint64_t tcp_backpressure_events;
  uint64_t tcp_stack_to_remote_backpressure_events;
  uint64_t tcp_remote_to_stack_backpressure_events;
  uint64_t tcp_remote_write_batches;
  uint64_t tcp_remote_write_batch_messages;
  uint64_t tcp_remote_write_batch_max_messages;
  uint64_t tcp_remote_write_batch_max_bytes;
  uint64_t tcp_remote_write_wait_events;
  uint64_t tcp_remote_write_wait_ms_total;
  uint64_t tcp_remote_write_wait_ms_max;
  uint64_t tcp_remote_flush_wait_events;
  uint64_t tcp_remote_flush_wait_ms_total;
  uint64_t tcp_remote_flush_wait_ms_max;
  uint64_t tcp_pending_remote_bytes;
  uint64_t tcp_pending_remote_flows;
  uint64_t tcp_pending_remote_max_bytes;
  uint64_t tcp_pending_upload_bytes;
  uint64_t tcp_pending_upload_max_bytes;
  uint64_t tcp_pending_total_bytes;
  uint64_t tcp_remote_buffer_limit_bytes;
  uint64_t tcp_buffer_hard_limit_bytes;
  uint64_t tcp_remote_buffer_pressure_active;
  uint64_t tcp_remote_write_errors;
  uint64_t tcp_remote_closed_events;
  uint64_t tcp_remote_read_errors;
  uint64_t tcp_open_errors;
  uint64_t tcp_open_events;
  uint64_t tcp_open_duration_ms_total;
  uint64_t tcp_open_duration_ms_max;
  uint64_t tcp_first_byte_events;
  uint64_t tcp_first_byte_duration_ms_total;
  uint64_t tcp_first_byte_duration_ms_max;
  uint64_t tcp443_open_events;
  uint64_t tcp443_open_duration_ms_total;
  uint64_t tcp443_open_duration_ms_max;
  uint64_t tcp443_first_byte_events;
  uint64_t tcp443_first_byte_duration_ms_total;
  uint64_t tcp443_first_byte_duration_ms_max;
  uint64_t active_tcp_flows;
  uint64_t active_udp_flows;
  uint64_t udp_flow_limit;
  uint64_t udp_budget_drops;
  uint64_t udp_evicted_flows;
  uint64_t udp_channel_dropped_packets;
  uint64_t udp_remote_open_events;
  uint64_t udp_remote_udp443_open_events;
  uint64_t udp_remote_written_bytes;
  uint64_t udp_remote_read_bytes;
  uint64_t udp_open_errors;
  uint64_t udp_vision_udp443_rejections;
  uint64_t udp_remote_write_errors;
  uint64_t udp_remote_read_errors;
  uint64_t udp_remote_closed_events;
  uint64_t udp_quic_blocked_packets;
  uint64_t inbound_queue_depth;
  uint64_t outbound_queue_depth;
  uint64_t inbound_queue_max_packets;
  uint64_t outbound_queue_max_packets;
  uint64_t tun_fd_write_batches;
  uint64_t tun_fd_write_batch_packets;
  uint64_t tun_fd_write_batch_max_packets;
  uint64_t tun_fd_read_loop_exits;
  uint64_t tun_fd_write_loop_exits;
  uint64_t tun_fd_transient_io_errors;
  uint64_t udp_oversize_datagrams;
} XrayTunStats;

typedef enum XrayTunFdPacketFormat {
  XRAY_TUN_FD_PACKET_FORMAT_RAW_IP = 0,
  XRAY_TUN_FD_PACKET_FORMAT_DARWIN_UTUN = 1
} XrayTunFdPacketFormat;

typedef enum XrayTunFdClosePolicy {
  XRAY_TUN_FD_CLOSE_POLICY_BORROWED = 0,
  XRAY_TUN_FD_CLOSE_POLICY_OWNED = 1
} XrayTunFdClosePolicy;

typedef enum XrayTunRuntimeProfile {
  XRAY_TUN_RUNTIME_PROFILE_DEFAULT = 0,
  XRAY_TUN_RUNTIME_PROFILE_MOBILE = 1,
  XRAY_TUN_RUNTIME_PROFILE_DESKTOP = 2,
  XRAY_TUN_RUNTIME_PROFILE_LOW_MEMORY = 3,
  XRAY_TUN_RUNTIME_PROFILE_THROUGHPUT = 4,
  XRAY_TUN_RUNTIME_PROFILE_MOBILE_PLUS = 5
} XrayTunRuntimeProfile;

typedef enum XrayDnsBootstrapMode {
  XRAY_DNS_BOOTSTRAP_MODE_SYSTEM = 0,
  XRAY_DNS_BOOTSTRAP_MODE_STATIC_ONLY = 1
} XrayDnsBootstrapMode;

typedef enum XrayTcpSlowFlowKind {
  XRAY_TCP_SLOW_FLOW_KIND_UNKNOWN = 0,
  XRAY_TCP_SLOW_FLOW_KIND_OPEN = 1,
  XRAY_TCP_SLOW_FLOW_KIND_FIRST_BYTE = 2
} XrayTcpSlowFlowKind;

typedef struct XrayTcpSlowFlowEvent {
  XrayTcpSlowFlowKind kind;
  uint64_t open_duration_ms;
  uint64_t first_byte_duration_ms;
} XrayTcpSlowFlowEvent;

typedef struct XrayTcpFlowSummaryEvent {
  uint64_t closed;
  uint64_t duration_ms;
  uint64_t open_duration_ms;
  uint64_t first_byte_duration_ms;
  uint64_t remote_read_bytes;
  uint64_t ms_to_64kib;
  uint64_t ms_to_128kib;
  uint64_t ms_to_256kib;
  uint64_t ms_to_512kib;
  uint64_t ms_to_1mib;
} XrayTcpFlowSummaryEvent;

typedef struct XrayTcpRemoteWriteSlowEvent {
  uint64_t duration_ms;
  uint64_t bytes;
  uint64_t messages;
} XrayTcpRemoteWriteSlowEvent;

typedef struct XrayTcpOpenErrorEvent {
  uint64_t reserved;
} XrayTcpOpenErrorEvent;

typedef struct XrayUdpSlowFlowEvent {
  uint64_t first_response_duration_ms;
  uint64_t written_bytes;
  uint64_t read_bytes;
} XrayUdpSlowFlowEvent;

typedef struct XrayUdpResponseGapEvent {
  uint64_t response_gap_duration_ms;
  uint64_t written_bytes;
  uint64_t read_bytes;
} XrayUdpResponseGapEvent;

typedef struct XrayUdpQuicBlockedEvent {
  uint64_t bytes;
} XrayUdpQuicBlockedEvent;

typedef struct XrayCoreHandle XrayCoreHandle;
typedef struct XrayError XrayError;
typedef int32_t (*XraySocketProtectCallback)(int32_t fd, void *user_data);

/* ABI 1.11: original application tuple before FakeDNS restoration. Ports are
 * host-endian, addresses network byte order. IPv4 uses the first 4 bytes. */
typedef struct XrayTunFlow {
  uint64_t id;
  uint8_t protocol; /* TCP=6, UDP=17 */
  uint8_t address_family; /* 4 or 6 */
  uint16_t source_port;
  uint16_t destination_port;
  uint16_t reserved;
  uint8_t source_address[16];
  uint8_t destination_address[16];
} XrayTunFlow;
typedef int32_t (*XrayTunAdmissionCallback)(const XrayTunFlow *flow, void *user_data);
typedef void (*XrayTunAdmissionRelease)(void *user_data);

/* Register before config load. Return 1 to allow, any other value to deny.
 * timeout_ms: 1..5000, fail_open: 0/1 for timeout or unavailable host workers.
 * Callbacks run concurrently on four process-wide workers with a bounded queue.
 * A timeout bounds the decision; it does not interrupt callback execution.
 * On success ownership transfers: release runs exactly once after all callbacks
 * retire, possibly after core_free and on any thread. On failure ownership stays
 * with the caller. release is mandatory for a non-null callback. Both callbacks
 * must return promptly, never unwind, and never call core lifecycle methods.
 * Callback code/context must remain valid until release. flow is borrowed only
 * during the call. To clear, pass NULL for callback/release/user_data.
 * Disabled by default. Opting in drops unsupported IP protocols/fragments.
 * TCP denials reset the local flow; UDP denials drop until 60 seconds idle. */
XrayStatus xray_core_set_tun_admission(
    XrayCoreHandle *handle, XrayTunAdmissionCallback callback,
    XrayTunAdmissionRelease release, void *user_data, uint32_t timeout_ms,
    int32_t fail_open, XrayError **error);


/* Capability bits are additive within one ABI major. Preserve and ignore
 * unknown bits so a newer library remains usable through its older surface. */
typedef enum XrayFfiCapability {
  XRAY_FFI_CAPABILITY_CONFIG_WARNINGS = 1 << 0,
  XRAY_FFI_CAPABILITY_GEODATA_SEARCH = 1 << 1,
  XRAY_FFI_CAPABILITY_SOCKET_PROTECTION = 1 << 2,
  XRAY_FFI_CAPABILITY_STARTUP_PROBE = 1 << 3,
  XRAY_FFI_CAPABILITY_FILE_LOGGING = 1 << 4,
  XRAY_FFI_CAPABILITY_TUN_PACKET_IO = 1 << 5,
  XRAY_FFI_CAPABILITY_TUN_FD = 1 << 6,
  XRAY_FFI_CAPABILITY_TUN_BATCH_POLL = 1 << 7,
  XRAY_FFI_CAPABILITY_TUN_RUNTIME_PROFILES = 1 << 8,
  XRAY_FFI_CAPABILITY_DNS_BOOTSTRAP_POLICY = 1 << 9,
  XRAY_FFI_CAPABILITY_TUN_STATS = 1 << 10,
  XRAY_FFI_CAPABILITY_TUN_DIAGNOSTIC_EVENTS = 1 << 11,
  XRAY_FFI_CAPABILITY_OUTBOUND_SELECTION = 1 << 12,
  XRAY_FFI_CAPABILITY_OUTBOUND_HEALTH = 1 << 13,
  XRAY_FFI_CAPABILITY_CONNECTION_MANAGEMENT = 1 << 14,
  XRAY_FFI_CAPABILITY_ROUTING_POLICY_UPDATE = 1 << 15,
  XRAY_FFI_CAPABILITY_HYSTERIA2_OUTBOUND = 1 << 16,
  XRAY_FFI_CAPABILITY_WIREGUARD_OUTBOUND = 1 << 17,
  XRAY_FFI_CAPABILITY_PROFILE_IMPORT = 1 << 18,
  XRAY_FFI_CAPABILITY_TROJAN_OUTBOUND = 1 << 19,
  XRAY_FFI_CAPABILITY_SHADOWSOCKS2022_OUTBOUND = 1 << 20,
  XRAY_FFI_CAPABILITY_VMESS_OUTBOUND = 1 << 21,
  XRAY_FFI_CAPABILITY_OUTBOUND_PROBE = 1 << 22,
  XRAY_FFI_CAPABILITY_HYSTERIA_STREAM_LIMITS = 1 << 23,
  XRAY_FFI_CAPABILITY_TUN_ADMISSION = 1 << 24,
  XRAY_FFI_CAPABILITY_STARTUP_PROBE_PREFLIGHT = 1 << 25,
  XRAY_FFI_CAPABILITY_SOCKS_PROFILE_IMPORT = 1 << 26,
  XRAY_FFI_CAPABILITY_HTTP_PROFILE_IMPORT = 1 << 27,
  XRAY_FFI_CAPABILITY_OUTBOUND_PROBE_CANCEL = 1 << 28,
  XRAY_FFI_CAPABILITY_TUN_MTU = 1 << 29,
  XRAY_FFI_CAPABILITY_VLESS_PROFILE_IMPORT = 1 << 30,
  XRAY_FFI_CAPABILITY_AUTOSELECT = 1u << 31
} XrayFfiCapability;

/* ABI 1.19, AETHER. Bit 32 lives outside the 32-bit capability enum above:
 * use this define (or xray_ffi_capabilities_ex()) to test it. Aether is
 * the in-process WARP/MASQUE core; see the xray_aether_* declarations at
 * the end of this header. */
#define XRAY_FFI_CAPABILITY_AETHER (1ull << 32)

/* ABI 1.9. Outcome written by xray_core_probe_outbound_url through an int32_t.
 * Failure kinds mirror the outbound health snapshot's lastFailureKind. */
typedef enum XrayOutboundProbeFailureKind {
  XRAY_OUTBOUND_PROBE_FAILURE_NONE = 0,
  XRAY_OUTBOUND_PROBE_FAILURE_TIMEOUT = 1,
  XRAY_OUTBOUND_PROBE_FAILURE_TRANSPORT = 2,
  XRAY_OUTBOUND_PROBE_FAILURE_TLS = 3,
  XRAY_OUTBOUND_PROBE_FAILURE_IO = 4,
  XRAY_OUTBOUND_PROBE_FAILURE_MALFORMED_HTTP_RESPONSE = 5,
  XRAY_OUTBOUND_PROBE_FAILURE_HTTP_STATUS = 6
} XrayOutboundProbeFailureKind;

uint32_t xray_ffi_version_major(void);
uint32_t xray_ffi_version_minor(void);
uint64_t xray_ffi_capabilities(void);
/* ABI 1.19. Same value as xray_ffi_capabilities(); the forward-compatible
 * query for capability bits >= 32 (AETHER). */
uint64_t xray_ffi_capabilities_ex(void);

/* ABI 1.5, PROFILE_IMPORT plus the selected outbound capability.
 * VLESS links require ABI 1.17, PROFILE_IMPORT and VLESS_PROFILE_IMPORT.
 * HTTP/HTTPS links require ABI 1.14, PROFILE_IMPORT and HTTP_PROFILE_IMPORT.
 * SOCKS links require ABI 1.13, PROFILE_IMPORT and SOCKS_PROFILE_IMPORT.
 * Offline, thread-safe and handle-free. UTF-8 request (<=256 KiB):
 * {"format":"vless"|"http"|"socks"|"trojan"|"shadowsocks2022"|"vmess"|"hysteria2"|"wireguard",
 *  "text":"...","name":"...",
 *  "dnsServers":["IP",...]}; name and dnsServers are optional.
 * Source text <=64 KiB. No network, file access, commands or VPN startup.
 * Result (<=256 KiB): {"schemaVersion":1,"name":"...","serverAddress":"...",
 * "configJSON":"..."}. The result contains credentials: caller owns/wipes it.
 * Size query: buffer=NULL, buffer_len=0; written excludes the trailing NUL.
 * Small buffer: BUFFER_TOO_SMALL, required length in written, buffer untouched.
 * Other errors: written=0, buffer untouched. Inputs/outputs must not overlap.
 * request_json is a readable byte span, not a NUL-terminated string. written
 * points to one writable size_t. error follows the ordinary initialized-slot
 * ownership contract. Input remains unchanged for the duration of each call. */
XrayStatus xray_profile_import_json(
    const uint8_t *request_json, size_t request_len,
    char *buffer, size_t buffer_len, size_t *written, XrayError **error);

XrayCoreHandle *xray_core_new(XrayError **error);
/* ABI 1.10. Host resource policy, independent of Xray JSON and TUN profiles.
 * Set before config load. Per Hysteria outbound: TCP 1..256, UDP 1..128;
 * defaults 64/32. All inbounds share these limits. Invalid calls change nothing.
 * Lifecycle call: do not race any other handle call. */
XrayStatus xray_core_set_hysteria_stream_limits(
    XrayCoreHandle *handle, uint32_t max_tcp_streams,
    uint32_t max_udp_sessions, XrayError **error);
/* ABI 1.16, TUN_MTU. MTU of the host's TUN interface, 1280..=9000, default
 * 1500 on every profile. Set before config load and give the interface the
 * same value; without TUN_MTU keep the interface at 1500. Invalid calls change
 * nothing. A tun inbound's JSON settings.mtu is not used.
 * Lifecycle call: do not race any other handle call. */
XrayStatus xray_core_set_tun_mtu(
    XrayCoreHandle *handle, uint32_t mtu, XrayError **error);
/* Searches dir first, then the process default geodata directories. */
XrayStatus xray_core_set_geodata_search_dir(
    XrayCoreHandle *handle,
    const char *dir,
    XrayError **error);
/* Searches only dir; missing referenced assets fail config loading. */
XrayStatus xray_core_set_geodata_search_dir_exclusive(
    XrayCoreHandle *handle,
    const char *dir,
    XrayError **error);
/* A handle accepts exactly one successful full-config load. Create a new
 * handle to replace the full configuration; routing policy alone has the
 * scoped live-update call below. */
XrayStatus xray_core_load_config_json(
    XrayCoreHandle *handle,
    const char *json,
    XrayError **error);
/* Copies diagnostics from the most recent successful config load. `written`
 * receives the UTF-8 byte length excluding the trailing NUL. Pass NULL/0 as
 * buffer/buffer_len to query the required length. */
XrayStatus xray_core_config_warnings(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_start(XrayCoreHandle *handle, XrayError **error);
XrayStatus xray_core_stop(XrayCoreHandle *handle, XrayError **error);
/* Selector overrides affect new flows only and may be changed while running. */
XrayStatus xray_core_set_outbound_selector_override(
    XrayCoreHandle *handle,
    const char *group_tag,
    const char *outbound_tag,
    XrayError **error);
XrayStatus xray_core_clear_outbound_selector_override(
    XrayCoreHandle *handle,
    const char *group_tag,
    XrayError **error);
/* Replaces routing rules and compiled geodata matchers for new flows. `json`
 * must contain exactly one top-level routing object. Balancer topology remains
 * immutable; create a new core handle to change it. */
XrayStatus xray_core_replace_routing_policy_json(
    XrayCoreHandle *handle,
    const char *json,
    XrayError **error);
/* Snapshot documents use schemaVersion 1. `written` excludes the trailing NUL;
 * pass NULL/0 as buffer/buffer_len to query the required UTF-8 byte length. */
XrayStatus xray_core_outbound_selection_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_routing_policy_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_outbound_health_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_connection_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_outbound_accounting_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
/* ABI 1.18, AUTOSELECT. DMcore autoselect status: a JSON array of group
 * snapshots ordered by group tag, shaped like the Go core's StatusJSON.
 * Empty array when no autoselect outbound is configured. Buffer semantics
 * match the snapshot documents above. */
XrayStatus xray_core_autoselect_status_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
/* ABI 1.18, AUTOSELECT. Pins a group to one member; an empty member_tag
 * returns to automatic selection. pinned receives 1 when group and member
 * exist, 0 otherwise. */
XrayStatus xray_core_autoselect_pin(
    XrayCoreHandle *handle,
    const char *group_tag,
    const char *member_tag,
    int32_t *pinned,
    XrayError **error);
/* ABI 1.18, AUTOSELECT. Tells every autoselect group the network changed;
 * members are re-measured now. */
XrayStatus xray_core_autoselect_network_changed(
    XrayCoreHandle *handle,
    XrayError **error);
XrayStatus xray_core_close_connection(
    XrayCoreHandle *handle,
    uint64_t connection_id,
    XrayError **error);
/* ABI 1.6. Queue fresh protected WireGuard carrier sockets after an OS network
 * change. Retains sessions, pending packets, endpoints and inner flows; no DNS
 * refresh. accepted is required and counts coalesced requests, not completed
 * socket replacements. Bind/protection failure closes the affected client. Concurrent
 * with data-path calls, but not lifecycle/free calls. Lazy clients stay lazy. */
XrayStatus xray_core_rebind_wireguard(
    XrayCoreHandle *handle,
    uint64_t *accepted,
    XrayError **error);
/* ABI 1.7. Queue a fresh protected Hysteria carrier socket after an OS network
 * change. Retains current endpoints, QUIC connection and inner flows; no DNS
 * refresh. accepted is required and counts accepted requests, not completed
 * path validation. Bind/protection failure closes the affected client.
 * Concurrent with data-path calls, but not lifecycle/free. Lazy clients stay lazy.
 * The same call moves every other live QUIC carrier (XHTTP, MASQUE and XDRIVE
 * storages over HTTP/3) to a fresh protected socket and counts them too; one
 * that fails to bind keeps its current socket. An mKCP connection on its own
 * UDP socket cannot move and is counted as well: it fails, its flows with it,
 * at once if its source address changed and otherwise unless its peer is heard
 * within seconds of the call. */
XrayStatus xray_core_rebind_hysteria(
    XrayCoreHandle *handle,
    uint64_t *accepted,
    XrayError **error);
/* ABI 1.9, OUTBOUND_PROBE. Nonblocking, shared teardown preparation. Cancels
 * current AND future probes on a running core. ABI 1.12 also cancels preflight
 * startup probes before start; no-op when unloaded. Legacy start is unaffected.
 * Then drain shared calls before exclusive stop/load/free. A new handle with loaded config
 * resets the latch. Normal traffic and health state are unaffected. */
XrayStatus xray_core_cancel_outbound_probes(
    XrayCoreHandle *handle,
    XrayError **error);
/* ABI 1.15, OUTBOUND_PROBE_CANCEL. Nonblocking shared call that cancels the
 * probes already running on this core; later probes run normally. A cancelled
 * probe returns RUNTIME_ERROR with zero outputs and no health failure; a probe
 * starting concurrently may complete. No-op when unloaded or idle. Not a
 * teardown step: preflights and the cancel_outbound_probes latch are unaffected. */
XrayStatus xray_core_cancel_inflight_outbound_probes(
    XrayCoreHandle *handle,
    XrayError **error);
/* ABI 1.9, OUTBOUND_PROBE. Blocks for at most timeout_ms (1..=60000) while one
 * HTTP(S) GET (URL rules as the startup probe) goes through a leaf outbound of a
 * running core, bypassing routing and selectors; a NULL/empty outbound_tag uses
 * the default outbound. delay_ms, failure_kind and http_status are required and
 * zeroed on entry. OK means the probe ran: failure_kind NONE with delay_ms for
 * a 2xx/3xx status line, else a failure kind; http_status is set only for
 * HTTP_STATUS. Bad URL/timeout/tag: INVALID_ARGUMENT, no network. Loaded but
 * not running or cancelled: RUNTIME_ERROR. No health/selector/accounting side effects.
 * Concurrent with data-path/snapshot calls, but not lifecycle/free; never call
 * it from the socket-protect callback. */
XrayStatus xray_core_probe_outbound_url(
    XrayCoreHandle *handle,
    const char *url,
    uint64_t timeout_ms,
    const char *outbound_tag,
    uint64_t *delay_ms,
    int32_t *failure_kind,
    uint16_t *http_status,
    XrayError **error);
XrayStatus xray_core_set_socket_protect_callback(
    XrayCoreHandle *handle,
    XraySocketProtectCallback callback,
    void *user_data,
    XrayError **error);
XrayStatus xray_core_set_file_logging(
    XrayCoreHandle *handle,
    const char *log_dir,
    int32_t enabled,
    XrayError **error);
XrayStatus xray_core_set_startup_probe(
    XrayCoreHandle *handle,
    const char *url,
    uint64_t timeout_ms,
    const char *outbound_tag,
    XrayError **error);
/* ABI 1.12, STARTUP_PROBE_PREFLIGHT. Runs the configured probe before start,
 * preserving the original config and DNS policy without starting listeners or
 * TUN I/O. No configured probe is a no-op. Does not consume the probe; start
 * still runs it. Shared call, cancelled by xray_core_cancel_outbound_probes;
 * drain before stop/free. Requires a loaded, not-yet-started core. */
XrayStatus xray_core_preflight_startup_probe(
    XrayCoreHandle *handle,
    XrayError **error);
/* Reconfiguring the same numeric fd transfers packet format and close policy
 * without closing it. Replacing it with a different fd closes the old fd when
 * its previous policy was XRAY_TUN_FD_CLOSE_POLICY_OWNED. */
XrayStatus xray_core_set_tun_fd(
    XrayCoreHandle *handle,
    int32_t fd,
    int32_t packet_format,
    int32_t close_policy,
    XrayError **error);
XrayStatus xray_core_set_tun_collect_tcp_timings(
    XrayCoreHandle *handle,
    int32_t collect_tcp_timings,
    XrayError **error);
XrayStatus xray_core_set_tun_runtime_profile(
    XrayCoreHandle *handle,
    int32_t profile,
    XrayError **error);
/* Defaults to XRAY_DNS_BOOTSTRAP_MODE_SYSTEM. Set before config load; tunnel
 * integrations may select STATIC_ONLY after completing host-side bootstrap. */
XrayStatus xray_core_set_dns_bootstrap_mode(
    XrayCoreHandle *handle,
    int32_t mode,
    XrayError **error);
void xray_core_free(XrayCoreHandle *handle);

XrayStatus xray_error_code(const XrayError *error);
const char *xray_error_message(const XrayError *error);
void xray_error_free(XrayError *error);

XrayStatus xray_tun_push_packet(
    XrayCoreHandle *handle,
    const uint8_t *data,
    size_t len,
    XrayError **error);
/* On XRAY_STATUS_BUFFER_TOO_SMALL, *written receives the required packet
 * length and the packet is retained for the next xray_tun_poll_packet call. */
XrayStatus xray_tun_poll_packet(
    XrayCoreHandle *handle,
    uint8_t *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
/* Blocks up to wait_ms for the first packet (0 polls without waiting), then
 * drains ready packets back-to-back into buffer; packet_lengths[i] receives
 * each length and *packet_count the number written. At most
 * min(max_packets, buffer_len / mtu) packets are returned per call.
 * May be called concurrently with xray_tun_push_packet / xray_tun_poll_packet
 * / xray_tun_stats on the same handle, but never concurrently with lifecycle
 * calls (load_config / start / stop / set_* / free). */
XrayStatus xray_tun_poll_packets(
    XrayCoreHandle *handle,
    uint8_t *buffer,
    size_t buffer_len,
    size_t *packet_lengths,
    size_t max_packets,
    size_t *packet_count,
    uint32_t wait_ms,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_slow_flow_event(
    XrayCoreHandle *handle,
    XrayTcpSlowFlowEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_flow_summary_event(
    XrayCoreHandle *handle,
    XrayTcpFlowSummaryEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    char *outbound_tag_buffer,
    size_t outbound_tag_buffer_len,
    size_t *outbound_tag_written,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_remote_write_slow_event(
    XrayCoreHandle *handle,
    XrayTcpRemoteWriteSlowEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    char *outbound_tag_buffer,
    size_t outbound_tag_buffer_len,
    size_t *outbound_tag_written,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_open_error_event(
    XrayCoreHandle *handle,
    XrayTcpOpenErrorEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    char *outbound_tag_buffer,
    size_t outbound_tag_buffer_len,
    size_t *outbound_tag_written,
    char *error_message_buffer,
    size_t error_message_buffer_len,
    size_t *error_message_written,
    XrayError **error);
XrayStatus xray_tun_poll_udp_slow_flow_event(
    XrayCoreHandle *handle,
    XrayUdpSlowFlowEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
XrayStatus xray_tun_poll_udp_response_gap_event(
    XrayCoreHandle *handle,
    XrayUdpResponseGapEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
XrayStatus xray_tun_poll_udp_quic_blocked_event(
    XrayCoreHandle *handle,
    XrayUdpQuicBlockedEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
/* Writes at most min(stats->struct_size, sizeof(XrayTunStats)) bytes. */
XrayStatus xray_tun_stats(
    XrayCoreHandle *handle,
    XrayTunStats *stats,
    XrayError **error);

/* ABI 1.19, AETHER. The vendored Aether core (WARP/MASQUE, v2.4.0)
 * driven in-process instead of as a separate process. The vendored crate
 * already exports its own aether_* symbols, so DMcore's surface is
 * prefixed xray_aether_* to avoid duplicate symbols; call these names.
 * Every function returns XrayStatus and reports through the XrayError **
 * out-parameter with the ordinary ownership contract; a panic anywhere
 * becomes XRAY_STATUS_PANIC. JSON answers use the buffer/written
 * snapshot pattern: *written is always the JSON length, a null buffer is
 * a size query, a short buffer is BUFFER_TOO_SMALL. Job ids and identity
 * ids are the vendored core's own uint64_t handles. A job poll answers
 * {"state":"running"} or {"state":"done","result":{...}}; the inner
 * result is the job's own ok/error reply -- read its "ok" field, a
 * failed scan or registration is reported there, not as an FFI status. */
XrayStatus xray_aether_version(
    char *buffer, size_t buffer_len, size_t *written, XrayError **error);
/* Starts the whole Aether pipeline from a JSON array of CLI-arg strings
 * (the exact CLI the app already builds) and returns the job id in
 * job_id. A null arguments pointer means an empty argv. Poll the job
 * with xray_aether_job_poll: {"state":"closed"} on a clean exit,
 * {"state":"stopped"} on cancel, an error result on failure. One
 * session at a time; starting a second fails with INVALID_ARGUMENT. */
XrayStatus xray_aether_core_start(
    const char *arguments, uint64_t *job_id, XrayError **error);
XrayStatus xray_aether_job_poll(
    uint64_t job_id, char *buffer, size_t buffer_len, size_t *written,
    XrayError **error);
/* Asks a running Aether job to stop. The poll then reports
 * {"state":"stopped"}. Cancelling a finished job is a no-op. */
XrayStatus xray_aether_job_cancel(uint64_t job_id, XrayError **error);
/* Frees an Aether job's registry slot (cancelling it first). Freeing an
 * unknown id is a no-op. */
XrayStatus xray_aether_job_free(uint64_t job_id, XrayError **error);
/* Opens (provisioning if needed) the identity at payload["path"] as a
 * job. Payload JSON: {"path", "transport"? ("masque"|"wireguard"),
 * "model"?, "locale"?, "team"?}. The done result carries
 * {"identity": <id>, "summary": {...}, "path": "..."}. */
XrayStatus xray_aether_identity_open(
    const char *payload, uint64_t *job_id, XrayError **error);
/* Writes the summary of a live identity handle as JSON (device_id,
 * ipv4, ipv6, organization, gateway_proxy, assigned_endpoint,
 * has_masque_cert, cert_issued_at, cert_usable). */
XrayStatus xray_aether_identity_summary(
    uint64_t identity_id, char *buffer, size_t buffer_len, size_t *written,
    XrayError **error);
/* Frees an identity handle. Unknown ids are a no-op. */
XrayStatus xray_aether_identity_free(uint64_t identity_id, XrayError **error);
/* Starts an endpoint scan as a job. Payload JSON: {"transport"?,
 * "mode"?, "ip"?, "profile"?, "ports"?, "excluded"?, "ech"?}. The done
 * result carries {"endpoint": "ip:port"}. Cancellable mid-scan. */
XrayStatus xray_aether_scan_start(
    uint64_t identity_id, const char *payload, uint64_t *job_id,
    XrayError **error);
/* Starts an endpoint verification as a job (same payload shape as the
 * scan). */
XrayStatus xray_aether_verify_start(
    uint64_t identity_id, const char *payload, uint64_t *job_id,
    XrayError **error);
/* Starts a WARP tunnel as a job. Payload JSON carries the tunnel
 * settings (transport, endpoint, listeners, exit location, and the
 * identity's keys). */
XrayStatus xray_aether_tunnel_start(
    uint64_t identity_id, const char *payload, uint64_t *job_id,
    XrayError **error);
/* Starts a device registration as a job. Payload JSON carries the
 * registration request (team, model, locale). */
XrayStatus xray_aether_register_start(
    const char *payload, uint64_t *job_id, XrayError **error);
/* Starts a Zero Trust team sign-in as a job. Payload JSON carries the
 * team sign-in request. The done result carries the session id. */
XrayStatus xray_aether_team_sign_in(
    const char *payload, uint64_t *job_id, XrayError **error);
/* Requests a team sign-in code for a session (payload JSON). */
XrayStatus xray_aether_team_code_request(
    const char *payload, uint64_t *job_id, XrayError **error);
/* Re-sends the team sign-in code for a session. */
XrayStatus xray_aether_team_code_resend(
    uint64_t session_id, uint64_t *job_id, XrayError **error);
/* Submits a team sign-in code for a session. */
XrayStatus xray_aether_team_code_submit(
    uint64_t session_id, const char *code, uint64_t *job_id,
    XrayError **error);
/* Frees a team session. Unknown ids are a no-op. */
XrayStatus xray_aether_team_session_free(
    uint64_t session_id, XrayError **error);
/* Sets the Zero Trust team token used by later team calls. */
XrayStatus xray_aether_team_token_set(const char *token, XrayError **error);
/* Clears the Zero Trust team token. */
XrayStatus xray_aether_team_token_clear(XrayError **error);

#ifdef __cplusplus
}
#endif

#endif
