#ifndef CAGE_PROXY_FFI_H
#define CAGE_PROXY_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <bsm/libbsm.h>
#include <libproc.h>

void log_start_listener(const char *name);
void log_publish(const uint8_t *bytes, size_t length);

/// Runtime callbacks, which may be invoked from any thread. Engine handle ownership transfers to the callee and must be freed with engine_destroy.
typedef void (*runtime_done)(void *token, int32_t result);
typedef struct {
    void *context;
    /// Applies interception rules and swaps in the engine; call done(token, 0) on success or a negative value on failure.
    void (*activate)(void *context, void *engine, void *token, runtime_done done);
    /// Swaps in a newer engine generation; interception rules remain unchanged.
    void (*update)(void *context, void *engine);
    /// Removes interception rules and releases the engine; call done(token, 0) when finished.
    void (*deactivate)(void *context, void *token, runtime_done done);
} RuntimeCallbacks;
/// Starts the runtime with `directory` as the state directory. Returns NULL on success, or an error string (freed with free_string) on failure.
char *runtime_start(const char *directory, RuntimeCallbacks callbacks);
char *runtime_start_packet(const char *directory, RuntimeCallbacks callbacks);
typedef int32_t (*PacketOutput)(void *context, const uint8_t *packet, size_t length);
void *packet_start_engine(const void *engine, uint32_t interface_index,
    void *context, PacketOutput output, uint8_t *error, size_t capacity);
void packet_update_engine(void *handle, const void *engine);
int32_t packet_input(void *handle, const uint8_t *packet, size_t length);
void packet_stop(void *handle);
char *packet_error(void *handle);
char *packet_tunnel_routes(const void *engine);
/// Handles a control request and returns a response JSON string (freed with free_string), or NULL if the runtime is not running.
char *runtime_handle(const uint8_t *request, size_t length, bool management_authorized);
/// Stops the runtime while preserving the persisted enabled intent.
void runtime_stop(void);
char *engine_bypass_cidr_json(const void *engine);
char *engine_bypass_ports_json(const void *engine);
uint8_t engine_captures_process(const void *engine, const uint8_t *name, size_t name_length);
/// DNS capture protocol bitmask: 1 for TCP, 2 for UDP.
uint8_t engine_dns_capture_protocols(const void *engine);
/// Enabled DNS capture takes precedence over CIDR and port bypasses; protocol: 0 = TCP, 1 = UDP.
uint8_t engine_bypasses_destination(const void *engine,
    const uint8_t *host, size_t host_length, uint16_t port, uint8_t protocol);
/// Resolves a Fake IP virtual address to its domain: 0 = not a Fake IP, 1 = domain written, 2 = unmapped Fake IP.
uint8_t fake_ip_domain(const uint8_t *host, size_t host_length, char **domain);

static inline pid_t audit_token_source_pid(const uint8_t *bytes, size_t length) {
    if (!bytes || length != sizeof(audit_token_t)) return -1;
    audit_token_t token;
    memcpy(&token, bytes, sizeof(token));
    return audit_token_to_pid(token);
}

static inline size_t process_path_capacity(void) {
    return PROC_PIDPATHINFO_MAXSIZE;
}

static inline int process_path(pid_t pid, char *output, size_t capacity) {
    if (pid <= 0 || !output || capacity < PROC_PIDPATHINFO_MAXSIZE) return 0;
    return proc_pidpath(pid, output, (uint32_t)capacity);
}

/// Reads the parent PID and process start time (in microseconds); returns 0 on failure.
static inline int process_parent(pid_t pid, pid_t *parent, uint64_t *start) {
    struct proc_bsdinfo info;
    if (pid <= 0 || !parent || !start
        || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != (int)sizeof(info)) return 0;
    *parent = (pid_t)info.pbi_ppid;
    *start = info.pbi_start_tvsec * 1000000ULL + info.pbi_start_tvusec;
    return 1;
}

void *engine_create(const uint8_t *config, size_t length);
char *geo_import_fd(const uint8_t *name, size_t length, int fd);
void engine_destroy(void *engine);
/// `protocol`: 0 for TCP, 1 for UDP.
/// Returns -1 on invalid arguments, -2 for direct, 0 for pass-through, 1 for block, or N + 2 to forward via the Nth configured proxy.
/// `domain_source`: 0 = none, 1 = system, 2 = SNI, 3 = DNS association, 4 = HTTP Host header.
int32_t engine_decide(const void *engine,
                              const uint8_t *host, size_t host_length, uint16_t port,
                              const uint8_t *domain, size_t domain_length, uint8_t domain_source,
                              const uint8_t *signing_id, size_t signing_id_length,
                              const uint8_t *process_name, size_t process_name_length,
                              uint8_t protocol);
/// Also accepts the application protocol code and original egress interface name/type, and outputs the matched rule string (freed with free_string).
/// `app_protocol` uses the same values as inspect_stream (0 = unknown).
/// `interface_type`: 0 = unknown, 1 = Wi-Fi, 2 = wired, 3 = cellular, 4 = virtual.
/// `owner_bundle_id` is the owning application's bundle identifier, or empty if unidentified.
/// `ancestors` is a NUL-delimited list of ancestor executable paths, from nearest to farthest.
/// When `protocol_dependent` is non-NULL, outputs whether the decision depends on an as-yet-unidentified application protocol: 1 = yes, 0 = no.
int32_t engine_decide_with_rule(const void *engine,
                              const uint8_t *host, size_t host_length, uint16_t port,
                              const uint8_t *domain, size_t domain_length, uint8_t domain_source,
                              uint8_t app_protocol,
                              const uint8_t *signing_id, size_t signing_id_length,
                              const uint8_t *owner_bundle_id, size_t owner_bundle_id_length,
                              const uint8_t *process_name, size_t process_name_length,
                              const uint8_t *ancestors, size_t ancestors_length,
                              uint8_t protocol,
                              const uint8_t *interface, size_t interface_length, uint8_t interface_type,
                              char **matched_rule, uint8_t *protocol_dependent);
/// Also outputs connection tags JSON, freed with free_string.
int32_t engine_decide_with_rule_tagged(const void *engine,
                              const uint8_t *host, size_t host_length, uint16_t port,
                              const uint8_t *domain, size_t domain_length, uint8_t domain_source,
                              uint8_t app_protocol,
                              const uint8_t *signing_id, size_t signing_id_length,
                              const uint8_t *owner_bundle_id, size_t owner_bundle_id_length,
                              const uint8_t *process_name, size_t process_name_length,
                              const uint8_t *ancestors, size_t ancestors_length,
                              uint8_t protocol,
                              const uint8_t *interface, size_t interface_length, uint8_t interface_type,
                              char **matched_rule, uint8_t *protocol_dependent, char **tags);
/// Also outputs the routing decision trace JSON, freed with free_string.
int32_t engine_decide_with_rule_recorded(const void *engine,
                              const uint8_t *host, size_t host_length, uint16_t port,
                              const uint8_t *domain, size_t domain_length, uint8_t domain_source,
                              uint8_t app_protocol,
                              const uint8_t *signing_id, size_t signing_id_length,
                              const uint8_t *owner_bundle_id, size_t owner_bundle_id_length,
                              const uint8_t *process_name, size_t process_name_length,
                              const uint8_t *ancestors, size_t ancestors_length,
                              uint8_t protocol,
                              const uint8_t *interface, size_t interface_length, uint8_t interface_type,
                              char **matched_rule, uint8_t *protocol_dependent, char **tags, char **route_trace);
/// Evaluates routing using DNS hints when no system hostname is available; parameters match engine_decide_with_rule minus domain and domain_source.
/// Return values match engine_decide; returns -1 if no usable hint exists or arguments are invalid.
/// Outputs `domain` when there is a single candidate domain and `matched_rule` when all candidates hit the same rule (otherwise NULL);
/// returned strings must be freed with free_string.
int32_t engine_decide_hinted(const void *engine,
                              const uint8_t *host, size_t host_length, uint16_t port,
                              uint8_t app_protocol,
                              const uint8_t *signing_id, size_t signing_id_length,
                              const uint8_t *owner_bundle_id, size_t owner_bundle_id_length,
                              const uint8_t *process_name, size_t process_name_length,
                              const uint8_t *ancestors, size_t ancestors_length,
                              uint8_t protocol,
                              const uint8_t *interface, size_t interface_length, uint8_t interface_type,
                              char **domain, char **matched_rule);
/// Also outputs connection tags JSON, freed with free_string.
int32_t engine_decide_hinted_tagged(const void *engine,
                              const uint8_t *host, size_t host_length, uint16_t port,
                              uint8_t app_protocol,
                              const uint8_t *signing_id, size_t signing_id_length,
                              const uint8_t *owner_bundle_id, size_t owner_bundle_id_length,
                              const uint8_t *process_name, size_t process_name_length,
                              const uint8_t *ancestors, size_t ancestors_length,
                              uint8_t protocol,
                              const uint8_t *interface, size_t interface_length, uint8_t interface_type,
                              char **domain, char **matched_rule, char **tags);
/// Also outputs the routing decision trace JSON, freed with free_string.
int32_t engine_decide_hinted_recorded(const void *engine,
                              const uint8_t *host, size_t host_length, uint16_t port,
                              uint8_t app_protocol,
                              const uint8_t *signing_id, size_t signing_id_length,
                              const uint8_t *owner_bundle_id, size_t owner_bundle_id_length,
                              const uint8_t *process_name, size_t process_name_length,
                              const uint8_t *ancestors, size_t ancestors_length,
                              uint8_t protocol,
                              const uint8_t *interface, size_t interface_length, uint8_t interface_type,
                              char **domain, char **matched_rule, char **tags, char **route_trace);
int32_t engine_uses_domain(const void *engine);
/// Whether the proxy at `index` is a named direct outbound: 1 = yes, 0 = no, -1 = invalid arguments.
int32_t engine_proxy_is_direct(const void *engine, int32_t index);
/// Identifies the application protocol at the start of a byte stream; pass the cumulative buffer on each chunk received.
/// Returns 1 if identified, 0 if more data is needed, or -1 if unrecognized. On 1, `app_protocol` receives the protocol code
/// (1 = TLS, 2 = QUIC, 3 = HTTP, 4 = SSH, 5 = SOCKS4, 6 = SOCKS5, 7 = HTTP CONNECT), `host` receives the hostname, and `host_length` its byte length (0 if absent or exceeding capacity).
int32_t inspect_stream(const uint8_t *data, size_t length,
                               uint8_t *app_protocol, uint8_t *host, size_t host_capacity, size_t *host_length);
/// Datagram inspector (currently QUIC only): one instance per UDP flow, not thread-safe. `push` return value and outputs match inspect_stream.
void *datagram_inspector_new(void);
int32_t datagram_inspector_push(void *inspector, const uint8_t *data, size_t length,
                                        uint8_t *app_protocol, uint8_t *host, size_t host_capacity, size_t *host_length);
void datagram_inspector_free(void *inspector);

/// Flow metadata extracted by Swift and passed to the Rust core.
typedef struct {
    const uint8_t *target_host;
    size_t target_host_length;
    uint16_t target_port;
    const uint8_t *domain;
    size_t domain_length;
    uint8_t domain_source;
    /// Application protocol code, matching inspect_stream; 0 = unknown.
    uint8_t app_protocol;
    const uint8_t *app_name;
    size_t app_name_length;
    const uint8_t *app_identifier;
    size_t app_identifier_length;
    const uint8_t *app_path;
    size_t app_path_length;
    /// Ancestor process executable paths, from nearest to farthest, separated by NUL bytes.
    const uint8_t *app_ancestors;
    size_t app_ancestors_length;
    /// Identity of the originating process itself; app_name, app_identifier, and app_path above refer to the owning application.
    const uint8_t *app_signing_id;
    size_t app_signing_id_length;
    const uint8_t *app_executable;
    size_t app_executable_length;
    const uint8_t *app_owner_bundle_id;
    size_t app_owner_bundle_id_length;
    const uint8_t *matched_rule;
    size_t matched_rule_length;
    const uint8_t *rule_identity;
    size_t rule_identity_length;
    const uint8_t *tags;
    size_t tags_length;
    const uint8_t *route_trace;
    size_t route_trace_length;
} FlowMetadata;

/// Connection handle holding the engine snapshot captured at admission. Callers must serialize operations and release the handle when done.
void *connection_create(const void *engine, const FlowMetadata *metadata,
                               uint8_t udp, const uint8_t *interface, size_t interface_length,
                               uint8_t interface_type, const uint8_t *process, size_t process_length,
                               uint64_t *id);
typedef struct {
    uint8_t protocol_dependent;
    uint8_t named_direct;
    uint8_t dns;
    char *domain;
} ConnectionDecision;
/// Callback is invoked exactly once; a second argument of 1 signals that inspection should stop.
void connection_watch_inspection(void *connection, void *context, void (*done)(void *, uint8_t));
/// 0 = inspection started, 1 = inspection finished, 2 = inspection canceled.
void connection_inspection(void *connection, uint8_t state);
/// Returns the same decision codes as engine_decide; returns -1 when querying DNS hints alone yields no conclusion.
int32_t connection_decide(void *connection, const uint8_t *domain, size_t length,
                                 uint8_t source, uint8_t protocol, uint8_t hinted, uint8_t inspect,
                                 ConnectionDecision *output);
/// Outcome: 0 = closed, 1 = blocked, 2 = bypassed to system, 3 = decision failed, 4 = relay setup failed. Returns 0 if the flow can no longer be returned to the system.
uint8_t connection_finish(void *connection, uint8_t outcome);
void connection_release(void *connection);

/// Records a bypassed connection (handled natively by the OS kernel without extension relay, for audit history only).
void session_record_bypassed(const FlowMetadata *metadata);

/// Records a blocked connection.
void session_record_blocked(const FlowMetadata *metadata);

/// Exports a JSON snapshot of all sessions (active and recently closed) and traffic statistics.
/// The returned pointer must be freed with free_string.
char *sessions_snapshot_json(void);

/// Aborts the specified active session. Returns 1 if aborted, 0 if not found.
int32_t session_abort(uint64_t id);

/// Aborts all currently active sessions.
int32_t session_abort_all(void);

/// Frees a C string allocated by Rust.
void free_string(char *ptr);

/// TCP session: Rust establishes the upstream connection and relays traffic; see crates/platform/ffi/src/session.rs for the calling contract.
/// Callbacks may fire on any thread; `on_closed` fires exactly once as the final callback, with `reason`:
/// 0 = normal close, 1 = timeout, 2 = upstream connect failed, 3 = proxy handshake failed, 4 = invalid target address, 5 = transfer interrupted, 6 = canceled, 7 = requested capability unsupported by upstream (e.g., UDP).
typedef struct {
    void *context;
    void (*on_connected)(void *context);
    /// Transfers buffer ownership: `length` is the payload byte count; free when done with session_buffer_free(bytes, capacity).
    void (*on_data)(void *context, uint8_t *bytes, size_t length, size_t capacity);
    void (*on_eof)(void *context);
    void (*on_write_done)(void *context);
    void (*on_closed)(void *context, uint8_t reason);
} SessionCallbacks;

void *connection_open_tcp(void *connection, uint32_t interface_index,
                                 const uint8_t *initial, size_t initial_length,
                                 SessionCallbacks callbacks);

/// Negative `proxy` selects direct egress, otherwise the proxy index; `interface_index` is the original egress interface (bound only for direct connections, 0 = unbound).
void *session_open(const void *engine, int32_t proxy,
                           const FlowMetadata *metadata,
                           uint32_t interface_index,
                           const uint8_t *initial, size_t initial_length,
                           SessionCallbacks callbacks);
void session_start(const void *session);
void session_ack(const void *session, size_t length);
/// Data is not copied and must remain readable until the next on_write_done or on_closed callback.
void session_write(const void *session, const uint8_t *bytes, size_t length);
/// Frees a buffer transferred by on_data using the capacity provided to the callback; callable from any thread.
void session_buffer_free(uint8_t *buffer, size_t capacity);
void session_close_write(const void *session);
void session_cancel(const void *session);
void session_release(const void *session);

/// UDP session: Rust exchanges datagrams with the upstream; see crates/platform/ffi/src/udp.rs for the calling contract.
/// `on_closed` fires exactly once as the final callback, with the same `reason` codes as above.
/// Datagrams passed to `udp_send` before `on_ready` are dropped; UDP has no per-packet acknowledgment and also drops when the queue is full.
typedef struct {
    void *context;
    void (*on_ready)(void *context);
    void (*on_datagram)(void *context, const uint8_t *host, size_t host_length, uint16_t port,
                        const uint8_t *payload, size_t payload_length);
    void (*on_closed)(void *context, uint8_t reason);
} UdpCallbacks;

void *connection_open_udp(void *connection, uint32_t interface_index,
                                 UdpCallbacks callbacks);

/// `interface_index` follows the same semantics as session_open.
void *udp_open(const void *engine, int32_t proxy,
                       const FlowMetadata *metadata,
                       uint32_t interface_index,
                       UdpCallbacks callbacks);
/// Returns 1 if enqueued, 0 if dropped.
int32_t udp_send(const void *session, const uint8_t *host, size_t host_length, uint16_t port,
                         const uint8_t *payload, size_t payload_length);
void udp_cancel(const void *session);
void udp_release(const void *session);

/// Returns the rule identity from the deciding engine; freed with free_string.
char *engine_rule_identity(const void *engine, const uint8_t *rule, size_t rule_length);

#endif
