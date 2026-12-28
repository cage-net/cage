#pragma once
/* Include via cage.h. Start a prepared runtime at most once, then release
 * the runtime with android_release_runtime. android_start duplicates the
 * borrowed pipe write end and returns a packet session or NULL. */
typedef int32_t (*OwnerLookup)(void *, int32_t, const uint8_t *, uint16_t,
                               const uint8_t *, uint16_t, size_t, uint8_t *, size_t);
char *android_prepare_profile(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *android_plan(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
void *android_prepare_runtime(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *android_runtime_plan(const void *);
void android_release_runtime(void *);
char *android_subscription(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
void *android_start(void *runtime, size_t mtu, size_t send_capacity, int exit_fd,
                    void *context, PacketOutput output, OwnerLookup owner_lookup,
                    uint8_t *error, size_t capacity);
char *android_connections(void *);
int32_t android_reload_proxy_config(void *handle, void *runtime);
char *android_tcp_diagnostics(void *);
