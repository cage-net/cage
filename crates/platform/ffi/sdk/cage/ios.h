#pragma once
/* Include via cage.h. Release ios_prepare_engine results with engine_destroy.
 * Release the returned probes string with free_string. */
#include <stdbool.h>
char *ios_subscription(const uint8_t *input, size_t length);
char *ios_prepare_profile(const uint8_t *input, size_t length, uint8_t *error, size_t capacity);
char *ios_encode_profile(const uint8_t *source, size_t source_len, uint8_t *error, size_t capacity);
char *ios_decode_profile(const uint8_t *file, size_t file_len, const uint8_t *current, size_t current_len, uint8_t *error, size_t capacity);
void *ios_prepare_engine(const uint8_t *input, size_t length, bool catalog, char **probes);
char *packet_tunnel_routes(const void *engine);
void *packet_start_engine(const void *engine, uint32_t interface_index, void *context, PacketOutput output, uint8_t *error, size_t capacity);
void packet_update_engine(void *handle, const void *engine);
void ios_update_group_health(void *handle, const uint8_t *config, size_t length, uint32_t interface_index);
char *packet_connections(void *handle);
char *ios_traffic_summary(void *handle);
char *packet_error(void *handle);
