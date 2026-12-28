#pragma once
/* Include via cage.h. Keep callbacks and context alive until packet_stop returns.
 * Stop each successful session once after all other handle calls finish.
 * Copy callback bytes before returning if they are needed later. */
typedef int32_t (*PacketOutput)(void *context, const uint8_t *packet, size_t length);
void packet_set_system_resolvers(void *handle, const char *resolvers);
char *mobile_group_status(void *handle);
char *memory_usage(const void *handle);
int32_t packet_input(void *handle, const uint8_t *packet, size_t length);
char *packet_route_analysis(void *handle);
int32_t packet_close_connection(void *handle, uint64_t id);
int32_t packet_close_all_connections(void *handle);
void packet_stop(void *handle);
