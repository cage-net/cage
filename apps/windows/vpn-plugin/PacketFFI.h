#pragma once
#include <stddef.h>
#include <stdint.h>
extern "C" {
// Callbacks only occur before stop returns; never call stop from a callback.
typedef int32_t (*PacketOutput)(void*, uint8_t const*, size_t);
void* packet_start(uint8_t const*, size_t, uint32_t, void*, PacketOutput, uint8_t*, size_t);
void* packet_start_registered(uint8_t const*, size_t, uint32_t, uint8_t const*, size_t, void*, PacketOutput, uint8_t*, size_t);
int32_t packet_input(void*, uint8_t const*, size_t);
void packet_stop(void*);
// Route plan JSON; returns nullptr on failure, and must be freed with free_string on success.
char* packet_routes_json(uint8_t const*, size_t, uint8_t const*, size_t);
void free_string(char*);
}
