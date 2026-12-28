#ifndef CAGE_H
#define CAGE_H
#include <stddef.h>
#include <stdint.h>
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define CAGE_ABI_VERSION 1
/* Static UTF-8 string. Do not release it with free_string. */
const char *cage_version(void);
uint32_t cage_abi_version(void);

/* Experimental ABI. Inputs are borrowed UTF-8 bytes, lengths exclude NUL.
 * Pass NULL with length zero for absent optional fields. Serialize calls
 * per handle and destroy each successful result once after its last use. */
void *engine_create(const uint8_t *config_json, size_t length); /* NULL on failure */
void engine_destroy(void *engine);

/* Protocol: 0 TCP, 1 UDP. Domain source: 0 absent, 1 system, 2 SNI,
 * 3 DNS, 4 HTTP Host, 5 Fake IP. Port is in host byte order.
 * Returns -2 direct, -1 error, 0 pass, 1 block or 2 + proxy index. */
int32_t engine_decide(const void *engine, const uint8_t *host, size_t host_length,
                      uint16_t port, const uint8_t *domain, size_t domain_length,
                      uint8_t domain_source, const uint8_t *signing_id,
                      size_t signing_id_length, const uint8_t *process_name,
                      size_t process_name_length, uint8_t protocol);
int32_t engine_uses_domain(const void *engine);
uint8_t engine_dns_capture_protocols(const void *engine); /* TCP bit 0, UDP bit 1 */

/* JSON results are NUL-terminated or NULL on error. Release each non-NULL
 * result once with free_string, without modifying the bytes. */
char *engine_bypass_cidr_json(const void *engine);
char *engine_bypass_ports_json(const void *engine);
void free_string(char *value);

#if defined(__ANDROID__) || (defined(__APPLE__) && TARGET_OS_IOS)
#include "cage/mobile.h"
#include "cage/packet.h"
#ifdef __ANDROID__
#include "cage/android.h"
#else
#include "cage/ios.h"
#endif
#endif

#ifdef __cplusplus
}
#endif
#endif
