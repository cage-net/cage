#include "cage.h"
#include <stdio.h>

int main(void) {
    if (cage_abi_version() != CAGE_ABI_VERSION || !cage_version() || !*cage_version()) return 2;
    printf("Cage %s\n", cage_version());
    const uint8_t config[] = "{}";
    const uint8_t host[] = "192.0.2.1";
    void *engine = engine_create(config, sizeof(config) - 1);
    if (!engine) return 1;
    int32_t route = engine_decide(engine, host, sizeof(host) - 1, 443,
                                  NULL, 0, 0, NULL, 0, NULL, 0, 0);
    char *cidrs = engine_bypass_cidr_json(engine);
    char *ports = engine_bypass_ports_json(engine);
    int failed = route == -1 || !cidrs || !ports || engine_uses_domain(engine) < 0;
    printf("route=%d dns=%u\n", (int)route, (unsigned)engine_dns_capture_protocols(engine));
    free_string(cidrs);
    free_string(ports);
    engine_destroy(engine);
    return failed;
}
