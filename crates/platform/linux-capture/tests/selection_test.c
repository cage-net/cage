/* clang -O2 -Wall -Werror tests/selection_test.c -o /tmp/cage-selection-test */
#include <assert.h>
#include <linux/types.h>
#include <string.h>
#include <arpa/inet.h>
#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#include "../bpf/shared.h"
#include "../bpf/selection.h"

int main(void)
{
    /* Exact match on protocol, address family, and bidirectional port pairs; regular UDP/TCP traffic is unaffected. */
    const int ports[] = {0, 53, 67, 68, 69, 443, 546, 547, 548, 65535};
    for (int family = 4; family <= 6; family += 2) {
        int client = family == 4 ? 68 : 546;
        int server = family == 4 ? 67 : 547;
        for (unsigned i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
            for (unsigned j = 0; j < sizeof(ports) / sizeof(ports[0]); j++) {
                int expected = (ports[i] == client && ports[j] == server) ||
                               (ports[i] == server && (ports[j] == client || ports[j] == server));
                assert(dhcp_bypassed(family, 17, htons(ports[i]), htons(ports[j])) == expected);
                assert(!dhcp_bypassed(family, 6, htons(ports[i]), htons(ports[j])));
            }
        }
    }
    assert(application_selected(0, 0));
    assert(application_selected(0, 1));
    assert(!application_selected(1, 0));
    assert(application_selected(1, 1));
    assert(application_selected(2, 0));
    assert(!application_selected(2, 1));
    /* Cover every prefix bit boundary and endianness of 4-byte comparisons. */
    struct prefix prefix = { .family = 6 };
    __u8 address[16];
    for (int i = 0; i < 16; i++)
        address[i] = prefix.address[i] = (__u8)(i * 17 + 3);
    for (int bits = 0; bits <= 128; bits++) {
        prefix.bits = bits;
        assert(prefix_matches(&prefix, address));
        for (int bit = 0; bit < 128; bit++) {
            address[bit / 8] ^= 1 << (7 - bit % 8);
            assert(prefix_matches(&prefix, address) == (bit >= bits));
            address[bit / 8] ^= 1 << (7 - bit % 8);
        }
    }
    prefix.bits = 129;
    assert(!prefix_matches(&prefix, address));
    struct intercept_config cfg = {0};
    cfg.prefix_count = 2;
    cfg.prefixes[0].family = 4;
    cfg.prefixes[1].family = 6;
    cfg.port_count = 1;
    cfg.ports[0] = 443;
    struct address destination = {{192, 168, 1, 255}};
    /* Global function pointer arguments may be NULL; treat NULL arguments as unmatched. */
    assert(!selected(NULL, &destination, 4, 443, 0));
    assert(!selected(&cfg, NULL, 4, 443, 0));
    assert(selected(&cfg, &destination, 4, 443, 0));
    assert(!selected(&cfg, &destination, 4, 22, 0));
    assert(selected(&cfg, &destination, 4, 0, 1));

    cfg.bypass_prefix_count = 1;
    cfg.bypass_prefixes[0].family = 4;
    cfg.bypass_prefixes[0].bits = 24;
    memcpy(cfg.bypass_prefixes[0].address, destination.bytes, 3);
    assert(!selected(&cfg, &destination, 4, 443, 0));
    assert(!selected(&cfg, &destination, 4, 0, 1));
    destination.bytes[2] = 2;
    assert(selected(&cfg, &destination, 4, 443, 0));

    memset(&destination, 0, sizeof(destination));
    destination.bytes[0] = 0xfd;
    cfg.bypass_prefix_count = 2;
    cfg.bypass_prefixes[1].family = 6;
    cfg.bypass_prefixes[1].bits = 7;
    cfg.bypass_prefixes[1].address[0] = 0xfc;
    assert(!selected(&cfg, &destination, 6, 443, 0));
    assert(!selected(&cfg, &destination, 6, 0, 1));
    destination.bytes[0] = 0xfe;
    assert(selected(&cfg, &destination, 6, 443, 0));

    cfg.bypass_prefixes[0].bits = 0;
    assert(!selected(&cfg, &destination, 4, 443, 0));
    assert(selected(&cfg, &destination, 6, 443, 0));
    /* Cover bitmap port boundaries and network byte order; fragments still proceed to post-reassembly checks. */
    cfg.bypass_prefix_count = 0;
    cfg.port_count = 0;
    for (int port = 1; port <= 65535; port++) {
        cfg.bypass_ports[port / 8] |= 1U << (port % 8);
        assert(!selected(&cfg, &destination, 4, htons(port), 0));
        assert(!selected(&cfg, &destination, 6, htons(port), 0));
        assert(selected(&cfg, &destination, 4, 0, 1));
        cfg.bypass_ports[port / 8] &= ~(1U << (port % 8));
        assert(selected(&cfg, &destination, 4, htons(port), 0));
    }
    return 0;
}
