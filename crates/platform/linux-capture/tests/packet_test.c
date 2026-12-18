/* clang -O2 -Wall -Werror -fsanitize=undefined tests/packet_test.c -o /tmp/cage-packet-test */
#include <assert.h>
#include <string.h>
#include <endian.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#define htons htobe16
#define htonl htobe32
#define __noinline __attribute__((noinline))
#define bpf_htons htons
#define bpf_htonl htonl
static unsigned char bytes[128];
static int bpf_skb_load_bytes(struct __sk_buff *skb, unsigned offset, void *target, unsigned size)
{
    (void)skb;
    if (offset + size > sizeof(bytes))
        return -1;
    memcpy(target, bytes + offset, size);
    return 0;
}
#include "../bpf/shared.h"
#include "../bpf/selection.h"
#include "../bpf/packet.h"

int main(void)
{
    for (int ethernet = 0; ethernet <= 1; ethernet++) {
        for (int family = 4; family <= 6; family += 2) {
            int client = family == 4 ? 68 : 546;
            int server = family == 4 ? 67 : 547;
            for (int reply = 0; reply <= 1; reply++) {
                for (int tcp = 0; tcp <= 1; tcp++) {
                    memset(bytes, 0, sizeof(bytes));
                    unsigned offset = ethernet ? sizeof(struct ethhdr) : 0;
                    struct __sk_buff skb = {.protocol = htons(family == 4 ? ETH_P_IP : ETH_P_IPV6)};
                    if (ethernet) {
                        struct ethhdr eth = {.h_proto = skb.protocol};
                        memcpy(bytes, &eth, sizeof(eth));
                    }
                    if (family == 4) {
                        struct iphdr ip = {.version = 4, .ihl = 5, .protocol = tcp ? 6 : 17,
                                           .daddr = htonl(0xc0a80101)};
                        memcpy(bytes + offset, &ip, sizeof(ip));
                        offset += sizeof(ip);
                    } else {
                        struct ipv6hdr ip = {.nexthdr = tcp ? 6 : 17};
                        ip.daddr.in6_u.u6_addr8[0] = 0x20;
                        ip.daddr.in6_u.u6_addr8[1] = 0x01;
                        memcpy(bytes + offset, &ip, sizeof(ip));
                        offset += sizeof(ip);
                    }
                    __u16 ports[] = {htons(reply ? server : client), htons(reply ? client : server)};
                    memcpy(bytes + offset, ports, sizeof(ports));
                    struct packet p = {0};
                    assert(parse_packet(&skb, ethernet, &p) == tcp);
                    /* First and subsequent fragments must enter the reassembly path; do not bypass the first fragment as DHCP early. */
                    unsigned ip_offset = ethernet ? sizeof(struct ethhdr) : 0;
                    if (family == 4) {
                        __u16 fragments[] = {htons(0x2000), htons(1)};
                        for (unsigned i = 0; i < 2; i++) {
                            memcpy(bytes + ip_offset + 6, &fragments[i], 2);
                            memset(&p, 0, sizeof(p));
                            assert(parse_packet(&skb, ethernet, &p) == 1);
                            assert(p.fragmented);
                            assert(p.ports_valid == (i == 0));
                        }
                        memset(bytes + ip_offset + 6, 0, 2);
                    } else {
                        bytes[ip_offset + 6] = 44;
                        memcpy(bytes + offset + 8, ports, sizeof(ports));
                        memset(bytes + offset, 0, 8);
                        bytes[offset] = tcp ? 6 : 17;
                        for (int later = 0; later <= 1; later++) {
                            __u16 fragment = htons(later ? 8 : 1);
                            memcpy(bytes + offset + 2, &fragment, 2);
                            memset(&p, 0, sizeof(p));
                            assert(parse_packet(&skb, ethernet, &p) == 1);
                            assert(p.fragmented);
                            assert(p.ports_valid == !later);
                        }
                        bytes[ip_offset + 6] = tcp ? 6 : 17;
                    }
                    ports[1] = htons(443);
                    memcpy(bytes + offset, ports, sizeof(ports));
                    memset(&p, 0, sizeof(p));
                    assert(parse_packet(&skb, ethernet, &p) == 1);
                }
            }
        }
    }
    return 0;
}
