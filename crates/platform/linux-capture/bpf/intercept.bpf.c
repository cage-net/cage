// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "shared.h"
#include "selection.h"
#include "packet.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct intercept_config);
} config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct socket_owner);
} owners SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_metadata);
} flows SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u32);
} egress_ready SEC(".maps");

struct local_address {
    __u32 family;
    __u8 address[16];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct local_address);
    __type(value, __u32);
} local_addresses SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_APPLICATIONS);
    __type(key, char[MAX_PROCESS_NAME]);
    __type(value, __u32);
} applications SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u32);
} socket_applications SEC(".maps");

enum tcp_route { TCP_ROUTE_PENDING, TCP_ROUTE_DIRECT, TCP_ROUTE_CAPTURE };
struct tcp_policy {
    __u32 route;
};
/* Freed with the socket; avoids LRU eviction switching an active connection's path. */
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct tcp_policy);
} tcp_policies SEC(".maps");

static __always_inline void count(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&stats, &key);
    if (value)
        __sync_fetch_and_add(value, 1);
}

/* Wildcard listeners also match remote packets on the same port; only preserve local
 * services when the original destination is a local address. Addresses are refreshed
 * by the daemon rather than relying on post-capture local routes or IP forwarding settings. */
static __always_inline int destination_is_local(struct bpf_sock_tuple *tuple, __u32 size)
{
    struct local_address key = {
        .family = size == sizeof(tuple->ipv4) ? 4 : 6,
    };
    if (size == sizeof(tuple->ipv4))
        __builtin_memcpy(key.address, &tuple->ipv4.daddr, 4);
    else
        __builtin_memcpy(key.address, tuple->ipv6.daddr, 16);
    return bpf_map_lookup_elem(&local_addresses, &key) != 0;
}

/* TCP and UDP helpers have different verifier return types, so lookup, assign, and release are handled separately. */
static __always_inline int assign_tcp(struct __sk_buff *skb,
                                      struct bpf_sock_tuple *tuple, __u32 size,
                                      struct intercept_config *cfg)
{
    /* The tuple size may spill across shared selection logic; bound stack access explicitly before the helper call. */
    if (size > sizeof(*tuple))
        return TC_ACT_SHOT;
    struct bpf_sock *sk = bpf_skc_lookup_tcp(skb, tuple, size, BPF_F_CURRENT_NETNS, 0);
    if (sk && sk->state == BPF_TCP_LISTEN) {
        bpf_sk_release(sk);
        if (destination_is_local(tuple, size))
            return TC_ACT_OK;
        sk = 0;
    }
    if (!sk) {
        if (size == sizeof(tuple->ipv4)) {
            tuple->ipv4.daddr = cfg->listen4;
            tuple->ipv4.dport = cfg->port4;
            tuple->ipv4.saddr = 0;
            tuple->ipv4.sport = 0;
        } else {
            __builtin_memcpy(tuple->ipv6.daddr, cfg->listen6, 16);
            tuple->ipv6.dport = cfg->port6;
            __builtin_memset(tuple->ipv6.saddr, 0, 16);
            tuple->ipv6.sport = 0;
        }
        sk = bpf_skc_lookup_tcp(skb, tuple, size, BPF_F_CURRENT_NETNS, 0);
        if (!sk)
            return TC_ACT_SHOT;
        if (sk->state != BPF_TCP_LISTEN) {
            bpf_sk_release(sk);
            return TC_ACT_SHOT;
        }
    }
    int error = bpf_sk_assign(skb, sk, 0);
    bpf_sk_release(sk);
    if (error)
        return TC_ACT_SHOT;
    skb->mark = cfg->capture_mark;
    return TC_ACT_OK;
}

static __always_inline int assign_udp(struct __sk_buff *skb,
                                      struct bpf_sock_tuple *tuple, __u32 size,
                                      struct intercept_config *cfg)
{
    if (size > sizeof(*tuple))
        return TC_ACT_SHOT;
    struct bpf_sock *sk = bpf_sk_lookup_udp(skb, tuple, size, BPF_F_CURRENT_NETNS, 0);
    if (sk && sk->state != BPF_TCP_ESTABLISHED) {
        bpf_sk_release(sk);
        return TC_ACT_OK;
    }
    if (!sk) {
        if (size == sizeof(tuple->ipv4)) {
            tuple->ipv4.daddr = cfg->listen4;
            tuple->ipv4.dport = cfg->port4;
            tuple->ipv4.saddr = 0;
            tuple->ipv4.sport = 0;
        } else {
            __builtin_memcpy(tuple->ipv6.daddr, cfg->listen6, 16);
            tuple->ipv6.dport = cfg->port6;
            __builtin_memset(tuple->ipv6.saddr, 0, 16);
            tuple->ipv6.sport = 0;
        }
        sk = bpf_sk_lookup_udp(skb, tuple, size, BPF_F_CURRENT_NETNS, 0);
        if (!sk)
            return TC_ACT_SHOT;
    }
    int error = bpf_sk_assign(skb, sk, 0);
    bpf_sk_release(sk);
    if (error)
        return TC_ACT_SHOT;
    skb->mark = cfg->capture_mark;
    return TC_ACT_OK;
}

/* Gateway traffic lacks local app identity; look up the pre-capture forwarding egress interface. */
static __always_inline void record_gateway(struct __sk_buff *skb, struct packet *p)
{
    struct flow_key key = {};
    make_key(p, &key);
    struct bpf_fib_lookup route = {
        .family = p->family == 4 ? 2 : 10,
        .l4_protocol = p->protocol,
        .ifindex = skb->ifindex,
        .mark = skb->mark,
        .tos = p->tos,
    };
    if (p->family == 4) {
        route.ipv4_src = p->tuple.ipv4.saddr;
        route.ipv4_dst = p->tuple.ipv4.daddr;
        route.sport = p->tuple.ipv4.sport;
        route.dport = p->tuple.ipv4.dport;
    } else {
        route.flowinfo = p->flowinfo;
        __builtin_memcpy(route.ipv6_src, p->tuple.ipv6.saddr, 16);
        __builtin_memcpy(route.ipv6_dst, p->tuple.ipv6.daddr, 16);
        route.sport = p->tuple.ipv6.sport;
        route.dport = p->tuple.ipv6.dport;
    }
    struct flow_metadata metadata = { .updated = bpf_ktime_get_ns() };
    __builtin_memcpy(metadata.source_mac, p->source_mac, sizeof(metadata.source_mac));
    if (!bpf_fib_lookup(skb, &route, sizeof(route), BPF_FIB_LOOKUP_SKIP_NEIGH | BPF_FIB_LOOKUP_MARK))
        metadata.ifindex = route.ifindex;
    if (bpf_map_update_elem(&flows, &key, &metadata, BPF_ANY))
        bpf_map_delete_elem(&flows, &key);
}

static __always_inline int process(struct __sk_buff *skb)
{
    __u32 key = 0;
    struct intercept_config *cfg = bpf_map_lookup_elem(&config, &key);
    if (!cfg || !cfg->enabled)
        return TC_ACT_OK;
    if (skb->mark == cfg->bypass_mark) {
        count(2);
        return TC_ACT_OK;
    }

    /* Ethernet frames looped back from the original egress still carry the remote MAC,
     * so lo classifies them as PACKET_OTHERHOST. Restore only marked local loopback
     * packets to PACKET_HOST. */
    if (skb->ifindex == cfg->lo_ifindex && skb->mark == cfg->capture_mark &&
        bpf_skb_change_type(skb, PACKET_HOST))
        return TC_ACT_SHOT;

    struct packet p = {};
    int parsed = parse_packet(skb, 1, &p);
    if (parsed <= 0)
        return parsed < 0 ? TC_ACT_SHOT : TC_ACT_OK;
    __u32 family = p.family, size = p.size, protocol = p.protocol;
    struct bpf_sock_tuple tuple = p.tuple;
    const struct address *destination = &p.destination;
    int fragmented = p.fragmented, unsupported = p.unsupported;
    if (p.ports_valid && skb->ifindex != cfg->lo_ifindex) {
        __u16 port = family == 4 ? tuple.ipv4.dport : tuple.ipv6.dport;
        if (selected(cfg, destination, family, port, 0))
            record_gateway(skb, &p);
    }
    if (fragmented) {
        /* TC runs before IP reassembly, so ports are unavailable on fragments. Mark them
         * for the narrow post-reassembly nft TPROXY fallback chain to select sockets and
         * check ports instead of reassembling in BPF. */
        if (selected(cfg, destination, family, 0, 1))
            skb->mark = cfg->capture_mark | 0x80000000;
        return TC_ACT_OK;
    }
    if (unsupported) {
        int match = selected(cfg, destination, family, 0, 1);
        return match ? TC_ACT_SHOT : TC_ACT_OK;
    }
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
        return TC_ACT_OK;
    __u16 port = family == 4 ? tuple.ipv4.dport : tuple.ipv6.dport;
    if (!p.ports_valid || !selected(cfg, destination, family, port, 0))
        return TC_ACT_OK;
    if ((family == 4 && !cfg->port4) || (family == 6 && !cfg->port6))
        return TC_ACT_OK;
    int verdict = protocol == IPPROTO_TCP ? assign_tcp(skb, &tuple, size, cfg) :
                                          assign_udp(skb, &tuple, size, cfg);
    if (verdict == TC_ACT_OK && skb->mark == cfg->capture_mark)
        count(protocol == IPPROTO_TCP ? 0 : 1);
    return verdict;
}

SEC("tc")
int intercept(struct __sk_buff *skb)
{
    int verdict = process(skb);
    if (verdict == TC_ACT_SHOT)
        count(3);
    return verdict;
}

#include "identity.bpf.c"
#include "egress.bpf.c"

char LICENSE[] SEC("license") = "Dual MIT/GPL";
