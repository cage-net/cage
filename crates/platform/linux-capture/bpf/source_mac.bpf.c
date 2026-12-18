// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "shared.h"
#include "selection.h"
#include "packet.h"

#define SECOND 1000000000ULL

struct mac_record {
    __u64 updated;
    __u32 ifindex;
    __u8 address[6];
    __u8 ambiguous;
    __u8 pad[5];
};
_Static_assert(sizeof(struct mac_record) == 24, "mac_record ABI");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct flow_key);
    __type(value, struct mac_record);
} source_macs SEC(".maps");

SEC("tcx/ingress")
int observe_source_mac(struct __sk_buff *skb)
{
    struct packet packet = {};
    if (skb->pkt_type != PACKET_HOST || parse_packet(skb, 1, &packet) <= 0 ||
        !packet.ports_valid || (packet.source_mac[0] & 1))
        return TC_ACT_UNSPEC;

    if (packet.protocol == IPPROTO_TCP && !packet.fragmented) {
        // Only record SYN for new connections; skip subsequent packets carrying ACK.
        __u8 flags;
        if (bpf_skb_load_bytes(skb, packet.transport_offset + 13, &flags, sizeof(flags)) ||
            (flags & 0x12) != 0x02)
            return TC_ACT_UNSPEC;
    }

    struct flow_key key = {};
    make_key(&packet, &key);
    struct mac_record *old = bpf_map_lookup_elem(&source_macs, &key);
    __u64 now = bpf_ktime_get_ns();
    struct mac_record entry = { .updated = now, .ifindex = skb->ifindex };
    __builtin_memcpy(entry.address, packet.source_mac, sizeof(entry.address));
    if (old && now >= old->updated && now - old->updated < SECOND) {
        // Keep unknown briefly if the same 5-tuple arrives from different interfaces or MACs.
        if (old->ambiguous)
            return TC_ACT_UNSPEC;
        entry.ambiguous = old->ifindex != entry.ifindex;
        for (int i = 0; i < sizeof(entry.address); i++)
            entry.ambiguous |= old->address[i] != entry.address[i];
        if (!entry.ambiguous)
            return TC_ACT_UNSPEC;
    }
    bpf_map_update_elem(&source_macs, &key, &entry, BPF_ANY);
    return TC_ACT_UNSPEC;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
