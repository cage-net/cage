// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#ifndef CAGE_PACKET_H
#define CAGE_PACKET_H

struct packet {
    struct bpf_sock_tuple tuple;
    struct address destination;
    __u32 family;
    __u32 size;
    __u32 protocol;
    __u32 fragmented;
    __u32 unsupported;
    __u32 ports_valid;
    __u32 transport_offset;
    __u32 tos;
    __be32 flowinfo;
    __u8 source_mac[6];
};

/* cgroup skb starts at L3; TC skb starts at the Ethernet header. Returns 0 if excluded, -1 if invalid. */
static __always_inline int parse_packet(struct __sk_buff *skb, int ethernet, struct packet *p)
{
    __u32 offset = 0;
    __u16 type = skb->protocol;
    if (ethernet) {
        struct ethhdr header;
        if (bpf_skb_load_bytes(skb, 0, &header, sizeof(header)))
            return 0;
        __builtin_memcpy(p->source_mac, header.h_source, sizeof(p->source_mac));
        type = header.h_proto;
        offset = sizeof(header);
        for (int i = 0; i < 2; i++) {
            if (type != bpf_htons(ETH_P_8021Q) && type != bpf_htons(ETH_P_8021AD))
                break;
            struct { __u16 tag; __u16 protocol; } vlan;
            if (bpf_skb_load_bytes(skb, offset, &vlan, sizeof(vlan)))
                return -1;
            offset += sizeof(vlan);
            type = vlan.protocol;
        }
    }
    int first = 1;
    if (type == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)) || ip.version != 4 || ip.ihl < 5)
            return -1;
        p->tuple.ipv4.saddr = ip.saddr;
        p->tuple.ipv4.daddr = ip.daddr;
        __builtin_memcpy(p->destination.bytes, &ip.daddr, 4);
        if (p->destination.bytes[0] == 0 || p->destination.bytes[0] == 127 ||
            p->destination.bytes[0] >= 224 ||
            (p->destination.bytes[0] == 169 && p->destination.bytes[1] == 254))
            return 0;
        p->family = 4;
        p->size = sizeof(p->tuple.ipv4);
        p->protocol = ip.protocol;
        p->tos = ip.tos;
        offset += ip.ihl * 4;
        p->fragmented = !!(ip.frag_off & bpf_htons(0x3fff));
        first = !(ip.frag_off & bpf_htons(0x1fff));
    } else if (type == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ip;
        if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)))
            return -1;
        __builtin_memcpy(p->tuple.ipv6.saddr, &ip.saddr, 16);
        __builtin_memcpy(p->tuple.ipv6.daddr, &ip.daddr, 16);
        __builtin_memcpy(p->destination.bytes, &ip.daddr, 16);
        if (p->destination.bytes[0] == 255 ||
            (p->destination.bytes[0] == 254 && (p->destination.bytes[1] & 0xc0) == 0x80) ||
            (ip.daddr.in6_u.u6_addr32[0] == 0 && ip.daddr.in6_u.u6_addr32[1] == 0 &&
             ip.daddr.in6_u.u6_addr32[2] == 0 &&
             (ip.daddr.in6_u.u6_addr32[3] == 0 || ip.daddr.in6_u.u6_addr32[3] == bpf_htonl(1))))
            return 0;
        p->family = 6;
        __builtin_memcpy(&p->flowinfo, &ip, sizeof(p->flowinfo));
        p->flowinfo &= bpf_htonl(0x0fffffff);
        p->size = sizeof(p->tuple.ipv6);
        p->protocol = ip.nexthdr;
        offset += sizeof(ip);
        for (int i = 0; i < 6; i++) {
            if (p->protocol == 44) {
                struct { __u8 next; __u8 reserved; __u16 offset; __u32 id; } fragment;
                if (bpf_skb_load_bytes(skb, offset, &fragment, sizeof(fragment)))
                    return -1;
                p->fragmented = 1;
                first = !(fragment.offset & bpf_htons(0xfff8));
                p->protocol = fragment.next;
                offset += sizeof(fragment);
                if (!first)
                    break;
            } else if (p->protocol == 0 || p->protocol == 43 || p->protocol == 60 || p->protocol == 51) {
                __u8 header[2];
                if (bpf_skb_load_bytes(skb, offset, header, sizeof(header)))
                    return -1;
                offset += p->protocol == 51 ? (header[1] + 2) * 4 : (header[1] + 1) * 8;
                p->protocol = header[0];
            } else {
                break;
            }
        }
        p->unsupported = p->protocol == 50 || p->protocol == 0 || p->protocol == 43 ||
                         p->protocol == 60 || p->protocol == 51 || p->protocol == 44;
    } else {
        return 0;
    }
    if (!first || p->unsupported || (p->protocol != IPPROTO_TCP && p->protocol != IPPROTO_UDP))
        return 1;
    struct { __u16 source; __u16 destination; } ports;
    if (bpf_skb_load_bytes(skb, offset, &ports, sizeof(ports)))
        return -1;
    if (p->family == 4) {
        p->tuple.ipv4.sport = ports.source;
        p->tuple.ipv4.dport = ports.destination;
    } else {
        p->tuple.ipv6.sport = ports.source;
        p->tuple.ipv6.dport = ports.destination;
    }
    p->ports_valid = 1;
    p->transport_offset = offset;
    /* Covers both cgroup local egress and TC gateway ingress; fragments are bypassed after reassembly. */
    if (!p->fragmented && dhcp_bypassed(p->family, p->protocol, ports.source, ports.destination))
        return 0;
    return 1;
}

static __always_inline void make_key(struct packet *p, struct flow_key *key)
{
    key->family = p->family;
    key->protocol = p->protocol;
    if (p->family == 4) {
        __builtin_memcpy(key->source, &p->tuple.ipv4.saddr, 4);
        __builtin_memcpy(key->destination, &p->tuple.ipv4.daddr, 4);
        key->source_port = p->tuple.ipv4.sport;
        key->destination_port = p->tuple.ipv4.dport;
    } else {
        __builtin_memcpy(key->source, p->tuple.ipv6.saddr, 16);
        __builtin_memcpy(key->destination, p->tuple.ipv6.daddr, 16);
        key->source_port = p->tuple.ipv6.sport;
        key->destination_port = p->tuple.ipv6.dport;
    }
}
#endif
