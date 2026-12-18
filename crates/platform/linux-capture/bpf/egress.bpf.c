// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#ifdef CAGE_NETNS_COMPAT
struct net { __u64 net_cookie; } __attribute__((preserve_access_index));
typedef struct { struct net *net; } possible_net_t;
struct sock_common { possible_net_t skc_net; } __attribute__((preserve_access_index));
struct sock { struct sock_common __sk_common; } __attribute__((preserve_access_index));

/* Ubuntu 24.04 libbpf headers lack this macro; matches newer bpf_core_read.h. */
#ifndef bpf_core_cast
extern void *bpf_rdonly_cast(const void *obj, __u32 btf_id) __ksym __weak;
#define bpf_core_cast(ptr, type) \
    ((__typeof__(type) *)bpf_rdonly_cast((ptr), bpf_core_type_id_kernel(type)))
#endif
#endif

static __always_inline int local_selected(struct intercept_config *cfg, struct packet *p,
                                          __u32 uid, __u64 cookie)
{
    for (int i = 0; i < MAX_BYPASS_UIDS; i++) {
        if (i >= cfg->bypass_uid_count)
            break;
        if (uid == cfg->bypass_uids[i])
            return 0;
    }
    if (cfg->application_mode) {
        __u32 *matched = bpf_map_lookup_elem(&socket_applications, &cookie);
        int listed = matched && *matched;
        if (!application_selected(cfg->application_mode, listed))
            return 0;
    }
    __u16 port = p->family == 4 ? p->tuple.ipv4.dport : p->tuple.ipv6.dport;
    return selected(cfg, &p->destination, p->family, port, 0);
}

/* Runs after OUTPUT routing and before IP fragmentation; records the real egress
 * interface and marks local traffic. Do not identify apps by current PID here:
 * transmission may be triggered by kernel retransmits or other async paths. */
SEC("cgroup_skb/egress")
#ifdef CAGE_NETNS_COMPAT
int capture_compat(struct __sk_buff *skb)
#else
int capture_local(struct __sk_buff *skb)
#endif
{
    __u32 zero = 0;
    struct intercept_config *cfg = bpf_map_lookup_elem(&config, &zero);
    if (!cfg || !cfg->enabled || skb->mark == cfg->bypass_mark ||
        skb->ifindex == cfg->lo_ifindex)
        return 1;
    struct bpf_sock *socket = skb->sk;
    if (!socket)
        return 1;
#ifdef CAGE_NETNS_COMPAT
    /* Before Linux 6.15, cgroup_skb cannot call bpf_get_netns_cookie.
     * Read the socket's netns rather than the sending task's netns, using CO-RE
     * for field offsets. Skip capture on read failure or missing socket to avoid
     * affecting other network namespaces. */
    /* A plain C cast does not change the verifier's sock_common type; cast to the
     * kernel BTF struct sock first so CO-RE can compute member offsets. */
    struct sock *sk = bpf_core_cast(socket, struct sock);
    if (BPF_CORE_READ(sk, __sk_common.skc_net.net, net_cookie) != cfg->netns_cookie)
        return 1;
#else
    if (bpf_get_netns_cookie(skb) != cfg->netns_cookie)
        return 1;
#endif
    struct packet p = {};
    if (parse_packet(skb, 0, &p) != 1 || !p.ports_valid)
        return 1;
    struct tcp_policy *policy = 0;
    if (p.protocol == IPPROTO_TCP) {
        policy = bpf_sk_storage_get(&tcp_policies, socket, 0, 0);
        if (!policy || policy->route == TCP_ROUTE_DIRECT)
            return 1;
    }
    __u32 uid = bpf_get_socket_uid(skb);
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (!policy || policy->route == TCP_ROUTE_PENDING) {
        int capture = local_selected(cfg, &p, uid, cookie);
        if (policy)
            policy->route = capture ? TCP_ROUTE_CAPTURE : TCP_ROUTE_DIRECT;
        if (!capture)
            return 1;
    }
    __u32 interface = skb->ifindex;
    if (!bpf_map_lookup_elem(&egress_ready, &interface))
        return 0;
    struct flow_key key = {};
    make_key(&p, &key);
    struct flow_metadata metadata = {
        .owner = { .cookie = cookie, .uid = uid },
        .updated = bpf_ktime_get_ns(),
        .ifindex = skb->ifindex,
    };
    struct socket_owner *owner = bpf_map_lookup_elem(&owners, &cookie);
    if (owner)
        __builtin_memcpy(&metadata.owner, owner, sizeof(*owner));
    metadata.bound_ifindex = socket->bound_dev_if;
    if (bpf_map_update_elem(&flows, &key, &metadata, BPF_ANY))
        return 0;
    skb->mark = cfg->capture_mark;
    return 1;
}

SEC("tc")
int redirect_local(struct __sk_buff *skb)
{
    __u32 zero = 0;
    struct intercept_config *cfg = bpf_map_lookup_elem(&config, &zero);
    if (!cfg || !cfg->enabled)
        return TC_ACT_OK;
    if (skb->mark == cfg->bypass_mark) {
        count(2);
        return TC_ACT_OK;
    }
    if (skb->mark != cfg->capture_mark)
        return TC_ACT_OK;
    return bpf_redirect(cfg->lo_ifindex, BPF_F_INGRESS);
}
