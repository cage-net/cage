// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#include <bpf/bpf_core_read.h>

struct qstr { __u32 hash; __u32 len; const unsigned char *name; } __attribute__((preserve_access_index));
struct dentry { struct qstr d_name; } __attribute__((preserve_access_index));
struct path { struct dentry *dentry; } __attribute__((preserve_access_index));
struct file { struct path f_path; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));

/* Read the executable filename directly instead of the mutable, truncated task comm. */
struct task_struct {
    struct task_struct *group_leader;
    __u64 start_boottime;
    struct mm_struct *mm;
} __attribute__((preserve_access_index));

static __always_inline __u32 application_matches(struct task_struct *task)
{
    struct dentry *entry = BPF_CORE_READ(task, mm, exe_file, f_path.dentry);
    if (!entry)
        return 0;
    __u32 length = BPF_CORE_READ(entry, d_name.len);
    if (!length || length >= MAX_PROCESS_NAME)
        return 0;
    const unsigned char *source = BPF_CORE_READ(entry, d_name.name);
    char name[MAX_PROCESS_NAME] = {};
    int read = bpf_probe_read_kernel_str(name, sizeof(name), source);
    if (read != length + 1)
        return 0;
    return bpf_map_lookup_elem(&applications, name) != 0;
}

static __always_inline int identify(struct bpf_sock_addr *ctx)
{
    __u32 zero = 0;
    struct intercept_config *cfg = bpf_map_lookup_elem(&config, &zero);
    if (!cfg || !cfg->enabled || bpf_get_netns_cookie(ctx) != cfg->netns_cookie)
        return 1;
    /* Only create records for outbound TCP connects initiated after capture is enabled.
     * Existing or passively accepted connections have no record and stay on their original path. */
    if (ctx->protocol == IPPROTO_TCP) {
        if (!ctx->sk || !bpf_sk_storage_get(&tcp_policies, ctx->sk, 0,
                                           BPF_SK_STORAGE_GET_F_CREATE))
            return 0;
    }
    __u64 cookie = bpf_get_socket_cookie(ctx);
    if (!cookie)
        return 1;
    struct task_struct *task = (void *)bpf_get_current_task();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    struct socket_owner owner = {
        .cookie = cookie,
        .start_boottime = BPF_CORE_READ(leader, start_boottime),
        .cgroup_id = bpf_get_current_cgroup_id(),
        .pid = bpf_get_current_pid_tgid() >> 32,
        .uid = (__u32)bpf_get_current_uid_gid(),
    };
    bpf_map_update_elem(&owners, &cookie, &owner, BPF_ANY);
    if (cfg->application_mode) {
        __u32 matched = application_matches(task);
        bpf_map_update_elem(&socket_applications, &cookie, &matched, BPF_ANY);
    }
    return 1;
}

SEC("cgroup/connect4") int identity_connect4(struct bpf_sock_addr *ctx) { return identify(ctx); }
SEC("cgroup/connect6") int identity_connect6(struct bpf_sock_addr *ctx) { return identify(ctx); }
SEC("cgroup/sendmsg4") int identity_sendmsg4(struct bpf_sock_addr *ctx) { return identify(ctx); }
SEC("cgroup/sendmsg6") int identity_sendmsg6(struct bpf_sock_addr *ctx) { return identify(ctx); }
