#ifndef CAGE_SHARED_H
#define CAGE_SHARED_H

#define MAX_PREFIXES 16
#define MAX_PORTS 32
#define MAX_BYPASS_UIDS 32
#define MAX_BYPASS_PREFIXES 64
#define MAX_PROCESS_NAME 256
#define MAX_APPLICATIONS 256

/* Global function pointer parameters bound accessible length by pointed-to type; pass destination addresses in a fixed-size struct. */
struct address {
    __u8 bytes[16];
};

struct prefix {
    __u8 address[16];
    __u32 bits;
    __u32 family;
};

struct intercept_config {
    __u32 enabled;
    __u32 capture_mark;
    __u32 bypass_mark;
    __u32 prefix_count;
    __u32 port_count;
    __u32 listen4;
    __u8 listen6[16];
    __u16 port4;
    __u16 port6;
    __u16 ports[MAX_PORTS];
    struct prefix prefixes[MAX_PREFIXES];
    __u32 padding;
    __u64 netns_cookie;
    __u32 lo_ifindex;
    __u32 bypass_uid_count;
    __u32 bypass_uids[MAX_BYPASS_UIDS];
    __u32 bypass_prefix_count;
    struct prefix bypass_prefixes[MAX_BYPASS_PREFIXES];
    __u32 application_mode;
    __u8 bypass_ports[8192];
};
_Static_assert(sizeof(struct intercept_config) == 10376, "intercept_config ABI");

struct flow_key {
    __u32 family;
    __u32 protocol;
    __u8 source[16];
    __u8 destination[16];
    __u16 source_port;
    __u16 destination_port;
};
struct socket_owner {
    __u64 cookie;
    __u64 start_boottime;
    __u64 cgroup_id;
    __u32 pid;
    __u32 uid;
};
struct flow_metadata {
    struct socket_owner owner;
    __u64 updated;
    __u32 ifindex;
    __u32 bound_ifindex;
    __u8 source_mac[6];
    __u8 pad[2];
};
_Static_assert(sizeof(struct flow_key) == 44, "flow_key ABI");
_Static_assert(sizeof(struct flow_metadata) == 56, "flow_metadata ABI");
#endif
