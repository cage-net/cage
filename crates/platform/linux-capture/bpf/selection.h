#ifndef CAGE_SELECTION_H
#define CAGE_SELECTION_H

/* Network byte order; requests, replies, and relay traffic keep their original socket and route. */
static __always_inline int dhcp_bypassed(__u32 family, __u32 protocol,
                                       __u16 source, __u16 destination)
{
    if (protocol != 17)
        return 0;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    source = __builtin_bswap16(source);
    destination = __builtin_bswap16(destination);
#endif
    if (family == 4)
        return (source == 68 && destination == 67) ||
               (source == 67 && (destination == 68 || destination == 67));
    if (family == 6)
        return (source == 546 && destination == 547) ||
               (source == 547 && (destination == 546 || destination == 547));
    return 0;
}

/* Unknown identity is treated as unmatched; 0 = all, 1 = allowlist, 2 = denylist. */
static __always_inline int application_selected(__u32 mode, int listed)
{
    return mode == 0 || (mode == 1 && listed) || (mode == 2 && !listed);
}

/* Compare 4 bytes at a time in a separate subprogram to curb verifier state explosion across call sites and prefix loops. */
static __noinline int prefix_matches(const struct prefix *prefix,
                                          const __u8 *destination)
{
    __u32 bits = prefix->bits;
    if (bits > 128)
        return 0;
    __u32 difference = 0;
#pragma unroll
    for (int i = 0; i < 4; i++) {
        __u32 actual, expected;
        __builtin_memcpy(&actual, destination + i * 4, 4);
        __builtin_memcpy(&expected, prefix->address + i * 4, 4);
        /* remaining is in [-96, 128]. Build empty/full masks from the sign bit to avoid
         * per-word branches multiplying verifier states inside the outer prefix loop. */
        __s32 remaining = (__s32)bits - i * 32;
        __u32 present = ~((remaining - 1) >> 31);
        __u32 full = ~((remaining - 32) >> 31);
        __u32 mask = ((~0U << ((32 - remaining) & 31)) & present) | full;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        mask = __builtin_bswap32(mask);
#endif
        difference |= (actual ^ expected) & mask;
    }
    return difference == 0;
}

/* Global function verified once by the verifier; callers only validate arguments, so
 * prefix and port loops are not re-explored per parse path or call site. Pointer
 * parameters are nullable and must be checked first. */
__noinline int selected(struct intercept_config *cfg, const struct address *address,
                        __u32 family, __u16 port, int address_only)
{
    if (!cfg || !address)
        return 0;
    const __u8 *destination = address->bytes;
    int found = 0;
    /* Port is passed in network byte order; fragments are checked by the nft fallback chain after reassembly. */
    __u16 host_port = __builtin_bswap16(port);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    host_port = port;
#endif
    if (!address_only && (cfg->bypass_ports[host_port / 8] & (1U << (host_port % 8))))
        return 0;
    /* Exclusions take precedence over capture selection; the fragment path uses the same logic. */
    for (int i = 0; i < MAX_BYPASS_PREFIXES; i++) {
        if (i >= cfg->bypass_prefix_count)
            break;
        struct prefix *prefix = &cfg->bypass_prefixes[i];
        if (prefix->family != family)
            continue;
        if (prefix_matches(prefix, destination))
            return 0;
    }
    for (int i = 0; i < MAX_PREFIXES; i++) {
        if (i >= cfg->prefix_count)
            break;
        struct prefix *prefix = &cfg->prefixes[i];
        if (prefix->family != family)
            continue;
        if (prefix_matches(prefix, destination)) {
            found = 1;
            break;
        }
    }
    if (!found)
        return 0;
    if (address_only || !cfg->port_count)
        return 1;
    for (int i = 0; i < MAX_PORTS; i++) {
        if (i >= cfg->port_count)
            break;
        if (cfg->ports[i] == port)
            return 1;
    }
    return 0;
}

#endif
