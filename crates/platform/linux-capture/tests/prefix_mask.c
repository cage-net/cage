// SPDX-License-Identifier: Apache-2.0
/* clang -O2 -Wall -Werror -fsanitize=undefined prefix_mask.c -o /tmp/prefix-mask-test */
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "../bpf/shared.h"
#include "../bpf/selection.h"

int main(void) {
    struct prefix prefix = {
        .address = {0xa5, 0x5a, 0xff, 0, 0x21, 0x34, 0x56, 0x78,
                    0x87, 0x65, 0x43, 0x21, 0, 0xff, 0x5a, 0xa5},
    };
    unsigned checks = 0;
    for (unsigned bits = 0; bits <= 128; bits++) {
        prefix.bits = bits;
        assert(prefix_matches(&prefix, prefix.address));
        checks++;
        for (unsigned bit = 0; bit < 128; bit++) {
            unsigned char destination[16];
            memcpy(destination, prefix.address, sizeof(destination));
            destination[bit / 8] ^= 1u << (7 - bit % 8);
            assert(prefix_matches(&prefix, destination) == (bit >= bits));
            checks++;
        }
    }
    prefix.bits = 129;
    assert(!prefix_matches(&prefix, prefix.address));
    printf("prefix-mask: %u checks passed\n", checks + 1);
}
