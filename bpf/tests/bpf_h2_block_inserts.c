// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline long bpf_loop(unsigned int nr_loops,
                            int (*callback_fn)(unsigned int, void *),
                            void *callback_ctx,
                            unsigned long long flags) {
    (void)flags;
    for (unsigned int i = 0; i < nr_loops; i++) {
        if (callback_fn(i, callback_ctx)) {
            break;
        }
    }
    return 0;
}

#include <bpfcore/bpf_helpers.h>
#undef SEC
#define SEC(name)

#include <common/h2_block_inserts.h>

static unsigned char mem[k_large_buf_max_size] __attribute__((aligned(8)));
enum { k_off = 600 }; // a frame starts inside the scratch, after the event

static void *scratch(void *map, const void *key) {
    (void)map;
    (void)key;
    return mem;
}

static void check(const char *name,
                  const unsigned char *block,
                  u32 len,
                  u8 flags,
                  u32 held,
                  bool want_ok,
                  u32 want) {
    memset(mem, 0xff, sizeof(mem));
    memcpy(&mem[k_off + k_h2_frame_header_len], block, len);
    bool ok = !want_ok;
    const u32 got = h2_block_inserts(mem, k_off, len, flags, held, &ok);
    if (ok != want_ok || got != want) {
        fprintf(stderr, "FAIL: %s: want %d/%u, got %d/%u\n", name, want_ok, want, ok, got);
        exit(1);
    }
}

#define CHECK(name, flags, ok, want, ...)                                                          \
    do {                                                                                           \
        const unsigned char block[] = {__VA_ARGS__};                                               \
        check(name, block, sizeof(block), flags, sizeof(block) + k_h2_frame_header_len, ok, want); \
    } while (0)

static void test_representations(void) {
    const u8 end = k_h2_flag_end_headers;
    CHECK("indexed fields insert nothing", end, true, 0, 0x83, 0x86, 0xc0, 0xbf);
    CHECK("an index past the prefix", end, true, 0, 0xff, 0x80, 0x01, 0x83);
    CHECK("a new name and value", end, true, 1, 0x40, 0x02, 'a', 'b', 0x01, 'c');
    CHECK("a known name, new value", end, true, 1, 0x44, 0x82, 0x60, 0x71);
    CHECK("a name index past the prefix", end, true, 1, 0x7f, 0x02, 0x01, 'v');
    CHECK("without indexing", end, true, 0, 0x04, 0x02, '/', 'a');
    CHECK("never indexed", end, true, 0, 0x1f, 0x09, 0x02, 'i', 'd');
    CHECK("mixed", end, true, 2, 0x83, 0x44, 0x01, '/', 0x00, 0x01, 'x', 0x01, 'y', 0x41, 0x01, 'h', 0xbe);
}

static void test_frames(void) {
    CHECK("a padded frame with priority",
          k_h2_flag_end_headers | k_h2_flag_padded | k_h2_flag_priority,
          true,
          1,
          0x03,
          0,
          0,
          0,
          0,
          16,
          0x44,
          0x01,
          '/',
          0x40,
          0x40,
          0x40);
}

static void test_not_counted(void) {
    const u8 end = k_h2_flag_end_headers;
    CHECK("a table size update", end, false, 0, 0x20, 0x44, 0x01, '/');
    CHECK("a string past the end", end, false, 0, 0x44, 0x05, '/');
    CHECK("a length that stops half way", end, false, 0, 0x44, 0x7f);
    CHECK("a name without its value", end, false, 0, 0x40, 0x01, 'a');
    CHECK("an integer that does not end", end, false, 0, 0xff, 0xff, 0xff, 0xff, 0xff);
    CHECK("more padding than payload", end | k_h2_flag_padded, false, 0, 0x09, 0x83);
    CHECK("a block that continues", 0, false, 0, 0x44, 0x01, '/');

    const unsigned char block[] = {0x44, 0x01, '/'};
    check("a frame not held whole", block, sizeof(block), end, sizeof(block), false, 0);
}

static void test_long_block(void) {
    static unsigned char block[k_h2_default_max_frame_size];
    const u32 value = 4000;
    u32 n = 0;
    for (int i = 0; i < 4; i++) {
        block[n++] = 0x40;
        block[n++] = 1;
        block[n++] = 'a';
        block[n++] = 0x7f; // 127, then the rest of the length 7 bits at a time
        block[n++] = ((value - 127) & 0x7f) | 0x80;
        block[n++] = (value - 127) >> 7;
        memset(&block[n], 0x40, value);
        n += value;
    }
    check("long values", block, n, k_h2_flag_end_headers, n + k_h2_frame_header_len, true, 4);

    memset(block, 0x83, k_h2_block_steps_max + 1);
    check("more steps than are taken",
          block,
          k_h2_block_steps_max + 1,
          k_h2_flag_end_headers,
          sizeof(block),
          false,
          0);
}

int main(void) {
    bpf_map_lookup_elem_hook = scratch;
    test_representations();
    test_frames();
    test_not_counted();
    test_long_block();
    printf("bpf_h2_block_inserts: all tests passed\n");
    return 0;
}
