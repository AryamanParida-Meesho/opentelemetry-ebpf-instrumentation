// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// gotracer/go_http_client_request.h: the HTTP/2 client writes a request's headers on a goroutine of its own, and
// the request belongs to the nearest goroutine that one comes from. Go reuses goroutine addresses, so a call
// recorded before a goroutine was created is never taken for one of its own.
//
// Run from repo root:
//   make -C bpf/tests bpf_go_client_request_owner && bpf/tests/bpf_go_client_request_owner

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static inline u32 bpf_get_prandom_u32(void) {
    return 0x5a5a5a5a;
}

static inline long bpf_loop(u32 nr_loops, void *cb, void *ctx, u64 flags) {
    return 0;
}

struct pt_regs {
    u64 bx;
};

struct super_block {
    u32 s_dev;
};

struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
};

struct mm_struct {
    struct file *exe_file;
};

#define GO_PARAM2(x) ((void *)(x)->bx)

static void *test_map_lookup(void *map, const void *key);

#include <gotracer/go_common.h>
#include <maps/go_ongoing_http_client_requests.h>

#define bpf_map_lookup_elem test_map_lookup

#include <gotracer/go_http_client_request.h>

enum { k_goroutines = 10 };
static goroutine_metadata created[k_goroutines];   // timestamp 0: not known
static http_func_invocation_t calls[k_goroutines]; // start 0: none recorded

static void *test_map_lookup(void *map, const void *key) {
    const u64 g = ((const go_addr_key_t *)key)->addr;
    if (g >= k_goroutines) {
        return NULL;
    }
    if (map == &ongoing_goroutines) {
        return created[g].timestamp ? &created[g] : NULL;
    }
    if (map == &go_ongoing_http_client_requests) {
        return calls[g].start_monotime_ns ? &calls[g] : NULL;
    }
    return NULL;
}

static void expect(bool ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

static void goroutine(u64 g, u64 parent, u64 at) {
    created[g] = (goroutine_metadata){.timestamp = at, .parent = {.pid = 1, .addr = parent}};
}

int main(void) {
    const go_addr_key_t writer = {.pid = 1, .addr = 3};
    go_addr_key_t owner = {};

    expect(!find_http_client_request_key(&writer, &owner), "an unknown goroutine owns no request");

    goroutine(1, 9, 100);
    goroutine(3, 1, 300);
    calls[1].start_monotime_ns = 200;
    expect(find_http_client_request_key(&writer, &owner) && owner.addr == 1,
           "the request is the one of the goroutine that started the writer");

    calls[3].start_monotime_ns = 250; // left by the goroutine that had this address before
    expect(find_http_client_request_key(&writer, &owner) && owner.addr == 1,
           "a call from before the writer was created is not the writer's");

    calls[3].start_monotime_ns = 300;
    expect(find_http_client_request_key(&writer, &owner) && owner.addr == 3,
           "a call the writer makes itself is its own");

    calls[3].start_monotime_ns = 0;
    created[1].timestamp = 201;
    expect(!find_http_client_request_key(&writer, &owner),
           "no goroutine in the line made a call within its lifetime");

    printf("PASS\n");
    return 0;
}
