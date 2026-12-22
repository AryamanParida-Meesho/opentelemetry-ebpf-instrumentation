// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// gotracer/maps/take_net_args.h: a finished read is handed over as a copy, so it keeps its own connection
// and buffer when another CPU reuses the removed map entry.
//
// Run from repo root:
//   make -C bpf/tests bpf_go_taken_operation && bpf/tests/bpf_go_taken_operation

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static void *test_map_lookup(void *map, const void *key);
static long test_map_delete(void *map, const void *key);

#define bpf_map_lookup_elem test_map_lookup
#define bpf_map_delete_elem test_map_delete

#include <gotracer/maps/take_net_args.h>

static net_args_t entry;
static bool present;
static int ops;

static void *test_map_lookup(void *map, const void *key) {
    (void)key;
    return map == &ops && present ? &entry : NULL;
}

// The entry goes to another goroutine's read as soon as it is removed.
static long test_map_delete(void *map, const void *key) {
    (void)key;
    if (map == &ops) {
        present = false;
        entry = (net_args_t){.byte_ptr = 0xbbbb, .p_conn = {.conn = {.s_port = 9, .d_port = 8}}};
    }
    return 0;
}

static void expect(bool ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

int main(void) {
    const go_addr_key_t g_key = {.addr = 1};
    net_args_t taken = {};

    expect(!take_net_args(&ops, &g_key, &taken), "nothing in progress, nothing taken");

    entry = (net_args_t){.byte_ptr = 0xaaaa,
                         .p_conn = {.pid = 7, .conn = {.s_port = 443, .d_port = 5000}}};
    present = true;
    expect(take_net_args(&ops, &g_key, &taken), "the read in progress is taken");
    expect(!present, "it is no longer in progress");
    expect(taken.byte_ptr == 0xaaaa, "it keeps its own buffer");
    expect(taken.p_conn.pid == 7 && taken.p_conn.conn.s_port == 443 &&
               taken.p_conn.conn.d_port == 5000,
           "it keeps its own connection");
    expect(!take_net_args(&ops, &g_key, &taken), "it is taken once");

    printf("ok\n");
    return 0;
}
