// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// common/protocol_http2_helpers.h: an HTTP/2 connection opened before the probes is followed from the first request
// seen on it, as TLS or plain. One noted as plain before crypto/tls marked it is corrected by its next request.
//
// Run from repo root:
//   make -C bpf/tests bpf_http2_followed_connection && bpf/tests/bpf_http2_followed_connection

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static u32 next_random = 1;
static inline u32 bpf_get_prandom_u32(void) {
    return next_random++;
}

static void *test_map_lookup(void *map, const void *key);
static long test_map_update(void *map, const void *key, const void *value, u64 flags);
static long test_map_delete(void *map, const void *key);

#define bpf_map_lookup_elem test_map_lookup
#define bpf_map_update_elem test_map_update
#define bpf_map_delete_elem test_map_delete

#include <common/protocol_http2_helpers.h>

struct bpf_test_map {
    int id;
};
struct bpf_test_map active_ssl_connections = {.id = 1};

static http2_conn_info_data_t followed;
static bool present;
static u64 tls_mark;
static int writes;

static void *test_map_lookup(void *map, const void *key) {
    (void)key;
    if (map == &ongoing_http2_connections) {
        return present ? &followed : NULL;
    }
    return map == &active_ssl_connections && tls_mark ? &tls_mark : NULL;
}

static long test_map_update(void *map, const void *key, const void *value, u64 flags) {
    (void)key;
    (void)flags;
    if (map == &ongoing_http2_connections) {
        followed = *(const http2_conn_info_data_t *)value;
        present = true;
        writes++;
    }
    if (map == &active_ssl_connections) {
        tls_mark = *(const u64 *)value;
    }
    return 0;
}

static long test_map_delete(void *map, const void *key) {
    (void)map;
    (void)key;
    return 0;
}

static void expect(bool ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

int main(void) {
    const pid_connection_info_t none = {.pid = 7};
    pid_connection_info_t conn = {.pid = 7, .conn = {.s_port = 443, .d_port = 5000}};
    conn.conn.s_addr[15] = 1;
    conn.conn.d_addr[15] = 2;

    follow_http2_connection(&none);
    expect(!present, "a connection without addresses is not followed");

    follow_http2_connection(&conn);
    expect(present && !(followed.flags & WITH_SSL), "an unmarked connection is followed as plain");
    const u64 id = followed.id;
    follow_http2_connection(&conn);
    expect(writes == 1 && followed.id == id, "a followed connection keeps its id");

    mark_go_tls_connection(&conn);
    follow_http2_connection(&conn);
    expect(writes == 2 && (followed.flags & WITH_SSL), "the next request makes it a TLS one");
    follow_http2_connection(&conn);
    expect(writes == 2, "and it stays that way");

    printf("PASS\n");
    return 0;
}
