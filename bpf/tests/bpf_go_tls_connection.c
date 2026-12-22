// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// common/ssl_connection.h: a TLS connection of Go's crypto/tls stays marked from request to request, so the
// kernel probes leave its ciphertext alone until it closes. A connection an SSL library named by its SSL
// object is unmarked after each request, as another object may use it next.
//
// Run from repo root:
//   make -C bpf/tests bpf_go_tls_connection && bpf/tests/bpf_go_tls_connection

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static void *test_map_lookup(void *map, const void *key);
static long test_map_update(void *map, const void *key, const void *value, u64 flags);
static long test_map_delete(void *map, const void *key);

#define bpf_map_lookup_elem test_map_lookup
#define bpf_map_update_elem test_map_update
#define bpf_map_delete_elem test_map_delete

#include <common/ssl_connection.h>

struct bpf_test_map {
    int id;
};
struct bpf_test_map active_ssl_connections = {.id = 1};

static u64 stored; // active_ssl_connections of the one connection; 0: not in the map
static u64 uses;   // process_uses of its process
static int writes;

static void *test_map_lookup(void *map, const void *key) {
    (void)key;
    if (map == &active_ssl_connections) {
        return stored ? &stored : NULL;
    }
    return map == &process_uses ? &uses : NULL;
}

static long test_map_update(void *map, const void *key, const void *value, u64 flags) {
    (void)key;
    (void)flags;
    if (map == &active_ssl_connections) {
        stored = *(const u64 *)value;
        writes++;
    }
    return 0;
}

static long test_map_delete(void *map, const void *key) {
    (void)key;
    if (map == &active_ssl_connections) {
        stored = 0;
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
    const pid_connection_info_t conn = {.pid = 7};

    expect(!is_ssl_connection(&conn), "a connection starts unmarked");
    mark_go_tls_connection(&conn);
    expect(uses & k_uses_tls, "the process is noted as one that uses TLS");
    expect(is_ssl_connection(&conn), "crypto/tls marks its connection");
    mark_go_tls_connection(&conn);
    expect(writes == 1, "a marked connection is not written again");
    ssl_request_done(&conn);
    expect(is_ssl_connection(&conn), "the mark outlives a request");

    stored = 0x7f0011223344; // an SSL object
    ssl_request_done(&conn);
    expect(!is_ssl_connection(&conn), "a connection of an SSL library is unmarked after a request");

    puts("bpf_go_tls_connection: ok");
    return 0;
}
