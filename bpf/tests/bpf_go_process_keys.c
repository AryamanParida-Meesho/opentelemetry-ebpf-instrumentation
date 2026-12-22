// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Processes that run the same program have objects at the same addresses. The Go maps keyed by an address name
// the process too, so each process reads back what it stored: the connection of a net/http persistConn, the
// stream of an HTTP/2 framer. A request is recorded for its goroutine once every probe of its executable is
// attached.
//
// Run from repo root:
//   make -C bpf/tests bpf_go_process_keys && bpf/tests/bpf_go_process_keys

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
static long test_map_update(void *map, const void *key, const void *value, u64 flags);
static long test_map_delete(void *map, const void *key);

#include <gotracer/go_common.h>
#include <gotracer/types/stream_key.h>

#define bpf_map_lookup_elem test_map_lookup
#define bpf_map_update_elem test_map_update
#define bpf_map_delete_elem test_map_delete

#include <gotracer/maps/go_persist_conn.h>

static void expect(bool ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

// a small map per table: 16-byte key, value of up to 64 bytes
enum { k_entries = 8, k_key = sizeof(go_addr_key_t) };
typedef struct entry {
    void *map;
    unsigned char key[k_key];
    unsigned char value[64];
} entry_t;
static entry_t entries[k_entries];

static size_t value_size(const void *map) {
    return map == &go_persist_conn_info ? sizeof(connection_info_t) : sizeof(u64);
}

static entry_t *find(void *map, const void *key) {
    for (int i = 0; i < k_entries; i++) {
        if (entries[i].map == map && memcmp(entries[i].key, key, k_key) == 0) {
            return &entries[i];
        }
    }
    return NULL;
}

static void *test_map_lookup(void *map, const void *key) {
    entry_t *e = find(map, key);
    return e ? e->value : NULL;
}

static long test_map_update(void *map, const void *key, const void *value, u64 flags) {
    (void)flags;
    if (map == &handled_by_go_conn) {
        return 0;
    }
    entry_t *e = find(map, key);
    for (int i = 0; !e && i < k_entries; i++) {
        e = entries[i].map ? NULL : &entries[i];
    }
    expect(e != NULL, "the test's maps hold every entry");
    e->map = map;
    memcpy(e->key, key, k_key);
    memcpy(e->value, value, value_size(map));
    return 0;
}

static long test_map_delete(void *map, const void *key) {
    entry_t *e = find(map, key);
    if (e) {
        e->map = NULL;
    }
    return 0;
}

static void test_persist_conn(void) {
    enum { k_goroutine = 0x1000, k_persist_conn = 0x2000 };
    const go_addr_key_t one = {.pid = 1, .addr = k_goroutine};
    const go_addr_key_t two = {.pid = 2, .addr = k_goroutine};
    const connection_info_t conn_one = {.s_port = 40001, .d_port = 80};
    const connection_info_t conn_two = {.s_port = 40002, .d_port = 80};

    store_persist_conn_request(&one, k_persist_conn);
    store_persist_conn_request(&two, k_persist_conn);
    store_persist_conn_writer(&one, k_persist_conn);
    store_persist_conn_writer(&two, k_persist_conn);
    persist_conn_publish(&one, &conn_one);
    expect(persist_conn_lookup(&two) == NULL,
           "a persistConn of another process has no connection yet");
    persist_conn_publish(&two, &conn_two);

    const connection_info_t *got = persist_conn_lookup(&one);
    expect(got && got->s_port == 40001, "the first process keeps its connection");
    got = persist_conn_lookup(&two);
    expect(got && got->s_port == 40002, "the second process has its own");
}

static void test_stream_key(void) {
    const stream_key_t one = {.conn_ptr = 0x3000, .stream_id = 5, .pid = 1};
    const stream_key_t two = {.conn_ptr = 0x3000, .stream_id = 5, .pid = 2};
    expect(memcmp(&one, &two, sizeof(one)) != 0, "a stream names its process");
    expect(sizeof(stream_key_t) == 16, "a stream key has no padding");
}

static void test_probes_attached(void) {
    off_table_t offsets = {};
    expect(!go_probes_attached(NULL), "an unknown executable records no request");
    expect(!go_probes_attached(&offsets), "nor does one whose probes are being attached");
    offsets.table[_go_probes_attached] = 1;
    expect(go_probes_attached(&offsets), "it does once every probe is attached");
}

int main(void) {
    test_persist_conn();
    test_stream_key();
    test_probes_attached();
    printf("PASS\n");
    return 0;
}
