// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/http_types.h>

static void *test_map_lookup(void *map, const void *key);
#define bpf_map_lookup_elem test_map_lookup

#include <generictracer/h2_flow.h>

enum { k_seq = 1000, k_peer_port = 8080, k_own_port = 41234 };

static const pid_connection_info_t followed = {
    .conn = {.s_port = k_own_port, .d_port = k_peer_port}, .pid = 7};
static http2_conn_info_data_t connection;
static http2_conn_info_data_t *walk; // what h2_flow_enter hands over

static void *test_map_lookup(void *map, const void *key) {
    if (map != &ongoing_http2_connections || memcmp(key, &followed, sizeof(followed)) != 0) {
        return NULL;
    }
    return &connection;
}

static h2_flow_t *setup(u32 skip) {
    g_bpf_loop_enabled = true;
    memset(&connection, 0, sizeof(connection));
    h2_flow_t *sends = &connection.flow[h2_flow_index(&followed, TCP_SEND, k_peer_port)];
    sends->synced = 1;
    sends->next_seq = k_seq;
    sends->skip = skip;
    return sends;
}

static enum h2_place enter(u32 seq, u32 len) {
    walk = NULL;
    return h2_flow_enter(&followed, TCP_SEND, k_peer_port, seq, len, &walk);
}

static void check(const char *name, u32 want, u32 got) {
    if (want != got) {
        fprintf(stderr, "FAIL: %s: want %u, got %u\n", name, want, got);
        exit(1);
    }
}

static void test_body(void) {
    const h2_flow_t *sends = setup(100);
    check("inside a body", k_h2_place_body, enter(k_seq, 60));
    check("nothing to walk", 1, walk == NULL);
    check("the body left", 40, sends->skip);
    check("where the next bytes start", k_seq + 60, sends->next_seq);
    check("to the end of the body", k_h2_place_body, enter(k_seq + 60, 40));
    check("no body left", 0, sends->skip);
    check("after the body", k_h2_place_frames, enter(k_seq + 100, 9));
}

// the walk continues from the state, so finding frames leaves it alone
static void test_frames(void) {
    const h2_flow_t *sends = setup(100);
    check("past the body", k_h2_place_frames, enter(k_seq, 101));
    check("with the connection to walk", 1, walk == &connection);
    check("the body is still to be skipped", 100, sends->skip);
    check("the bytes are still to be walked", k_seq, sends->next_seq);

    setup(0)->cut = 1;
    check("a frame that was cut", k_h2_place_frames, enter(k_seq, 1));
}

static void test_unknown(void) {
    check("followed", k_h2_place_body, (setup(100), enter(k_seq, 60)));
    check("sent again", k_h2_place_unknown, (setup(100), enter(k_seq - 1, 60)));
    check("after a gap", k_h2_place_unknown, (setup(100), enter(k_seq + 1, 60)));

    setup(100)->synced = 0;
    check("lost", k_h2_place_unknown, enter(k_seq, 60));

    setup(100);
    connection.flags = WITH_SSL;
    check("encrypted", k_h2_place_unknown, enter(k_seq, 60));

    setup(100);
    g_bpf_loop_enabled = false;
    check("a kernel without the walk", k_h2_place_unknown, enter(k_seq, 60));

    setup(100);
    pid_connection_info_t other = followed;
    other.pid++;
    check("another process",
          k_h2_place_unknown,
          h2_flow_enter(&other, TCP_SEND, k_peer_port, k_seq, 60, &walk));
}

// a process that calls itself holds both ends, each with two directions
static void test_flows(void) {
    setup(100);
    check("the reads of the same end",
          k_h2_place_unknown,
          h2_flow_enter(&followed, TCP_RECV, k_peer_port, k_seq, 60, &walk));
    check("the sends of the other end",
          k_h2_place_unknown,
          h2_flow_enter(&followed, TCP_SEND, k_own_port, k_seq, 60, &walk));
}

// headers a sockmap program adds move the next send on, what was not sent moves
// it back
static void test_sent(void) {
    h2_flow_t *sends = setup(0);
    sends->next_seq = k_seq + 60;
    h2_flow_sent(&followed, k_peer_port, k_seq + 60 + 68, 0);
    check("it grew", k_h2_place_frames, enter(k_seq + 128, 9));
    check("where it would have started", k_h2_place_unknown, enter(k_seq + 60, 9));

    h2_flow_sent(&followed, k_peer_port, k_seq + 20, 40);
    check("sent in part", k_seq + 60, sends->next_seq);

    setup(0)->synced = 0;
    h2_flow_sent(&followed, k_peer_port, k_seq + 60, 0);
    check("a lost place stays lost", k_seq, sends->next_seq);
}

int main(void) {
    test_body();
    test_frames();
    test_unknown();
    test_flows();
    test_sent();
    printf("bpf_h2_flow: all tests passed\n");
    return 0;
}
