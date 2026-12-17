// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>
#include <common/globals.h>
#include <common/http_types.h>
#include <common/protocol_defs.h>

#include <maps/ongoing_http2_connections.h>

// Where the bytes of a send or read stand on an HTTP/2 connection whose frames
// are followed from call to call (protocol_http2_walk.h).
enum h2_place : u8 {
    k_h2_place_unknown, // the parsers have to look at them
    k_h2_place_frames,  // they follow the last ones of their direction
    k_h2_place_body,    // and all of them are inside one frame: nothing to read
};

static __always_inline u8 h2_flow_index(const pid_connection_info_t *pid_conn,
                                        u8 direction,
                                        u16 orig_dport) {
    const u8 side = orig_dport == pid_conn->conn.d_port;
    return (side << 1) | (direction == TCP_SEND);
}

// Tells the place of len bytes from TCP sequence seq on, before any is read. Those
// inside a body are behind the connection after this: the caller is done with them.
// Hands over the connection when there is something to walk.
static __always_inline enum h2_place h2_flow_enter(const pid_connection_info_t *pid_conn,
                                                   u8 direction,
                                                   u16 orig_dport,
                                                   u32 seq,
                                                   u32 len,
                                                   http2_conn_info_data_t **walk) {
    if (!g_bpf_loop_enabled) {
        return k_h2_place_unknown;
    }
    http2_conn_info_data_t *conn = bpf_map_lookup_elem(&ongoing_http2_connections, pid_conn);
    if (!conn || (conn->flags & WITH_SSL)) {
        return k_h2_place_unknown;
    }
    h2_flow_t *flow = &conn->flow[h2_flow_index(pid_conn, direction, orig_dport) & k_h2_flows_mask];
    if (!flow->synced || flow->next_seq != seq) {
        return k_h2_place_unknown;
    }
    if (flow->cut || len > flow->skip) {
        *walk = conn;
        return k_h2_place_frames;
    }
    flow->next_seq = seq + len;
    flow->skip -= len;
    return k_h2_place_body;
}

// A send that may have grown on its way, by the headers a sockmap program adds:
// the next bytes of the application start at end_seq, or unsent before what was
// walked when the socket did not take all of it.
static __always_inline void
h2_flow_sent(const pid_connection_info_t *pid_conn, u16 orig_dport, u32 end_seq, u32 unsent) {
    http2_conn_info_data_t *conn = bpf_map_lookup_elem(&ongoing_http2_connections, pid_conn);
    if (!conn) {
        return;
    }
    h2_flow_t *flow = &conn->flow[h2_flow_index(pid_conn, TCP_SEND, orig_dport) & k_h2_flows_mask];
    if (flow->synced) {
        flow->next_seq = end_seq + unsent;
    }
}
