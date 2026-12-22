
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>
#include <common/protocol_defs.h>
#include <common/ssl_connection.h>

#include <maps/ongoing_http2_connections.h>

static __always_inline u8 already_tracked_http2(const pid_connection_info_t *p_conn) {
    http2_conn_info_data_t *http2_info = bpf_map_lookup_elem(&ongoing_http2_connections, p_conn);
    return http2_info != 0;
}

// Known TLS HTTP/2 conns — on-the-wire payload is ciphertext, never sniff or inject
static __always_inline u8 already_tracked_ssl_http2(const pid_connection_info_t *p_conn) {
    http2_conn_info_data_t *h2 = bpf_map_lookup_elem(&ongoing_http2_connections, p_conn);
    return h2 && (h2->flags & WITH_SSL);
}

// A Go server names a request's connection as HTTP/2: its frames are read from here on. Told so, a connection opened
// before the probes were attached needs no read that starts and ends with whole frames to be recognized. It lacks the
// flag of a new connection, as header blocks may have gone by unread. A connection is known to be TLS from its first
// read or write, which may come after its first request here: the next request then sets that right.
static __always_inline void follow_http2_connection(const pid_connection_info_t *p_conn) {
    if (is_empty_connection_info(&p_conn->conn)) {
        return;
    }
    const u8 ssl = is_ssl_connection(p_conn) ? WITH_SSL : NO_SSL;
    const http2_conn_info_data_t *known = bpf_map_lookup_elem(&ongoing_http2_connections, p_conn);
    if (known && (known->flags & WITH_SSL) == ssl) {
        return;
    }
    http2_conn_info_data_t data = {
        .id = ((u64)bpf_get_prandom_u32() << 32) | ((u32)p_conn->conn.d_port << 16) |
              p_conn->conn.s_port,
        .flags = ssl,
    };
    bpf_map_update_elem(&ongoing_http2_connections, p_conn, &data, BPF_ANY);
}
