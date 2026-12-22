// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>

#include <maps/active_ssl_connections.h>
#include <maps/process_uses.h>

// What active_ssl_connections holds for a TLS connection of Go's crypto/tls. No SSL object stands for it, and it
// stays TLS from request to request until it closes.
enum { k_go_tls_conn = 1 };

static __always_inline u64 *is_ssl_connection(const pid_connection_info_t *conn) {
    // of the connection: a sk_msg program may run outside of its process
    if (!process_uses_any_of(conn->pid, k_uses_tls)) {
        return NULL;
    }
    return (u64 *)bpf_map_lookup_elem(&active_ssl_connections, conn);
}

static __always_inline void mark_go_tls_connection(const pid_connection_info_t *conn) {
    if (is_ssl_connection(conn)) {
        return;
    }
    const u64 go_tls = k_go_tls_conn;
    note_process_use(k_uses_tls);
    bpf_map_update_elem(&active_ssl_connections, conn, &go_tls, BPF_ANY);
}

// A request on the connection is over.
static __always_inline void ssl_request_done(const pid_connection_info_t *conn) {
    const u64 *ssl = bpf_map_lookup_elem(&active_ssl_connections, conn);
    if (ssl && *ssl != k_go_tls_conn) {
        bpf_map_delete_elem(&active_ssl_connections, conn);
    }
}
