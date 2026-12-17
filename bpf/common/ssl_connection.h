// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>

#include <maps/active_ssl_connections.h>
#include <maps/process_uses.h>

static __always_inline u64 *is_ssl_connection(const pid_connection_info_t *conn) {
    // of the connection: a sk_msg program may run outside of its process
    if (!process_uses_any_of(conn->pid, k_uses_tls)) {
        return NULL;
    }
    return (u64 *)bpf_map_lookup_elem(&active_ssl_connections, conn);
}
