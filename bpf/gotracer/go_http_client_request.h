// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/go_addr_key.h>

#include <gotracer/go_common.h>

#include <maps/go_ongoing_http_client_requests.h>

// The goroutine whose client request writer_key writes: its own, or the one of the nearest goroutine it comes from.
// A request counts when its call began within the lifetime of the goroutine: Go reuses the address of one that ended,
// and the record of its last call may still be there.
static __always_inline bool find_http_client_request_key(const go_addr_key_t *writer_key,
                                                         go_addr_key_t *request_key) {
    enum { k_max_parent_depth = 6 };
    go_addr_key_t candidate = *writer_key;

    for (u8 attempts = 0; attempts < k_max_parent_depth; attempts++) {
        const goroutine_metadata *metadata = bpf_map_lookup_elem(&ongoing_goroutines, &candidate);
        if (!metadata) {
            return false;
        }

        const http_func_invocation_t *invocation =
            bpf_map_lookup_elem(&go_ongoing_http_client_requests, &candidate);
        if (invocation && invocation->start_monotime_ns >= metadata->timestamp) {
            *request_key = candidate;
            return true;
        }
        candidate = metadata->parent;
    }

    return false;
}
