// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/common.h>
#include <common/go_addr_key.h>

#include <gotracer/types/net_args.h>

// Removes the operation this goroutine has in progress and hands the caller its own copy.
// A removed map entry may be reused by another CPU at once, so the copy comes first and
// the entry itself is never used again.
static __always_inline bool
take_net_args(void *ops, const go_addr_key_t *g_key, net_args_t *taken) {
    const net_args_t *args = bpf_map_lookup_elem(ops, g_key);
    if (!args) {
        return false;
    }
    *taken = *args;
    bpf_map_delete_elem(ops, g_key);
    return true;
}
