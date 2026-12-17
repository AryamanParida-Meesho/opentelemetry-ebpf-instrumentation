// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/map_sizing.h>

#include <generictracer/k_tracer_defs.h>

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __type(key, u64);
    __type(value, recv_args_t);
} active_recv_args SEC(".maps");

// The arguments of the read id is in, or NULL. An entry stays for the next read
// of the thread, with no socket in between: adding and deleting one for every
// read costs more than the rest of what their probes do.
static __always_inline recv_args_t *recv_args_of(u64 id) {
    recv_args_t *args = bpf_map_lookup_elem(&active_recv_args, &id);
    return args && args->sock_ptr ? args : NULL;
}

static __always_inline void save_recv_args(u64 id, const recv_args_t *args) {
    recv_args_t *saved = bpf_map_lookup_elem(&active_recv_args, &id);
    if (saved) {
        *saved = *args;
        return;
    }
    bpf_map_update_elem(&active_recv_args, &id, args, BPF_ANY);
}

static __always_inline void drop_recv_args(u64 id) {
    recv_args_t *args = bpf_map_lookup_elem(&active_recv_args, &id);
    if (args) {
        args->sock_ptr = 0;
    }
}
