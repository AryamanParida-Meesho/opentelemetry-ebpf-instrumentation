// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>

// What a process was seen to do, so that the probes on its sockets need not
// look in the maps of what it never did. Every program that writes to one of
// these maps sets the flag first, in the context of the process. A flag stays
// set: one that is left over, or of another process in the same slot, only
// costs the lookups it would have saved.
enum process_use : u64 {
    k_uses_tls = 1 << 0,               // active_ssl_*_args, active_ssl_connections
    k_uses_java_threads = 1 << 1,      // java_tasks, java_vt_threads
    k_uses_nodejs = 1 << 2,            // nodejs_fd_map, node_manual_ctx_shadow
    k_uses_python = 1 << 3,            // python_thread_state
    k_uses_nginx = 1 << 4,             // nginx_upstream
    k_uses_puma = 1 << 5,              // puma_worker_tasks
    k_uses_delayed_responses = 1 << 6, // http_info_t.delayed
    k_uses_resp = 1 << 7,              // ongoing_tcp_req with tcp_req_t.resp
};

enum { k_process_uses_slots = 1 << 14 };

// Must be OBI_PIN_INTERNAL: the maps it speaks for are, and are read from other
// BPF objects.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32); // the process id, cut to the number of slots
    __type(value, u64);
    __uint(max_entries, k_process_uses_slots);
    __uint(pinning, OBI_PIN_INTERNAL);
} process_uses SEC(".maps");

static __always_inline u64 *uses_of_process(u32 pid) {
    const u32 slot = pid & (k_process_uses_slots - 1);
    return bpf_map_lookup_elem(&process_uses, &slot);
}

static __always_inline bool process_uses_any_of(u32 pid, u64 uses) {
    const u64 *seen = uses_of_process(pid);
    return !seen || (*seen & uses);
}

// Only for programs that run in the context of the process. What a packet runs
// asks with the pid of its connection: another process may be on the CPU, and
// socket filters may not ask who is before 6.10.
static __always_inline bool process_uses_any(u64 uses) {
    return process_uses_any_of(bpf_get_current_pid_tgid() >> 32, uses);
}

static __always_inline void note_process_use(u64 use) {
    u64 *seen = uses_of_process(bpf_get_current_pid_tgid() >> 32);
    if (seen && !(*seen & use)) {
        __sync_fetch_and_or(seen, use);
    }
}
