// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/map_sizing.h>

// A send on an HTTP/2 connection whose socket is in a sockmap. What reaches
// tcp_sendmsg from there are pages with at most a copy of their first bytes
// (msg_buffers), so this keeps where the bytes of the application are.
typedef struct sockmap_send {
    u64 sock_ptr;
    u64 src;  // the bytes, or the iovec array when segs is set
    u32 segs; // iovec segments
    u32 size;
    u32 seq; // TCP sequence the send starts at
    u8 walked;
    u8 _pad[3];
} sockmap_send_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __type(key, u64); // pid_tid
    __type(value, sockmap_send_t);
} sockmap_sends SEC(".maps");
