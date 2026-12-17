// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

// Where the walk of one direction of a connection's bytes stands, seen from one
// of its ends: a process that calls itself holds both.
typedef struct h2_flow {
    u32 next_seq; // TCP sequence the next bytes start at
    u32 skip;     // bytes left of a frame the last send or read ended inside of
    u8 synced;    // next_seq and skip are known
    u8 cut;       // a frame that was cut waits in h2_cut_frames
    u8 _pad[2];
} h2_flow_t;

enum { k_h2_flows = 4, k_h2_flows_mask = k_h2_flows - 1 };

typedef struct http2_conn_info_data {
    u64 id;
    u8 flags;
    // poisoning generations: 0 = never poisoned, bumped on every new gap
    u8 req_hpack_poisoned;
    u8 resp_hpack_poisoned;
    u8 req_flows; // bit per flow that carries requests
    // entries inserted by header blocks whose event was dropped
    u32 req_hpack_lost;
    u32 resp_hpack_lost;
    h2_flow_t flow[k_h2_flows];
    u8 _pad[4];
} http2_conn_info_data_t;
