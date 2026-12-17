// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

#include <common/connection_info.h>
#include <common/tp_info.h>

#include <pid/pid_helpers.h>

// What one send or read holds of HTTP/2, in one event: this header, then items
// in the order their frames came, each aligned to k_http2_batch_align.
typedef struct http2_batch {
    u8 flags; // Must be first
    u8 ssl;
    // the connection's HPACK state, as in http2_grpc_request_t
    u8 hpack_flags;
    u8 req_hpack_gen;
    u8 resp_hpack_gen;
    u8 _pad[3];
    u32 req_hpack_lost;
    u32 resp_hpack_lost;
    pid_info_t pid;
    u32 len; // of the items
    u64 new_conn_id;
} http2_batch_t;

typedef struct http2_batch_item {
    // k_event_type_k_http2_request_headers and _response_headers: a header
    // block, from its HEADERS frame on. k_event_type_k_http2_request: a finished
    // request, an http2_batch_end_t and the request's HEADERS frame as far as
    // it was captured.
    u8 kind;
    u8 type; // of the request, as http2_grpc_request_t's
    u16 len;
    u32 stream_id;
} http2_batch_item_t;

typedef struct http2_batch_end {
    connection_info_t conn_info;
    u32 len;
    u64 start_monotime_ns;
    u64 end_monotime_ns;
    tp_info_t tp;
    u8 parent_status;
    u8 _pad[7];
} http2_batch_end_t;

enum { k_http2_batch_align = 8 };

const http2_batch_t *unused_http2_batch __attribute__((unused));
const http2_batch_item_t *unused_http2_batch_item __attribute__((unused));
const http2_batch_end_t *unused_http2_batch_end __attribute__((unused));
