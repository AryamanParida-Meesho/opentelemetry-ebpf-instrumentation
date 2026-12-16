// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

typedef struct http2_conn_info_data {
    u64 id;
    u8 flags;
    // poisoning generations: 0 = never poisoned, bumped on every new gap
    u8 req_hpack_poisoned;
    u8 resp_hpack_poisoned;
    u8 _pad[1];
    // entries inserted by header blocks whose event was dropped
    u32 req_hpack_lost;
    u32 resp_hpack_lost;
    u8 _pad2[4];
} http2_conn_info_data_t;
