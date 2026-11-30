// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>

// Value the Node.js agent reports for an outgoing socket used outside any
// request. It overwrites a mapping left by an earlier socket with the same fd
// number, and tells the parent lookup that this call has no request parent.
// Must match noRequestFd in pkg/internal/nodejs/fdextractor.js.
enum { k_nodejs_no_request_fd = 9999 };

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);          // tid | fd
    __type(value, s32);        // fd
    __uint(max_entries, 1000); // 1000 nodejs services, small number, nodejs is single threaded
    __uint(pinning, OBI_PIN_INTERNAL);
} nodejs_fd_map SEC(".maps");
