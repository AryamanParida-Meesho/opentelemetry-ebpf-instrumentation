// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/tp_info.h>

// With OTEL_EBPF_GO_KPROBE_SPANS: the trace context the Go uprobes wrote into an HTTP/1 request, by its span id.
// net/http sends the request from its connection's goroutine, so the header is what tells whose call it is.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // span id on the wire
    __type(value, tp_info_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} go_client_calls SEC(".maps");
