// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/go_addr_key.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/tp_info.h>

// With OTEL_EBPF_GO_KPROBE_SPANS: the trace context of the kernel-side server span of the HTTP/1
// request a Go goroutine is reading. net/http serves the request on the goroutine that read it, so
// the Go uprobes give the request this span's ids and the calls it makes name it as their parent.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t); // the reading goroutine
    __type(value, tp_info_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} go_kernel_server_tp SEC(".maps");
