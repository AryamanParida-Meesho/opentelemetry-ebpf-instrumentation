// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

volatile const bool g_bpf_debug = false;
volatile const bool g_bpf_traceparent_enabled = false;
// Meesho fork (alias patch): scan HTTP/1 server responses for an app-echoed
// "traceresponse" header and adopt its trace id for the server span.
volatile const bool g_bpf_traceresponse_enabled = false;
volatile const bool g_bpf_header_propagation = false;
volatile const bool g_bpf_probe_write_user_enabled = false;
volatile const bool g_bpf_java_http1_enabled = false;
volatile const bool g_bpf_loop_enabled = false;
volatile const u8 g_go_h2_write_fail_step = 0;
volatile const bool g_traces_ctx_v1_enabled = false;
// Meesho fork: append every HTTP/2 header block that outgrows the inline
// capture to its header event, not just a connection's first one.
volatile const bool g_h2_whole_header_blocks = false;
// Test option (OTEL_EBPF_GO_KPROBE_SPANS): kernel-side client requests of Go processes that carry no trace
// id on the wire take their parent from the calling goroutine (find_parent_trace)
volatile const bool g_go_kprobe_goroutines = false;
