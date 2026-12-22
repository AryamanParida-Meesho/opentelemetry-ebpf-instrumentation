// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import "os"

// GoKprobeSpans (env OTEL_EBPF_GO_KPROBE_SPANS=true): the kernel probes make the spans of Go programs, and the
// Go probes only tell which request a call belongs to. Every tracer whose BPF programs look up the request of a
// call takes it as the constant g_go_kprobe_goroutines, so that they all follow the goroutine, never the thread.
var GoKprobeSpans = os.Getenv("OTEL_EBPF_GO_KPROBE_SPANS") == "true"
