// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// With OTEL_EBPF_EVENT_TYPE_LOG=true, every 10 s the log says how many records of
// each event type, and how many bytes, the ring buffers delivered.
var (
	eventTypeLog                  = eventTypeLogOn()
	eventTypeCount, eventTypeSize [256]atomic.Uint64
)

func eventTypeLogOn() bool {
	on, _ := strconv.ParseBool(os.Getenv("OTEL_EBPF_EVENT_TYPE_LOG"))
	if on {
		go logEventTypes(10 * time.Second)
	}
	return on
}

func countEventType(sample []byte) {
	if !eventTypeLog || len(sample) == 0 {
		return
	}
	eventTypeCount[sample[0]].Add(1)
	eventTypeSize[sample[0]].Add(uint64(len(sample)))
}

func logEventTypes(every time.Duration) {
	var lastN, lastB [256]uint64
	for range time.Tick(every) {
		var sb strings.Builder
		for t := range eventTypeCount {
			n, b := eventTypeCount[t].Load(), eventTypeSize[t].Load()
			if dn := n - lastN[t]; dn > 0 {
				fmt.Fprintf(&sb, " %d:%d/%d", t, dn, b-lastB[t])
			}
			lastN[t], lastB[t] = n, b
		}
		slog.Info("event types (type:count/bytes)", "every", every, "types", sb.String())
	}
}
