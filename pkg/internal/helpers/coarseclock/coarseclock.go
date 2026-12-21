// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package coarseclock gives the time to code that stamps every event with it
// but compares the stamps only with spans of seconds or more, such as expiry
// times and waits. A reading is an atomic load instead of a clock read.
package coarseclock // import "go.opentelemetry.io/obi/pkg/internal/helpers/coarseclock"

import (
	"sync"
	"sync/atomic"
	"time"
)

// Resolution is how far behind the actual time Now may be.
const Resolution = 10 * time.Millisecond

var (
	nanos atomic.Int64
	once  sync.Once
)

// Now returns the current time, at most Resolution behind. The result carries
// no monotonic clock reading, so durations measured with it follow the wall
// clock.
func Now() time.Time {
	once.Do(start)
	return time.Unix(0, nanos.Load())
}

// start sets the time and keeps it current for the life of the process.
func start() {
	nanos.Store(time.Now().UnixNano())
	go func() {
		ticker := time.NewTicker(Resolution)
		for now := range ticker.C {
			nanos.Store(now.UnixNano())
		}
	}()
}
