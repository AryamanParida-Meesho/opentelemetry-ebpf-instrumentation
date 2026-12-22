// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

// GoroutineFunc is a function that a go statement of the executable starts, or that such a function is given to run.
type GoroutineFunc struct {
	Entry uint64
	// TakesJobs is set for a function that loops over work other goroutines hand it, and for one whose code does not
	// show that it doesn't.
	TakesJobs bool
	// Given has a bit for each word of the function's closure, starting after its code address, that holds a func
	// value the function calls.
	Given uint16
}
