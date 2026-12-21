// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package coarseclock

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Now stays within a few resolutions of the actual time and moves with it.
func TestNowFollowsTheClock(t *testing.T) {
	const slack = 5 * Resolution
	for range 20 {
		before := time.Now()
		got := Now()
		after := time.Now()
		assert.False(t, got.After(after), "never ahead of the clock")
		assert.Less(t, before.Sub(got), slack, "at most a few resolutions behind")
		time.Sleep(Resolution / 2)
	}

	first := Now()
	require.Eventually(t, func() bool { return Now().Sub(first) >= 3*Resolution },
		time.Second, time.Millisecond, "keeps moving")
}
