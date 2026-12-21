// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// Spans the filter drops leave no gap in a batch, and the spans it keeps
// arrive in order, whether the filter keeps them in place or in a new slice.
func TestForwardRingbuf_FilterInsideFullBatches(t *testing.T) {
	keepEven := func(spans []request.Span) []request.Span {
		out := spans[:0]
		for i := range spans {
			if spans[i].ContentLength%2 == 0 {
				out = append(out, spans[i])
			}
		}
		return out
	}
	keepEvenCopy := func(spans []request.Span) []request.Span {
		var out []request.Span
		for i := range spans {
			if spans[i].ContentLength%2 == 0 {
				out = append(out, spans[i])
			}
		}
		return out
	}
	for name, filter := range map[string]func([]request.Span) []request.Span{"in place": keepEven, "new slice": keepEvenCopy} {
		t.Run(name, func(t *testing.T) {
			ringBuf := replaceTestRingBuf()
			queue := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(100))
			forwarded := queue.Subscribe()

			validPIDs := TestPidsFilter{services: map[app.PID]svc.Attrs{}}
			cfg := &config.EBPFTracer{BatchLength: 10, BatchTimeout: 20 * time.Millisecond}
			go ForwardRingbufWithDrainContext(
				cfg,
				0,
				nil,
				func(_ context.Context, r *ringbuf.Record) (request.Span, bool, error) {
					return ReadBPFTraceAsSpan(nil, cfg, r, &validPIDs)
				},
				filter,
				slog.With("test", t.Name()),
				&metricsReporter{},
			)(t.Context(), queue)

			get := [7]byte{'G', 'E', 'T', 0, 0, 0, 0}
			const sent = 45
			for i := range sent {
				tr := HTTPRequestTrace{Type: 1, Method: get, ContentLength: int64(i)}
				tr.Pid.HostPid = 1
				ringBuf.events <- tr
			}

			var got []int64
			for len(got) < (sent+1)/2 {
				batch := testutil.ReadChannel(t, forwarded, testTimeout)
				require.LessOrEqual(t, len(batch), cfg.BatchLength)
				for i := range batch {
					got = append(got, batch[i].ContentLength)
				}
			}
			want := make([]int64, 0, (sent+1)/2)
			for i := int64(0); i < sent; i += 2 {
				want = append(want, i)
			}
			require.Equal(t, want, got)
		})
	}
}
