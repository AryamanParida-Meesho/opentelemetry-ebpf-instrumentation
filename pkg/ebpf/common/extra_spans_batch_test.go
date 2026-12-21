// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

// Without collection, extra spans are sent on their own, as a copy the
// caller's scratch can't change.
func TestEmitBatchSpansSendsACopy(t *testing.T) {
	parseCtx := NewEBPFParseContext(nil, nil, nil)
	var sent [][]request.Span
	parseCtx.emitSpans = func(spans []request.Span) { sent = append(sent, spans) }

	scratch := []request.Span{{Path: "/a"}, {Path: "/b"}}
	parseCtx.emitBatchSpans(scratch)
	scratch[0].Path = "/changed"

	require.Len(t, sent, 1)
	assert.Equal(t, "/a", sent[0][0].Path)
	assert.Equal(t, "/b", sent[0][1].Path)
	assert.Empty(t, parseCtx.ExtraSpans())
}

// With collection, extra spans wait for ExtraSpans, which hands each over once.
func TestEmitBatchSpansWaitsWhenCollected(t *testing.T) {
	parseCtx := NewEBPFParseContext(nil, nil, nil)
	var sent [][]request.Span
	parseCtx.emitSpans = func(spans []request.Span) { sent = append(sent, spans) }
	parseCtx.CollectExtraSpans()

	scratch := []request.Span{{Path: "/a"}}
	parseCtx.emitBatchSpans(scratch)
	scratch[0].Path = "/changed"
	parseCtx.emitBatchSpans([]request.Span{{Path: "/b"}, {Path: "/c"}})

	assert.Empty(t, sent)
	got := parseCtx.ExtraSpans()
	paths := make([]string, 0, len(got))
	for _, s := range got {
		paths = append(paths, s.Path)
	}
	assert.Equal(t, []string{"/a", "/b", "/c"}, paths)
	assert.Empty(t, parseCtx.ExtraSpans())
}

// A tracer that emits nowhere drops extra spans whether it collects them or not.
func TestEmitBatchSpansWithoutReceiver(t *testing.T) {
	parseCtx := NewEBPFParseContext(nil, nil, nil)
	parseCtx.emitSpans = nil
	parseCtx.CollectExtraSpans()
	parseCtx.emitBatchSpans([]request.Span{{Path: "/a"}})
	assert.Empty(t, parseCtx.ExtraSpans())
}
