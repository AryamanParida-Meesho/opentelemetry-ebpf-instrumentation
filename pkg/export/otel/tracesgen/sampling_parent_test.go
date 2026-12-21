// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracesgen

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	trace2 "go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/services"
)

// For every sampler the configuration builds, every trace flags value and
// parents both exact and conditional, the shared parent context gives the
// decision the span's own parent context gives.
func TestSharedParentContextDecidesAsTheSpansOwn(t *testing.T) {
	configs := []services.SamplerConfig{
		{Name: services.SamplerAlwaysOn},
		{Name: services.SamplerAlwaysOff},
		{Name: services.SamplerTraceIDRatio, Arg: "0.3"},
		{Name: services.SamplerParentBasedAlwaysOn},
		{Name: services.SamplerParentBasedAlwaysOff},
		{Name: services.SamplerParentBasedTraceIDRatio, Arg: "0.3"},
		{},
	}
	for _, cfg := range configs {
		sampler := cfg.Implementation()
		require.True(t, readsOnlyParentFlags(sampler), "sampler %q", cfg.Name)
		for flags := range 256 {
			for i := range 16 {
				var tid trace2.TraceID
				binary.BigEndian.PutUint64(tid[:8], uint64(i)*0x9e3779b97f4a7c15)
				binary.BigEndian.PutUint64(tid[8:], uint64(i)*0xbf58476d1ce4e5b9)
				span := request.Span{TraceID: tid, SpanID: trace2.SpanID{7: byte(i + 1)}, TraceFlags: uint8(flags)}
				if i%2 == 0 {
					span.ParentSpanID = trace2.SpanID{0: byte(i + 1)}
				} else {
					span.ParentConditional = true
				}

				decide := func(flagsOnly bool) sdktrace.SamplingResult {
					return sampler.ShouldSample(sdktrace.SamplingParameters{
						ParentContext: samplingParentContext(t.Context(), &span, flagsOnly),
						TraceID:       span.TraceID,
						Kind:          trace2.SpanKindServer,
					})
				}
				want, got := decide(false), decide(true)
				assert.Equal(t, want.Decision, got.Decision, "sampler %q flags %d span %d", cfg.Name, flags, i)
				assert.Equal(t, want.Tracestate.String(), got.Tracestate.String())
			}
		}
	}
}

// Without a parent, the sampler gets the context it was given.
func TestSharedParentContextOnlyForParentedSpans(t *testing.T) {
	ctx := t.Context()
	span := request.Span{TraceID: trace2.TraceID{0: 1}, SpanID: trace2.SpanID{0: 1}, TraceFlags: 1}
	assert.Equal(t, ctx, samplingParentContext(ctx, &span, true))
	assert.False(t, trace2.SpanContextFromContext(samplingParentContext(ctx, &span, true)).IsValid())
}

// A sampler that does not declare it reads only the parent's flags still gets
// the span's own parent.
func TestOtherSamplersGetTheSpansOwnParent(t *testing.T) {
	assert.False(t, readsOnlyParentFlags(sdktrace.ParentBased(sdktrace.AlwaysSample())))

	span := request.Span{
		TraceID:      trace2.TraceID{0: 9},
		SpanID:       trace2.SpanID{0: 2},
		ParentSpanID: trace2.SpanID{0: 3},
		TraceFlags:   1,
	}
	parent := trace2.SpanContextFromContext(samplingParentContext(t.Context(), &span, false))
	assert.Equal(t, span.TraceID, parent.TraceID())
	assert.Equal(t, span.ParentSpanID, parent.SpanID())
	assert.True(t, parent.IsRemote())
	assert.True(t, parent.IsSampled())
}
