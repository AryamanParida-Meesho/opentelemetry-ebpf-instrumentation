// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package metric

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
)

// collectSum returns the data points of the only sum the reader holds, keyed
// by their attribute sets.
func collectSum(t *testing.T, reader *ManualReader) map[attribute.Distinct]int64 {
	t.Helper()
	var data metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &data))
	require.Len(t, data.ScopeMetrics, 1)
	require.Len(t, data.ScopeMetrics[0].Metrics, 1)
	sum, ok := data.ScopeMetrics[0].Metrics[0].Data.(metricdata.Sum[int64])
	require.True(t, ok)
	points := map[attribute.Distinct]int64{}
	for _, dp := range sum.DataPoints {
		points[dp.Attributes.Equivalent()] = dp.Value
	}
	return points
}

func TestAddSetRecordsAsAddWithAttributeSet(t *testing.T) {
	sets := []attribute.Set{
		attribute.NewSet(attribute.String("service", "a"), attribute.String("route", "/x")),
		attribute.NewSet(attribute.String("service", "b")),
		attribute.NewSet(),
		{}, // the zero set, as a record with no attributes may carry
	}

	addReader := NewManualReader()
	addCounter, err := NewMeterProvider(WithReader(addReader)).Meter("m").Int64Counter("calls")
	require.NoError(t, err)
	setReader := NewManualReader()
	setCounter, err := NewMeterProvider(WithReader(setReader)).Meter("m").Int64Counter("calls")
	require.NoError(t, err)

	adder, ok := setCounter.(interface {
		AddSet(ctx context.Context, incr int64, set attribute.Set)
	})
	require.True(t, ok, "the SDK counter takes attribute sets")

	for i, set := range sets {
		for n := 0; n <= i; n++ {
			addCounter.Add(t.Context(), int64(n+1), metric.WithAttributeSet(set))
			adder.AddSet(t.Context(), int64(n+1), set)
		}
	}

	want := collectSum(t, addReader)
	require.Len(t, want, 3, "the empty and zero sets are one series")
	require.Equal(t, want, collectSum(t, setReader))
}

func BenchmarkCounterAdd(b *testing.B) {
	set := attribute.NewSet(attribute.String("service", "a"), attribute.String("route", "/x"))
	counter, err := NewMeterProvider(WithReader(NewManualReader())).Meter("m").Int64Counter("calls")
	require.NoError(b, err)
	ctx := context.Background()
	b.Run("Add", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			counter.Add(ctx, 1, metric.WithAttributeSet(set))
		}
	})
	b.Run("AddSet", func(b *testing.B) {
		adder := counter.(interface {
			AddSet(ctx context.Context, incr int64, set attribute.Set)
		})
		b.ReportAllocs()
		for b.Loop() {
			adder.AddSet(ctx, 1, set)
		}
	})
}
