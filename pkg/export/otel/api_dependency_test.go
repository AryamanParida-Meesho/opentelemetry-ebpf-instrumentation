// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	trace2 "go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/otel/metric/embedded"

	instrument "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
)

type fakeCounter struct {
	embedded.Int64Counter
	adds   []map[string]string
	values []int64
}

func (f *fakeCounter) Add(_ context.Context, n int64, opts ...instrument.AddOption) {
	f.values = append(f.values, n)
	labels := map[string]string{}
	cfg := instrument.NewAddConfig(opts)
	set := cfg.Attributes()
	for _, kv := range set.ToSlice() {
		labels[string(kv.Key)] = kv.Value.AsString()
	}
	f.adds = append(f.adds, labels)
}

func (f *fakeCounter) Remove(_ context.Context, _ ...instrument.RemoveOption) {}

func tidN(i int) trace2.TraceID {
	return trace2.TraceID{byte(i), byte(i >> 8), byte(i >> 16), 1}
}
func tid(b byte) trace2.TraceID { return trace2.TraceID{b, 1} }
func sid(b byte) trace2.SpanID  { return trace2.SpanID{b, 1} }
func attrsOf(m map[string]string) attribute.Set {
	kvs := make([]attribute.KeyValue, 0, len(m))
	for k, v := range m {
		kvs = append(kvs, attribute.String(k, v))
	}
	return attribute.NewSet(kvs...)
}

func clientSpan(t trace2.TraceID, name, host string, parented bool) *request.Span {
	s := &request.Span{
		Type:    request.EventTypeHTTPClient,
		Method:  "GET",
		Path:    name,
		Route:   name, // routes decoration runs before the metrics stage
		TraceID: t,
		SpanID:  sid(9),
		Host:    host,
	}
	if parented {
		s.ParentSpanID = sid(7)
	}
	return s
}

func serverSpan(t trace2.TraceID, name string) *request.Span {
	return &request.Span{
		Type:    request.EventTypeHTTP,
		Method:  "POST",
		Path:    name,
		Route:   name,
		TraceID: t,
		SpanID:  sid(7),
	}
}

func newTestTracker() (*apiDepTracker, *fakeCounter, *fakeCounter) {
	tr, c, o, _ := newTestTrackerWithDrops()
	return tr, c, o
}

func newTestTrackerWithDrops() (*apiDepTracker, *fakeCounter, *fakeCounter, *fakeCounter) {
	c, o, d := &fakeCounter{}, &fakeCounter{}, &fakeCounter{}
	return newAPIDepTracker(context.Background(), c, o, d), c, o, d
}

// fakeClock lets tests move the tracker's wall clock.
type fakeClock struct{ t time.Time }

func (f *fakeClock) now() time.Time          { return f.t }
func (f *fakeClock) advance(d time.Duration) { f.t = f.t.Add(d) }

func withClock(tr *apiDepTracker) *fakeClock {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	tr.now = clk.now
	return clk
}

func timed(s *request.Span, start, end int64) *request.Span {
	s.Start, s.End = start, end
	return s
}

// droppedBy sums api_dependency_dropped_total per reason.
func droppedBy(d *fakeCounter) map[string]int64 {
	out := map[string]int64{}
	for i, labels := range d.adds {
		out[labels["reason"]] += d.values[i]
	}
	return out
}

func TestAPIDep_JoinsEgressToEntry(t *testing.T) {
	tr, c, _ := newTestTracker()

	// two egress calls complete first, then the entry span
	tr.Span(clientSpan(tid(1), "/inventory", "svc-b", true))
	tr.Span(clientSpan(tid(1), "/stock", "svc-c", false))
	assert.Empty(t, c.adds, "nothing recorded before the entry span arrives")

	tr.Span(serverSpan(tid(1), "/checkout"))
	require.Len(t, c.adds, 2)
	assert.Equal(t, "POST /checkout", c.adds[0]["entry_api"])
	assert.Equal(t, "GET /inventory", c.adds[0]["dst_api"])
	assert.Equal(t, "svc-b", c.adds[0]["server_address"])
	assert.Equal(t, "w3c", c.adds[0]["parented"])
	assert.Equal(t, "GET /stock", c.adds[1]["dst_api"])
	assert.Equal(t, "inferred", c.adds[1]["parented"])
}

func TestAPIDep_TraceIsolation(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(clientSpan(tid(1), "/a", "x", true))
	tr.Span(clientSpan(tid(2), "/b", "y", true))
	tr.Span(serverSpan(tid(2), "/entry2"))
	require.Len(t, c.adds, 1)
	assert.Equal(t, "GET /b", c.adds[0]["dst_api"])
	// trace 1 still pending; its entry arrives later
	tr.Span(serverSpan(tid(1), "/entry1"))
	require.Len(t, c.adds, 2)
	assert.Equal(t, "GET /a", c.adds[1]["dst_api"])
}

func TestAPIDep_EntryWithoutEgressIsQuiet(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(serverSpan(tid(3), "/lonely"))
	assert.Empty(t, c.adds)
}

func TestAPIDep_PendingTraceCapEvictsOldest(t *testing.T) {
	tr, c, _ := newTestTracker()
	for i := 0; i < apiDepMaxPendingTraces+1; i++ {
		tr.Span(clientSpan(tidN(i), "/x", "h", true))
	}
	// oldest trace evicted: its entry span now joins nothing
	tr.Span(serverSpan(tidN(0), "/entry"))
	assert.Empty(t, c.adds)
	// newest trace still pending and flushable
	tr.Span(serverSpan(tidN(apiDepMaxPendingTraces), "/entry"))
	assert.Len(t, c.adds, 1)
}

func TestAPIDep_PairCapOverflows(t *testing.T) {
	tr, c, o := newTestTracker()
	for i := 0; i <= apiDepMaxPairs; i++ {
		id := tidN(i + 1000000)
		tr.Span(clientSpan(id, string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+string(rune('a'+(i/676)%26)), "h", true))
		tr.Span(serverSpan(id, "/entry"))
	}
	assert.Len(t, c.adds, apiDepMaxPairs, "recording stops at the pair cap")
	assert.Len(t, o.adds, 1, "overflow counted")
}

func TestAPIDep_InvalidTraceIgnored(t *testing.T) {
	tr, c, _ := newTestTracker()
	s := clientSpan(trace2.TraceID{}, "/x", "h", true)
	tr.Span(s)
	tr.Span(serverSpan(trace2.TraceID{}, "/entry"))
	assert.Empty(t, c.adds)
}

func TestAPIDep_LateCallJoinsFinishedEntry(t *testing.T) {
	tr, c, _ := newTestTracker()
	withClock(tr)

	// the entry span is delivered before a call that ran inside it
	tr.Span(timed(serverSpan(tid(4), "/checkout"), 100, 200))
	tr.Span(timed(clientSpan(tid(4), "/inventory", "svc-b", true), 120, 150))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /checkout", c.adds[0]["entry_api"])
	assert.Equal(t, "GET /inventory", c.adds[0]["dst_api"])
}

func TestAPIDep_LaterRequestOfSameTraceIsNotMistaken(t *testing.T) {
	tr, c, _ := newTestTracker()
	withClock(tr)

	tr.Span(timed(serverSpan(tid(5), "/first"), 100, 200))
	// same trace enters the service again; its call runs after /first ended
	call := timed(clientSpan(tid(5), "/stock", "svc-c", true), 300, 350)
	call.ParentSpanID = sid(8)
	tr.Span(call)
	assert.Empty(t, c.adds, "not credited to the finished /first")

	second := timed(serverSpan(tid(5), "/second"), 290, 400)
	second.SpanID = sid(8)
	tr.Span(second)
	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /second", c.adds[0]["entry_api"])
}

func TestAPIDep_LateCallAfterWindowIsNotJoined(t *testing.T) {
	tr, c, _, d := newTestTrackerWithDrops()
	clk := withClock(tr)

	tr.Span(timed(serverSpan(tid(6), "/checkout"), 100, 200))
	clk.advance(apiDepFinishedTTL + time.Second)
	tr.Span(timed(clientSpan(tid(6), "/inventory", "svc-b", true), 120, 150))
	assert.Empty(t, c.adds)

	clk.advance(apiDepPendingTTL)
	tr.Span(serverSpan(tid(7), "/other")) // any span runs the expiry
	assert.Equal(t, map[string]int64{"no_entry": 1}, droppedBy(d))
}

func TestAPIDep_CallsWithoutEntryAreCountedAsDropped(t *testing.T) {
	tr, c, _, d := newTestTrackerWithDrops()
	clk := withClock(tr)

	tr.Span(clientSpan(tid(8), "/background", "svc-d", false))
	tr.Span(clientSpan(tid(8), "/background", "svc-d", false))
	clk.advance(apiDepPendingTTL)
	tr.Span(clientSpan(tid(9), "/x", "h", true))

	assert.Empty(t, c.adds)
	assert.Equal(t, map[string]int64{"no_entry": 2}, droppedBy(d))
}

func TestAPIDep_PerRequestCapIsCounted(t *testing.T) {
	tr, c, _, d := newTestTrackerWithDrops()
	for i := 0; i <= apiDepMaxCallsPerTrace; i++ {
		tr.Span(clientSpan(tid(10), "/x", "h", true))
	}
	tr.Span(serverSpan(tid(10), "/entry"))

	assert.Len(t, c.adds, apiDepMaxCallsPerTrace)
	assert.Equal(t, map[string]int64{"per_request_cap": 1}, droppedBy(d))
}

func TestAPIDep_EvictionIsCounted(t *testing.T) {
	tr, _, _, d := newTestTrackerWithDrops()
	for i := 0; i <= apiDepMaxPendingTraces; i++ {
		tr.Span(clientSpan(tidN(i), "/x", "h", true))
	}
	assert.Equal(t, map[string]int64{"pending_evicted": 1}, droppedBy(d))
}

func TestAPIDep_CallAfterResponseJoinsItsParentEntry(t *testing.T) {
	tr, c, _ := newTestTracker()
	withClock(tr)

	entry := timed(serverSpan(tid(11), "/fire"), 100, 200)
	tr.Span(entry)
	// fire-and-forget: runs after the response, its parent is the entry span
	call := timed(clientSpan(tid(11), "/audit", "svc-e", true), 250, 300)
	call.ParentSpanID = entry.SpanID
	tr.Span(call)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /fire", c.adds[0]["entry_api"])
}

func TestAPIDep_DetachedCallIsNotJoined(t *testing.T) {
	tr, c, _, d := newTestTrackerWithDrops()
	withClock(tr)

	// the settler refused the parent: the trace id stays, the parent is gone
	call := timed(clientSpan(tid(12), "/poll", "svc-d", false), 300, 350)
	call.ParentConditional = true
	tr.Span(call)
	tr.Span(timed(serverSpan(tid(12), "/finished"), 100, 200))

	assert.Empty(t, c.adds)
	assert.Equal(t, int64(1), droppedBy(d)["parent_detached"])
}

// keep the linter honest about the helper
var _ = attrsOf
