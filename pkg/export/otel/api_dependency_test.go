// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"testing"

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
	adds []map[string]string
}

func (f *fakeCounter) Add(_ context.Context, _ int64, opts ...instrument.AddOption) {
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
	c, o := &fakeCounter{}, &fakeCounter{}
	return newAPIDepTracker(context.Background(), c, o), c, o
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

// keep the linter honest about the helper
var _ = attrsOf

func serverSpanWithAlias(own, alias trace2.TraceID, name string) *request.Span {
	s := serverSpan(own, name)
	s.AliasTraceID = alias
	return s
}

func TestAPIDep_AliasJoinsEgressDeliveredFirst(t *testing.T) {
	tr, c, _ := newTestTracker()

	// agent-stamped call carries the app's trace id; a same-thread DB call
	// inherited beyla's own server id
	tr.Span(clientSpan(tid(20), "/work", "svc-b", false))
	tr.Span(clientSpan(tid(10), "/db", "mysql", false))
	assert.Empty(t, c.adds)

	tr.Span(serverSpanWithAlias(tid(10), tid(20), "/work"))
	require.Len(t, c.adds, 2)
	byDst := map[string]map[string]string{}
	for _, a := range c.adds {
		byDst[a["dst_api"]] = a
	}
	assert.Equal(t, "alias", byDst["GET /work"]["parented"])
	assert.Equal(t, "POST /work", byDst["GET /work"]["entry_api"])
	assert.Equal(t, "inferred", byDst["GET /db"]["parented"])
}

func TestAPIDep_AliasJoinsEgressDeliveredLate(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(serverSpanWithAlias(tid(11), tid(21), "/work"))
	assert.Empty(t, c.adds)

	tr.Span(clientSpan(tid(21), "/work", "svc-b", false))
	tr.Span(clientSpan(tid(11), "/db", "mysql", true))
	require.Len(t, c.adds, 2)
	assert.Equal(t, "alias", c.adds[0]["parented"])
	assert.Equal(t, "GET /work", c.adds[0]["dst_api"])
	assert.Equal(t, "w3c", c.adds[1]["parented"])
	assert.Equal(t, "GET /db", c.adds[1]["dst_api"])
}

func TestAPIDep_AliasCountsEachCallOnce(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(clientSpan(tid(22), "/work", "svc-b", false))
	tr.Span(serverSpanWithAlias(tid(12), tid(22), "/work"))
	tr.Span(clientSpan(tid(22), "/work", "svc-b", false)) // second call, delivered late
	assert.Len(t, c.adds, 2, "one count per egress call, whichever side arrives first")
}

func TestAPIDep_NoAliasKeepsExistingLabels(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(clientSpan(tid(13), "/x", "svc-x", true))
	tr.Span(serverSpan(tid(13), "/entry"))
	require.Len(t, c.adds, 1)
	assert.Equal(t, "w3c", c.adds[0]["parented"])
}

func manualSpan(t trace2.TraceID, name string, kind trace2.SpanKind) *request.Span {
	return &request.Span{
		Type:     request.EventTypeManualSpan,
		Path:     name,
		TraceID:  t,
		SpanID:   sid(8),
		SpanKind: kind,
	}
}

func TestAPIDep_AppSpansAreNotEntries(t *testing.T) {
	tr, c, _ := newTestTracker()

	// an app wrapping its HTTP client with otelhttp: the wrapper's span ends
	// right after the call and before the server span
	tr.Span(clientSpan(tid(1), "/validate", "address-search", true))
	tr.Span(manualSpan(tid(1), "HTTP POST", trace2.SpanKindInternal))
	assert.Empty(t, c.adds, "an app span must not take the call as its entry")

	tr.Span(serverSpan(tid(1), "/debug/validate"))
	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /debug/validate", c.adds[0]["entry_api"])
	assert.Equal(t, "GET /validate", c.adds[0]["dst_api"])
}

func TestAPIDep_AppClientSpansAreNotCalls(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(clientSpan(tid(1), "/validate", "address-search", true))
	tr.Span(manualSpan(tid(1), "HTTP POST", trace2.SpanKindClient))
	tr.Span(serverSpan(tid(1), "/debug/validate"))
	require.Len(t, c.adds, 1, "the probes' client span is the only call")
	assert.Equal(t, "GET /validate", c.adds[0]["dst_api"])
}
