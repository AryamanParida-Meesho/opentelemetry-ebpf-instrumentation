// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	trace2 "go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/otel/metric/embedded"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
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

var testClock = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newTestTracker() (*apiDepTracker, *fakeCounter, *fakeCounter) {
	c, o := &fakeCounter{}, &fakeCounter{}
	tr := newAPIDepTracker(context.Background(), c, o, &fakeCounter{}, nil)
	tr.now = func() time.Time { return testClock }
	tr.stamp = tr.now
	return tr, c, o
}

// flush lets every waiting call reach its decision.
func flush(tr *apiDepTracker) { tr.sweep(testClock.Add(time.Hour)) }

func byDst(adds []map[string]string) map[string]map[string]string {
	m := map[string]map[string]string{}
	for _, a := range adds {
		m[a["dst_api"]] = a
	}
	return m
}

func window(s *request.Span, start, end int64) *request.Span {
	s.RequestStart, s.Start, s.End = start, start, end
	return s
}

func withSpanID(s *request.Span, id, parent byte) *request.Span {
	s.SpanID = sid(id)
	if parent == 0 {
		s.ParentSpanID = trace2.SpanID{}
	} else {
		s.ParentSpanID = sid(parent)
	}
	return s
}

func TestAPIDep_JoinsEgressToEntry(t *testing.T) {
	tr, c, _ := newTestTracker()

	// two egress calls complete first, then the entry span
	tr.Span(clientSpan(tid(1), "/inventory", "svc-b", true))
	tr.Span(clientSpan(tid(1), "/stock", "svc-c", false))
	assert.Empty(t, c.adds, "nothing recorded before the entry span arrives")

	tr.Span(serverSpan(tid(1), "/checkout"))
	require.Len(t, c.adds, 1, "the call naming the entry as parent counts at once")
	flush(tr)
	require.Len(t, c.adds, 2)
	got := byDst(c.adds)
	assert.Equal(t, "POST /checkout", got["GET /inventory"]["entry_api"])
	assert.Equal(t, "svc-b", got["GET /inventory"]["server_address"])
	assert.Equal(t, "w3c", got["GET /inventory"]["parented"])
	assert.Equal(t, "span", got["GET /inventory"]["join"])
	assert.Equal(t, "POST /checkout", got["GET /stock"]["entry_api"])
	assert.Equal(t, "inferred", got["GET /stock"]["parented"])
	assert.Equal(t, "trace", got["GET /stock"]["join"])
}

func TestAPIDep_AttributedTraceGivesBackItsCalls(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(clientSpan(tid(1), "/inventory", "svc-b", true))
	tr.Span(clientSpan(tid(1), "/stock", "svc-c", false))
	require.Len(t, tr.traces[tid(1)].calls, 2, "calls wait for their entry")

	tr.Span(serverSpan(tid(1), "/checkout"))
	require.Len(t, tr.traces[tid(1)].calls, 1, "the call under the entry leaves the list")
	assert.Equal(t, "GET /stock", tr.traces[tid(1)].calls[0].dstAPI)

	flush(tr)
	require.Len(t, c.adds, 2)
	assert.Nil(t, tr.traces[tid(1)].calls, "a trace with no waiting call keeps no list")
	assert.NotNil(t, tr.traces[tid(1)], "the trace itself stays for later calls")

	// a later call of the same trace still finds the entry
	tr.Span(clientSpan(tid(1), "/inventory", "svc-b", true))
	require.Len(t, c.adds, 3)
	assert.Nil(t, tr.traces[tid(1)].calls)
}

func TestAPIDep_KeepCallsZeroesTheRest(t *testing.T) {
	all := []apiDepCall{{dstAPI: "a"}, {dstAPI: "b"}, {dstAPI: "c"}}
	kept := append(all[:0], all[2])
	got := keepCalls(all, kept)
	require.Len(t, got, 1)
	assert.Equal(t, "c", got[0].dstAPI)
	assert.Equal(t, apiDepCall{}, all[1:3][1], "slots past the kept calls are zeroed")
	assert.Nil(t, keepCalls(all, all[:0]))
}

func dialed(s *request.Span, ip string, port int, authority string) *request.Span {
	s.Host, s.HostPort, s.RequestAuthority = ip, port, authority
	s.Peer, s.PeerPort = "10.9.9.9", 40000
	return s
}

func onConn(s *request.Span, localPort int) *request.Span {
	s.PeerPort = localPort
	return s
}

func TestAPIDep_UnreadConnectionWhoseKeysNameTwoHostsIsLeftOut(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(serverSpan(tid(1), "/checkout"))
	// readable connections: /a/ goes to primary, /g/ to recommendation
	tr.Span(onConn(dialed(clientSpan(tid(1), "/a", "", true), "10.1.84.220", 80, "primary"), 1))
	tr.Span(onConn(dialed(clientSpan(tid(1), "/g", "", true), "10.1.84.220", 80, "recommendation"), 2))
	// an unread connection carries /a/ and /g/: one host, so the names learnt
	// for /g/ (or /a/) are not its own
	tr.Span(onConn(dialed(clientSpan(tid(1), "/a", "", true), "10.1.84.220", 80, ""), 3))
	tr.Span(onConn(dialed(clientSpan(tid(1), "/g", "", true), "10.1.84.220", 80, ""), 3))
	tr.Span(onConn(dialed(clientSpan(tid(1), "/a", "", true), "10.1.84.220", 80, ""), 3))
	// another unread connection with /a/ only takes primary
	tr.Span(onConn(dialed(clientSpan(tid(1), "/a", "", true), "10.1.84.220", 80, ""), 4))
	require.Len(t, c.adds, 4, "after a disagreement the connection's calls are left out")
	assert.Equal(t, "primary", c.adds[2]["server_address"], "the first key a connection shows is named")
	assert.Equal(t, "primary", c.adds[3]["server_address"], "another connection with one key is named")
}

func TestAPIDep_UnreadHostTakesTheHostItsAddressAndKeyCarried(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(serverSpan(tid(1), "/checkout"))

	// a readable call names the host; one on a connection whose host went
	// unread shows only the address
	tr.Span(dialed(clientSpan(tid(1), "/product", "", true), "10.1.84.220", 80, "storefront-primary.prd"))
	tr.Span(dialed(clientSpan(tid(1), "/product", "", true), "10.1.84.220", 80, ""))
	// another key to the same address was never named
	tr.Span(dialed(clientSpan(tid(1), "/cart", "", true), "10.1.84.220", 80, ""))
	// the same key to another port was never named
	tr.Span(dialed(clientSpan(tid(1), "/product", "", true), "10.1.84.220", 8080, ""))
	require.Len(t, c.adds, 2, "the calls nothing named are left out")
	assert.Equal(t, "storefront-primary.prd", c.adds[0]["server_address"])
	assert.Equal(t, "storefront-primary.prd", c.adds[1]["server_address"])
	assert.Equal(t, c.adds[0]["dst_api"], c.adds[1]["dst_api"])
	assert.NotContains(t, c.adds[1], "server_workload")
}

func TestAPIDep_UnreadHostKeepsItsOwnNameWhenTheKeyHadTwo(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(serverSpan(tid(1), "/checkout"))
	// /api/3/x and /api/4/x share the key GET /api/*/x; their route names differ
	v3 := dialed(clientSpan(tid(1), "/api/3/x", "", true), "10.1.84.220", 80, "storefront-primary.prd")
	v3.Route = "/api/3/x"
	v4 := dialed(clientSpan(tid(1), "/api/4/x", "", true), "10.1.84.220", 80, "storefront-primary.prd")
	v4.Route = "/api/4/x"
	unread := dialed(clientSpan(tid(1), "/api/3/x", "", true), "10.1.84.220", 80, "")
	unread.Route = "/api/*/x"
	tr.Span(v3)
	tr.Span(v4)
	tr.Span(unread)
	require.Len(t, c.adds, 3)
	require.Equal(t, c.adds[0]["dst_key"], c.adds[2]["dst_key"], "the versions share one key")
	assert.Equal(t, "storefront-primary.prd", c.adds[2]["server_address"], "the host is still the only one seen")
	assert.Equal(t, "GET /api/*/x", c.adds[2]["dst_api"], "two names under the key: the call keeps its own")
}

func TestAPIDep_UnreadHostTakesTheNameWhenEachVersionHasItsOwnKey(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(serverSpan(tid(1), "/checkout"))
	v3 := dialed(clientSpan(tid(1), "/api/3.0/product/dynamic", "", true), "10.1.84.220", 80, "storefront-primary.prd")
	v4 := dialed(clientSpan(tid(1), "/api/4.0/product/dynamic", "", true), "10.1.84.220", 80, "storefront-secondary.prd")
	unread3 := dialed(clientSpan(tid(1), "/api/3.0/product/dynamic", "", true), "10.1.84.220", 80, "")
	unread3.Route = "/api/*/product/dynamic"
	unread4 := dialed(clientSpan(tid(1), "/api/4.0/product/dynamic", "", true), "10.1.84.220", 80, "")
	unread4.Route = "/api/*/product/dynamic"
	unread4.PeerPort = 40001
	for _, s := range []*request.Span{v3, v4, unread3, unread4} {
		tr.Span(s)
	}
	require.Len(t, c.adds, 4)
	assert.NotEqual(t, c.adds[0]["dst_key"], c.adds[1]["dst_key"], "3.0 and 4.0 stay apart in the key")
	assert.Equal(t, "storefront-primary.prd", c.adds[2]["server_address"])
	assert.Equal(t, "GET /api/3.0/product/dynamic", c.adds[2]["dst_api"])
	assert.Equal(t, "storefront-secondary.prd", c.adds[3]["server_address"])
	assert.Equal(t, "GET /api/4.0/product/dynamic", c.adds[3]["dst_api"])
}

func TestAPIDep_UnnamedCallIsNeitherLearntNorNamed(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(serverSpan(tid(1), "/checkout"))
	// a gRPC call whose host was read but whose method was not
	named := dialed(clientSpan(tid(1), "", "", true), "10.1.84.220", 80, "catalog.prd")
	named.Type, named.Method = request.EventTypeGRPCClient, ""
	// another call to the address with neither
	unnamed := dialed(clientSpan(tid(1), "", "", true), "10.1.84.220", 80, "")
	unnamed.Type, unnamed.Method = request.EventTypeGRPCClient, ""
	tr.Span(named)
	tr.Span(unnamed)
	require.Len(t, c.adds, 1, "a call with neither host nor path is left out")
	assert.Empty(t, tr.named, "nothing is learnt from a call without a path")
}

func TestAPIDep_UnreadHostIsLeftOutWhenTwoHostsShareIt(t *testing.T) {
	tr, c, _ := newTestTracker()
	tr.Span(serverSpan(tid(1), "/checkout"))
	tr.Span(dialed(clientSpan(tid(1), "/health", "", true), "10.1.84.220", 80, "storefront-primary.prd"))
	tr.Span(dialed(clientSpan(tid(1), "/health", "", true), "10.1.84.220", 80, "storefront-recommendation.prd"))
	tr.Span(dialed(clientSpan(tid(1), "/health", "", true), "10.1.84.220", 80, ""))
	tr.Span(dialed(clientSpan(tid(1), "/health", "", true), "10.1.84.220", 80, "storefront-primary.prd"))
	tr.Span(dialed(clientSpan(tid(1), "/health", "", true), "10.1.84.220", 80, ""))
	require.Len(t, c.adds, 3, "two hosts once seen: the address names neither, and its unread calls are left out")
	for _, a := range c.adds {
		assert.NotEqual(t, "10.1.84.220", a["server_address"])
	}
}

func TestAPIDep_NamedPeersStayBounded(t *testing.T) {
	tr, _, _ := newTestTracker()
	tr.Span(serverSpan(tid(1), "/checkout"))
	for i := 0; i < apiDepMaxNamedPeers+10; i++ {
		tr.Span(dialed(clientSpan(tid(1), "/p", "", true), "10.0.0.1", 1000+i, "svc"))
	}
	assert.Len(t, tr.named, apiDepMaxNamedPeers)
	assert.Len(t, tr.namedFIFO, apiDepMaxNamedPeers)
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
	flush(tr)
	assert.Empty(t, c.adds)
}

func TestAPIDep_TraceCapEvictsOldest(t *testing.T) {
	tr, c, _ := newTestTracker()
	for i := 0; i < apiDepMaxTraces+1; i++ {
		tr.Span(clientSpan(tidN(i), "/x", "h", true))
	}
	// oldest trace evicted: its entry span now joins nothing
	tr.Span(serverSpan(tidN(0), "/entry"))
	assert.Empty(t, c.adds)
	// newest trace still pending and flushable
	tr.Span(serverSpan(tidN(apiDepMaxTraces), "/entry"))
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
	flush(tr)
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
	flush(tr)
	require.Len(t, c.adds, 2)
	got := byDst(c.adds)
	assert.Equal(t, "alias", got["GET /work"]["parented"])
	assert.Equal(t, "POST /work", got["GET /work"]["entry_api"])
	assert.Equal(t, "inferred", got["GET /db"]["parented"])
}

func TestAPIDep_AliasJoinsEgressDeliveredLate(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(serverSpanWithAlias(tid(11), tid(21), "/work"))
	assert.Empty(t, c.adds)

	tr.Span(clientSpan(tid(21), "/work", "svc-b", false))
	tr.Span(clientSpan(tid(11), "/db", "mysql", true))
	flush(tr)
	require.Len(t, c.adds, 2)
	got := byDst(c.adds)
	assert.Equal(t, "alias", got["GET /work"]["parented"])
	assert.Equal(t, "w3c", got["GET /db"]["parented"])
}

func TestAPIDep_AliasCountsEachCallOnce(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(clientSpan(tid(22), "/work", "svc-b", false))
	tr.Span(serverSpanWithAlias(tid(12), tid(22), "/work"))
	tr.Span(clientSpan(tid(22), "/work", "svc-b", false)) // second call, delivered late
	flush(tr)
	assert.Len(t, c.adds, 2, "one count per egress call, whichever side arrives first")
}

func TestAPIDep_NoAliasKeepsExistingLabels(t *testing.T) {
	tr, c, _ := newTestTracker()

	tr.Span(clientSpan(tid(13), "/x", "svc-x", true))
	tr.Span(serverSpan(tid(13), "/entry"))
	require.Len(t, c.adds, 1)
	assert.Equal(t, "w3c", c.adds[0]["parented"])
}

// A self-call lands on the same instance: /x calls its own /y. The calls carry
// no parent (async Java), so only the time windows can place them.
func TestAPIDep_SelfCallByWindow(t *testing.T) {
	tr, c, _ := newTestTracker()
	T := tid(30)

	tr.Span(window(clientSpan(T, "/db", "mysql", false), 5, 10))    // /x, before calling /y
	tr.Span(window(clientSpan(T, "/leaf", "svc-z", false), 30, 40)) // /y's own call
	tr.Span(withSpanID(window(serverSpan(T, "/y"), 20, 60), 2, 0))  // inner entry ends first
	tr.Span(window(clientSpan(T, "/y", "self", false), 15, 65))     // /x -> /y
	tr.Span(withSpanID(window(serverSpan(T, "/x"), 0, 100), 1, 0))  // outer entry
	flush(tr)

	require.Len(t, c.adds, 3)
	got := byDst(c.adds)
	assert.Equal(t, "POST /x", got["GET /db"]["entry_api"])
	assert.Equal(t, "POST /x", got["GET /y"]["entry_api"], "the call to /y holds /y, so it is /x's")
	assert.Equal(t, "POST /y", got["GET /leaf"]["entry_api"])
	for _, a := range c.adds {
		assert.Equal(t, "window", a["join"])
	}
}

// The same self-call from Go: every call names its entry, so no waiting.
func TestAPIDep_SelfCallBySpan(t *testing.T) {
	tr, c, _ := newTestTracker()
	T := tid(31)

	tr.Span(withSpanID(clientSpan(T, "/db", "mysql", true), 9, 1))
	tr.Span(withSpanID(clientSpan(T, "/leaf", "svc-z", true), 8, 2))
	tr.Span(withSpanID(serverSpan(T, "/y"), 2, 7))
	tr.Span(withSpanID(clientSpan(T, "/y", "self", true), 7, 1))
	tr.Span(withSpanID(serverSpan(T, "/x"), 1, 0))

	require.Len(t, c.adds, 3, "all counted without a sweep")
	got := byDst(c.adds)
	assert.Equal(t, "POST /x", got["GET /db"]["entry_api"])
	assert.Equal(t, "POST /x", got["GET /y"]["entry_api"])
	assert.Equal(t, "POST /y", got["GET /leaf"]["entry_api"])
	for _, a := range c.adds {
		assert.Equal(t, "span", a["join"])
	}
}

// Parallel fan-out into one instance with different APIs: a call that both
// sibling windows hold is never guessed.
func TestAPIDep_ParallelSiblingsAmbiguous(t *testing.T) {
	tr, c, _ := newTestTracker()
	T := tid(32)

	tr.Span(window(clientSpan(T, "/shared", "svc-z", false), 20, 90))
	tr.Span(window(clientSpan(T, "/only-b2", "svc-z", false), 102, 108))
	tr.Span(withSpanID(window(serverSpan(T, "/b1"), 0, 100), 1, 0))
	tr.Span(withSpanID(window(serverSpan(T, "/b2"), 10, 110), 2, 0))
	flush(tr)

	require.Len(t, c.adds, 2)
	got := byDst(c.adds)
	assert.Equal(t, "AMBIGUOUS", got["GET /shared"]["entry_api"])
	assert.Equal(t, "ambiguous", got["GET /shared"]["join"])
	assert.Equal(t, "POST /b2", got["GET /only-b2"]["entry_api"])
}

// Parallel fan-out with the same API: whichever sibling it was, the answer is
// the same, so it is counted.
func TestAPIDep_ParallelSiblingsSameAPI(t *testing.T) {
	tr, c, _ := newTestTracker()
	T := tid(33)

	tr.Span(window(clientSpan(T, "/item", "svc-z", false), 20, 90))
	tr.Span(withSpanID(window(serverSpan(T, "/batch"), 0, 100), 1, 0))
	tr.Span(withSpanID(window(serverSpan(T, "/batch"), 10, 110), 2, 0))
	flush(tr)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /batch", c.adds[0]["entry_api"])
	assert.Equal(t, "trace", c.adds[0]["join"])
}

// Calls naming a parent from another process (a foreign wire span id) wait the
// settle period, then go by window.
func TestAPIDep_ForeignParentSettles(t *testing.T) {
	tr, c, _ := newTestTracker()
	T := tid(34)

	tr.Span(withSpanID(window(clientSpan(T, "/x", "svc-x", true), 10, 20), 9, 77))
	tr.Span(withSpanID(window(serverSpan(T, "/entry"), 0, 50), 1, 0))
	tr.sweep(testClock.Add(apiDepSettle / 2))
	assert.Empty(t, c.adds, "still settling")
	tr.sweep(testClock.Add(apiDepSettle))
	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /entry", c.adds[0]["entry_api"])
	assert.Equal(t, "w3c", c.adds[0]["parented"])
}

// A fire-and-forget call made after the response is held by no window: it is
// attributed by trace alone once the wait is over.
func TestAPIDep_FireAndForgetAfterResponse(t *testing.T) {
	tr, c, _ := newTestTracker()
	T := tid(35)

	tr.Span(withSpanID(window(serverSpan(T, "/entry"), 0, 50), 1, 0))
	tr.Span(window(clientSpan(T, "/audit", "svc-a", false), 60, 70))
	tr.sweep(testClock.Add(apiDepMaxWait / 2))
	assert.Empty(t, c.adds, "an entry holding it may still be open")
	tr.sweep(testClock.Add(apiDepMaxWait))
	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /entry", c.adds[0]["entry_api"])
	assert.Equal(t, "trace", c.adds[0]["join"])
}

func TestAPIDep_EntryHost(t *testing.T) {
	tr, c, _ := newTestTracker()

	h1 := serverSpan(tid(36), "/orders")
	h1.Statement = "http" + request.SchemeHostSeparator + "order-service.prd.meesho.int:8080"
	tr.Span(clientSpan(tid(36), "/stock", "svc-b", true))
	tr.Span(h1)

	g := serverSpan(tid(37), "/orders")
	g.Type = request.EventTypeGRPC
	g.Path = "/pkg.Orders/Get"
	g.RequestAuthority = "order-grpc.prd.meesho.int:443"
	tr.Span(clientSpan(tid(37), "/stock", "svc-b", true))
	tr.Span(g)

	require.Len(t, c.adds, 2)
	assert.Equal(t, "order-service.prd.meesho.int", c.adds[0]["entry_host"])
	assert.Equal(t, "order-grpc.prd.meesho.int", c.adds[1]["entry_host"])
}

func TestAPIDep_EntryCounterCountsEveryEntry(t *testing.T) {
	tr, c, _ := newTestTracker()
	entries := tr.entries.(*fakeCounter)

	leaf := serverSpan(tid(38), "/stock")
	leaf.Statement = "http" + request.SchemeHostSeparator + "inventory.prd.meesho.int"
	tr.Span(leaf) // an API that calls nothing
	tr.Span(serverSpanWithAlias(tid(39), tid(40), "/work"))

	assert.Empty(t, c.adds, "no calls, no dependency rows")
	require.Len(t, entries.adds, 2, "one per entry span, alias not counted twice")
	assert.Equal(t, "POST /stock", entries.adds[0]["entry_api"])
	assert.Equal(t, "inventory.prd.meesho.int", entries.adds[0]["entry_host"])
}

type discardCounter struct{ embedded.Int64Counter }

func (discardCounter) Add(context.Context, int64, ...instrument.AddOption) {}
func (discardCounter) Remove(context.Context, ...instrument.RemoveOption)  {}

func TestAPIDep_RepeatedSpansKeepTheirLabels(t *testing.T) {
	tr, c, _ := newTestTracker()
	entries := tr.entries.(*fakeCounter)
	tr.instance = "pod-1"

	entry := apiDepEntry{api: "POST /checkout", key: "/checkout", host: "checkout"}
	rec := apiDepRecord{entry: entry, join: "span", call: apiDepCall{
		dstAPI: "GET /stock", dstKey: "/stock", serverAddr: "svc-b", parented: true,
	}}
	for range 3 {
		tr.recordEntry(&entry, "", apiDepPlace{})
		tr.recordPair(&rec, "", apiDepPlace{})
	}
	// the instance learns its cluster and zone after its first spans
	zoned := apiDepPlace{zone: "zone-a", region: "region-1"}
	tr.recordEntry(&entry, "cluster-1", zoned)
	tr.recordPair(&rec, "cluster-1", zoned)

	for name, adds := range map[string][]map[string]string{"entries": entries.adds, "pairs": c.adds} {
		require.Len(t, adds, 4, name)
		assert.Equal(t, adds[0], adds[1], name)
		assert.Equal(t, adds[0], adds[2], name)
		assert.Equal(t, "pod-1", adds[0][string(attr.ServiceInstanceID.OTEL())], name)
		assert.Equal(t, tr.epoch, adds[0][apiDepEpochLabel], name)
		assert.NotContains(t, adds[0], "zone", name)
		assert.NotContains(t, adds[0], string(attr.K8sClusterName.OTEL()), name)
		assert.Equal(t, "zone-a", adds[3]["zone"], name)
		assert.Equal(t, "region-1", adds[3]["region"], name)
		assert.Equal(t, "cluster-1", adds[3][string(attr.K8sClusterName.OTEL())], name)
		assert.Equal(t, "POST /checkout", adds[3]["entry_api"], name)
	}
	assert.Equal(t, "w3c", c.adds[3]["parented"])
	assert.Equal(t, "GET /stock", c.adds[3]["dst_api"])

	// a repeated entry and call reuse their label sets; labels that change
	// every time are built every time
	tr.counter, tr.entries = discardCounter{}, discardCounter{}
	repeated := testing.AllocsPerRun(200, func() {
		tr.recordEntry(&entry, "cluster-1", zoned)
		tr.recordPair(&rec, "cluster-1", zoned)
	})
	places := [2]apiDepPlace{zoned, {zone: "zone-b", region: "region-1"}}
	i := 0
	changing := testing.AllocsPerRun(200, func() {
		i++
		tr.recordEntry(&entry, "cluster-1", places[i%2])
		tr.recordPair(&rec, "cluster-1", places[i%2])
	})
	assert.Less(t, repeated, changing)
}

// internalSpan is a span the app's own OTel SDK started under parent
func internalSpan(t trace2.TraceID, name string, id, parent byte) *request.Span {
	return &request.Span{
		Type:         request.EventTypeManualSpan,
		SpanKind:     trace2.SpanKindInternal,
		Method:       name,
		Path:         name,
		TraceID:      t,
		SpanID:       sid(id),
		ParentSpanID: sid(parent),
	}
}

func TestAPIDep_InternalSpansLinkCallsToTheirRequest(t *testing.T) {
	for _, order := range []string{"call first", "entry first", "internal last"} {
		t.Run(order, func(t *testing.T) {
			tr, c, _ := newTestTracker()
			entries := tr.entries.(*fakeCounter)
			entry := withSpanID(serverSpan(tid(70), "/images"), 7, 0)
			sdk := internalSpan(tid(70), "storage.Object.Reader", 20, 7)
			call := withSpanID(clientSpan(tid(70), "/bucket", "storage.googleapis.com", true), 21, 20)

			spans := map[string][]*request.Span{
				"call first":    {call, sdk, entry},
				"entry first":   {entry, sdk, call},
				"internal last": {entry, call, sdk},
			}[order]
			for _, s := range spans {
				tr.Span(s)
			}
			flush(tr)

			require.Len(t, c.adds, 1)
			assert.Equal(t, "POST /images", c.adds[0]["entry_api"], "the call belongs to the request, not the SDK span")
			assert.Equal(t, "span", c.adds[0]["join"])
			require.Len(t, entries.adds, 1, "the SDK span is not an entry")
			assert.Equal(t, "POST /images", entries.adds[0]["entry_api"])
		})
	}
}

func TestAPIDep_ServerAddrByProtocol(t *testing.T) {
	tests := []struct {
		name      string
		spanType  request.EventType
		authority string
		want      string // "" when the call is left out
	}{
		{name: "HTTP without a host on the wire is left out", spanType: request.EventTypeHTTPClient},
		{name: "gRPC without an authority is left out", spanType: request.EventTypeGRPCClient},
		{name: "HTTP whose Host header is an address keeps it", spanType: request.EventTypeHTTPClient, authority: "10.1.2.3", want: "10.1.2.3"},
		{name: "gRPC whose authority is an address keeps it", spanType: request.EventTypeGRPCClient, authority: "10.1.2.3:8080", want: "10.1.2.3"},
		{name: "Redis keeps the resolved name", spanType: request.EventTypeRedisClient, want: "redis-cart"},
		{name: "SQL keeps the resolved name", spanType: request.EventTypeSQLClient, want: "redis-cart"},
		{name: "Kafka keeps the resolved name", spanType: request.EventTypeKafkaClient, want: "redis-cart"},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr, c, _ := newTestTracker()
			id := tid(byte(60 + i))

			call := clientSpan(id, "/stock", "10.1.2.3", true)
			call.Type = tt.spanType
			call.HostName = "redis-cart"
			call.RequestAuthority = tt.authority
			tr.Span(call)
			tr.Span(serverSpan(id, "/orders"))

			if tt.want == "" {
				assert.Empty(t, c.adds)
				return
			}
			require.Len(t, c.adds, 1)
			assert.Equal(t, tt.want, c.adds[0]["server_address"])
		})
	}
}

func TestAPIDep_MatchKeysPerAPIAreBounded(t *testing.T) {
	tr, c, _ := newTestTracker()
	entries := &fakeCounter{}
	tr.entries = entries

	// One API name over many match keys: every call has its own.
	const calls = apiDepMaxKeysPerAPI + 10
	for i := range calls {
		id := tidN(1000 + i)
		path := fmt.Sprintf("/catalog.Products/Get%c%c", 'A'+i/26, 'a'+i%26)

		call := clientSpan(id, "/catalog", "catalog.prd.meesho.int", true)
		call.Path = path
		entry := serverSpan(id, "/catalog")
		entry.Path = path
		tr.Span(call)
		tr.Span(entry)
	}

	dstKeys, entryKeys := map[string]int{}, map[string]int{}
	for _, a := range c.adds {
		dstKeys[a["dst_key"]]++
	}
	for _, a := range entries.adds {
		entryKeys[a["entry_key"]]++
	}

	require.Len(t, c.adds, calls, "every call is still counted")
	assert.Len(t, dstKeys, apiDepMaxKeysPerAPI+1)
	assert.Equal(t, 10, dstKeys[""])
	assert.Len(t, entryKeys, apiDepMaxKeysPerAPI+1)
	assert.Equal(t, 10, entryKeys[""])
}

// Calls and entries seen again are counted under the labels they were counted
// under the first time, within the per-API key bound and past it.
func TestAPIDep_RepeatedMatchKeysKeepTheirLabels(t *testing.T) {
	tr, c, _ := newTestTracker()
	entries := &fakeCounter{}
	tr.entries = entries

	const keys = apiDepMaxKeysPerAPI + 10
	const rounds = 3
	n := 0
	for range rounds {
		for i := range keys {
			id := tidN(5000 + n)
			n++
			path := fmt.Sprintf("/catalog.Products/Get%c%c", 'A'+i/26, 'a'+i%26)
			call := clientSpan(id, "/catalog", "catalog.example", true)
			call.Path = path
			entry := serverSpan(id, "/catalog")
			entry.Path = path
			tr.Span(call)
			tr.Span(entry)
		}
	}

	require.Len(t, c.adds, keys*rounds, "every call is counted")
	require.Len(t, entries.adds, keys*rounds, "every entry is counted")
	for i, a := range c.adds {
		assert.Equal(t, c.adds[i%keys], a, "call %d keeps the labels of its first round", i)
	}
	for i, a := range entries.adds {
		assert.Equal(t, entries.adds[i%keys], a, "entry %d keeps the labels of its first round", i)
	}
	dstKeys := map[string]int{}
	for _, a := range c.adds {
		dstKeys[a["dst_key"]]++
	}
	assert.Len(t, dstKeys, apiDepMaxKeysPerAPI+1)
	assert.Equal(t, 10*rounds, dstKeys[""])
}
