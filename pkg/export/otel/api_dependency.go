// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Meesho fork patch P5: api_dependency_total — per-request join of a service
// instance's egress CLIENT spans to their entry (SERVER/CONSUMER) span,
// aggregated at the edge into a bounded counter:
//
//	api_dependency_total{entry_api, entry_host, dst_api, dst_key, server_address, parented, join}
//
// Every counter carries service.instance.id (service_instance_id after
// remote-write) and epoch: each pod of a service, in each life of its
// counters, owns its own cumulative series. The hub vmagent sums both away. Both
// counters also carry the zone and region of the emitting instance, and
// api_dependency_entry_total the caller's cluster, zone and workload
// (api_dependency_place.go).
//
// dst_key, and entry_key on api_dependency_entry_total, are the match key of
// a request (api_dependency_key.go): the caller and the callee give the same
// request the same key, whatever API names they give it.
//
// A call is attributed to the entry span that caused it, in this order:
//
//  1. span: the call's parent span id is an entry span's id (exact; Go
//     uprobes and same-thread calls carry it).
//  2. trace: every entry span seen for the call's trace has the same API, so
//     there is nothing to choose (the usual case: one request per trace per
//     service instance).
//  3. window: the trace hit this instance with different APIs (a self-call, a
//     parallel fan-out into one pod); the call goes to the innermost entry
//     whose time window contains it.
//  4. ambiguous: entries with different APIs both contain the call and are not
//     nested. Counted with entry_api="AMBIGUOUS", never guessed.
//
// A forwarding proxy (Envoy) serves many requests per thread, so a trace and
// parent the kernel took from the thread alone often belong to another
// request. A forward is the request the proxy received, so when such an entry
// is of another kind (match key), the forward is joined to a request the proxy
// received of its own kind, to the forward's host first (join="key"), and
// waits for one if none is known yet; hosts that name the kind differently
// leave it unjoined. An entry of the forward's kind sent to another host is
// joined the same way when the proxy receives that kind on the forward's own
// host (a forward keeps the host it was sent to unless the proxy rewrites it).
// A trace id from the wire can name several requests (an app that sends one
// trace for all the calls of a screen), so a forward whose wire trace context
// chose a request of another kind is joined to a request of its own kind in
// the same trace (join="key"), waiting apiDepSettle for one; with none, the
// wire's choice stands (a route that rewrites the path). An entry the wire's trace context decided is kept, and so
// are the calls the proxy makes on its own behalf (envoy.service.*: ext_proc,
// rate limit, ext_authz).
//
// A call with an exact parent is counted at once. Any other call waits a short
// settle period after its own arrival and after its trace's latest entry, so
// that a sibling entry also holding it is known before the window choice. A
// call no entry contains (fire-and-forget after the response, or an entry
// still open) waits longer before it is attributed by trace alone. A sibling
// that ends more than the settle period after another can still be missed.
//
// Calls whose trace never shows an entry (background jobs, eviction) are
// dropped — the service-graph metric still covers them at service level.
//
// Bounds (cannot regress into a leak):
//   - traces per service instance: capped FIFO (evict oldest)
//   - calls and entries per trace: capped (drop excess)
//   - distinct (entry_api, entry_host, dst_api, dst_key) per instance, and
//     distinct (entry_api, entry_key, entry_host) for
//     api_dependency_entry_total: capped (excess increments
//     api_dependency_overflow_total instead)
package otel

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	trace2 "go.opentelemetry.io/otel/trace"

	instrument "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/helpers/coarseclock"
)

const (
	// APIDependencyTotal counts entry-API -> downstream-API calls.
	APIDependencyTotal = "api_dependency_total"
	// APIDependencyOverflow counts drops from the cardinality/pair cap.
	APIDependencyOverflow = "api_dependency_overflow_total"
	// APIDependencyEntry counts every entry span by API, match key and the
	// host it was sent to, including APIs that call nothing: callers'
	// (server_address, dst_key) resolve to the service that serves
	// (entry_host, entry_key), and entry_api is the name it gives that API.
	APIDependencyEntry = "api_dependency_entry_total"

	apiDepMaxTraces          = 16384 // traces remembered per service instance
	apiDepMaxCallsPerTrace   = 64    // buffered egress calls per trace
	apiDepMaxFreeCallLists   = 256   // emptied call lists kept for the next traces
	apiDepMaxFreeCallList    = 16    // calls a kept list holds at most
	apiDepMaxEntriesPerTrace = 16    // entry spans remembered per trace
	apiDepMaxLinksPerTrace   = 32    // internal spans remembered per trace
	apiDepMaxLinkDepth       = 8     // internal spans followed up to an entry
	apiDepMaxPairs           = 2048  // distinct label pairs per instance
	apiDepMaxKeysPerAPI      = 16    // match keys per API; past it the key label is empty
	apiDepMaxEntryKeys       = 8192  // distinct entry label sets per instance (callers multiply them)
	apiDepMaxPairSets        = 8192  // pair label sets kept built (parented, join and server vary per pair)

	// apiDepSettle lets entry spans delivered slightly out of order arrive
	// before a call without an exact parent is attributed.
	apiDepSettle = 2 * time.Second
	// apiDepMaxWait bounds how long a call no entry contains waits for one.
	apiDepMaxWait = 30 * time.Second
	// apiDepSweepInterval is how often waiting calls are attributed.
	apiDepSweepInterval = time.Second

	apiDepAmbiguous = "AMBIGUOUS"

	// apiDepEpochLabel names one life of a tracker's counters. A restarted
	// Beyla, or a restarted app process in the same pod, starts counters from
	// zero under the same labels; when the first export after the restart
	// already exceeds the last one before it (an idle service), the reset is
	// invisible and the traffic is lost. A per-tracker epoch makes the new
	// counters new series instead. Like service_instance_id it only lives in
	// transit: the hub vmagent sums it away.
	apiDepEpochLabel = "epoch"

	joinSpan      = "span"
	joinTrace     = "trace"
	joinWindow    = "window"
	joinAmbiguous = "ambiguous"
	joinKey       = "key"

	apiDepProxyRecentKeys   = 4096  // request kinds a proxy instance remembers
	apiDepProxyHostsPerKind = 8     // hosts remembered per request kind
	apiDepProxyMaxWaiting   = 16384 // forwards waiting for a request of their kind
	// apiDepProxyOwnPrefix names the gRPC services a proxy calls on its own
	// behalf, not as a forward.
	apiDepProxyOwnPrefix = "envoy.service."
)

// apiDepProxyPrograms are the programs whose calls forward the requests they
// receive.
var apiDepProxyPrograms = map[string]struct{}{"envoy": {}}

// apiDepProgram is a process's program name, as OBI's /proc shows it.
var apiDepProgram = func(pid app.PID) string {
	name, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(name))
}

type apiDepProxyKind uint8

const (
	apiDepProxyUnknown apiDepProxyKind = iota
	apiDepProxyNo
	apiDepProxyYes
)

type apiDepCall struct {
	parentID   trace2.SpanID
	start, end int64
	arrived    time.Time
	dstAPI     string
	// dstKey is the match key of the call (api_dependency_key.go)
	dstKey     string
	serverAddr string
	// server is where serverAddr runs when it is an IP, not a host name
	server   apiDepPlace
	parented bool
	// parentFromWire: the wire's trace context decided the parent
	parentFromWire bool
	// trace is the call's trace id
	trace trace2.TraceID
}

// apiDepEntry is an entry span remembered for its trace. viaAlias marks an
// entry stored under the app-echoed alias id rather than the span's own id.
type apiDepEntry struct {
	spanID     trace2.SpanID
	start, end int64
	api        string
	// key is the match key of the entry (api_dependency_key.go)
	key      string
	host     string
	viaAlias bool
	// client is where the request came from
	client apiDepPlace
}

// apiDepEntryKey is one api_dependency_entry_total label set.
type apiDepEntryKey struct {
	api, key, host string
	client         apiDepPlace
}

func (e *apiDepEntry) contains(c *apiDepCall) bool {
	return c.start >= e.start && c.end <= e.end
}

type apiDepTrace struct {
	calls   []apiDepCall
	entries []apiDepEntry
	// links maps an internal span (e.g. one the app's OTel SDK started) to its
	// parent, so a call made inside it is credited to the request above it
	links map[trace2.SpanID]trace2.SpanID
	// lastEntry is when the trace's latest entry arrived: a sibling entry
	// that also holds a call may arrive shortly after.
	lastEntry time.Time
}

type apiDepRecord struct {
	entry apiDepEntry
	call  apiDepCall
	join  string
}

// apiDepTracker is owned by one per-service-instance Metrics set. Spans arrive
// from the metrics record path; the sweeper attributes waiting calls.
type apiDepTracker struct {
	mu      sync.Mutex
	ctx     context.Context
	counter instrument.Int64Counter
	overfl  instrument.Int64Counter
	entries instrument.Int64Counter
	now     func() time.Time
	// stamp is the clock calls and entries are stamped with as they arrive:
	// stamps are compared only with the settle time and the longest wait
	stamp func() time.Time

	traces map[trace2.TraceID]*apiDepTrace
	// named remembers, per dialed address, port and match key, the host and
	// API name this process's calls carried on the wire there (namedPeerKey)
	named     map[apiDepNamedKey]apiDepNamedPeer
	namedFIFO []apiDepNamedKey
	// conns holds the host each connection whose host went unread was named
	// after (connKey), so its calls agree on one
	conns     map[apiDepConnKey]apiDepUnreadConn
	connsFIFO []apiDepConnKey
	fifo      []trace2.TraceID // insertion order for capped eviction
	// freeCalls holds emptied call lists for the next traces' calls
	freeCalls [][]apiDepCall
	// waiting holds the traces that have calls not yet attributed.
	waiting map[trace2.TraceID]struct{}
	pairs   map[[4]string]struct{}
	// keys holds the match keys seen per API. Paths that do not fold into a
	// few shapes would otherwise use up the instance's label budget.
	keys map[[4]string]map[string]struct{}
	// hosts and pairSet keep each counter's label set built, so a repeated
	// entry or call is counted without building (sorting and hashing) it again
	hosts   map[apiDepEntryKey]apiDepSet
	pairSet map[apiDepPairLabels]apiDepSet

	// cluster is the k8s cluster name, captured once from the first span's
	// service metadata and emitted as a datapoint attribute so it survives
	// Prometheus remote-write (resource attributes do not).
	cluster string
	// instance is the service instance (pod) the counters belong to, also a
	// datapoint attribute: without it, the pods of one service write the
	// same series and their cumulative values overwrite each other.
	instance string

	// placer resolves peer IPs; local is this instance's own place, learned
	// from the first span whose local IP it resolves.
	placer *apiDepPlacer
	local  apiDepPlace
	// loggedLocal makes the first local lookup visible in the logs
	loggedLocal bool
	// epoch tells these counters from earlier ones with the same labels
	epoch string

	// proxy says whether the instance's process forwards the requests it
	// receives; recent holds, per match key, the latest request it received
	// for each host, and proxyWaiting the forwards no request of their kind
	// is known for yet.
	proxy        apiDepProxyKind
	recent       map[string][]apiDepRecent
	proxyWaiting []apiDepCall
	// wireWaiting holds the forwards the wire tied to a request of another
	// kind, until a request of their own kind in their trace is known
	wireWaiting []apiDepRecord
}

type apiDepRecent struct {
	entry apiDepEntry
	seen  time.Time
}

func newAPIDepTracker(ctx context.Context, counter, overflow, entries instrument.Int64Counter, placer *apiDepPlacer) *apiDepTracker {
	return &apiDepTracker{
		ctx:     ctx,
		counter: counter,
		overfl:  overflow,
		entries: entries,
		now:     time.Now,
		stamp:   coarseclock.Now,
		traces:  map[trace2.TraceID]*apiDepTrace{},
		named:   map[apiDepNamedKey]apiDepNamedPeer{},
		conns:   map[apiDepConnKey]apiDepUnreadConn{},
		waiting: map[trace2.TraceID]struct{}{},
		pairs:   map[[4]string]struct{}{},
		keys:    map[[4]string]map[string]struct{}{},
		hosts:   map[apiDepEntryKey]apiDepSet{},
		pairSet: map[apiDepPairLabels]apiDepSet{},
		recent:  map[string][]apiDepRecent{},
		placer:  placer,
		epoch:   strconv.FormatInt(time.Now().UnixNano(), 36),
	}
}

// startSweeper attributes waiting calls periodically until the context ends.
func (a *apiDepTracker) startSweeper() {
	go func() {
		ticker := time.NewTicker(apiDepSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-a.ctx.Done():
				return
			case <-ticker.C:
				a.sweep(a.now())
			}
		}
	}()
}

// Span feeds every span of the service instance through the tracker.
func (a *apiDepTracker) Span(span *request.Span) {
	if a == nil {
		return
	}
	if !span.TraceID.IsValid() {
		return
	}
	a.mu.Lock()
	if a.cluster == "" {
		a.cluster = span.Service.Metadata[attr.K8sClusterName]
	}
	if a.instance == "" {
		a.instance = span.Service.UID.Instance
	}
	cluster, local := a.cluster, a.local
	proxyUnknown := a.proxy == apiDepProxyUnknown
	a.mu.Unlock()

	if proxyUnknown {
		a.learnProxy(span)
	}
	// Kubernetes store lookups happen outside the tracker lock.
	if local.zone == "" {
		local = a.learnLocal(span, cluster)
	}
	peer := a.peerPlace(span, cluster)
	// So does the path classification behind the match key.
	isCall, isEntry := span.IsClientSpan(), isEntrySpan(span)
	var key string
	if isCall || isEntry {
		key = apiDepKey(span)
	}

	buf := apiDepRecordBufs.Get().(*[]apiDepRecord)
	records := (*buf)[:0]
	a.mu.Lock()
	var entry apiDepEntry
	var hasEntry bool
	switch {
	case isCall:
		records = a.addEgressLocked(records, span, peer, key)
	case isEntry:
		records, entry, hasEntry = a.addEntryLocked(records, span, peer, key)
	default:
		records = a.addLinkLocked(records, span)
	}
	records = a.joinProxyForwardsLocked(records)
	a.mu.Unlock()

	if hasEntry {
		a.recordEntry(&entry, cluster, local)
	}
	a.record(records, cluster, local)
	clear(records)
	*buf = records[:0]
	apiDepRecordBufs.Put(buf)
}

// apiDepRecordBufs holds the lists a span's records are gathered in: each
// list is counted before the span's call returns, so the next span reuses it.
var apiDepRecordBufs = sync.Pool{New: func() any {
	buf := make([]apiDepRecord, 0, 8)
	return &buf
}}

// isEntrySpan says whether a span is a request into the service (server) or a
// message it consumes. Internal spans, such as those an app's OTel SDK starts,
// are not entries: they only link calls to the request above them.
func isEntrySpan(span *request.Span) bool {
	switch span.ServiceGraphKind() {
	case "SPAN_KIND_SERVER", "SPAN_KIND_CONSUMER":
		return true
	}
	return false
}

// learnLocal finds this instance's zone from its own IP: the server span's
// local address, or the client span's source address.
func (a *apiDepTracker) learnLocal(span *request.Span, cluster string) apiDepPlace {
	ip := span.Host
	if span.IsClientSpan() {
		ip = span.Peer
	}
	local := a.placer.place(ip, cluster)

	a.mu.Lock()
	first := !a.loggedLocal
	a.loggedLocal = true
	a.mu.Unlock()
	if first {
		slog.Info("api_dependency: instance placement", "service", span.Service.UID.Name,
			"local_ip", ip, "zone", local.zone, "workload", local.workload)
	}
	if local.zone == "" {
		return local
	}

	a.mu.Lock()
	a.local = local
	a.mu.Unlock()

	return local
}

// peerPlace is where the other end of the span runs: the caller of an entry
// span, or the server of a call that dialed an IP. Calls to host names are
// placed by the flow-builder through the callee's own counters.
func (a *apiDepTracker) peerPlace(span *request.Span, cluster string) apiDepPlace {
	if !span.IsClientSpan() {
		return a.placer.place(span.Peer, cluster)
	}
	addr := apiDepServerAddr(span)
	if !isIPAddress(addr) {
		return apiDepPlace{}
	}

	return a.placer.place(addr, cluster)
}

// apiDepServerAddr names where a call went. HTTP and gRPC carry the host on
// the wire; the other protocols carry none, so their server keeps the name
// resolved for the address dialed.
func apiDepServerAddr(span *request.Span) string {
	switch span.Type {
	case request.EventTypeHTTPClient, request.EventTypeGRPCClient:
		return request.HTTPClientServerAddr(span)
	default:
		return request.HostAsServer(span)
	}
}

func (a *apiDepTracker) addEgressLocked(dst []apiDepRecord, span *request.Span, server apiDepPlace, key string) []apiDepRecord {
	call := apiDepCall{
		parentID:   span.ParentSpanID,
		start:      span.RequestStart,
		end:        span.End,
		arrived:    a.stamp(),
		dstAPI:     span.TraceName(),
		dstKey:     key,
		serverAddr: apiDepHost(apiDepServerAddr(span)),
		server:     server,
		parented:   span.ParentSpanID.IsValid(),

		parentFromWire: span.ParentFromWire,
		trace:          span.TraceID,
	}
	a.nameFromPeersLocked(span, &call)
	if apiDepHostUnknown(span, &call) {
		return dst
	}
	t := a.traceLocked(span.TraceID)
	if e := t.entryFor(call.parentID); e != nil {
		return append(dst, apiDepRecord{entry: *e, call: call, join: joinSpan})
	}
	if len(t.calls) < apiDepMaxCallsPerTrace {
		if t.calls == nil {
			t.calls = a.callListLocked()
		}
		t.calls = append(t.calls, call)
		a.waiting[span.TraceID] = struct{}{}
	}
	return dst
}

// callListLocked returns an empty list for a trace's waiting calls, one an
// earlier trace emptied when there is one.
func (a *apiDepTracker) callListLocked() []apiDepCall {
	n := len(a.freeCalls)
	if n == 0 {
		return nil
	}
	list := a.freeCalls[n-1]
	a.freeCalls[n-1] = nil
	a.freeCalls = a.freeCalls[:n-1]
	return list
}

// keepCallsLocked is keepCalls that keeps an emptied list, when it is small,
// for the next trace's calls.
func (a *apiDepTracker) keepCallsLocked(all, kept []apiDepCall) []apiDepCall {
	got := keepCalls(all, kept)
	if got == nil && cap(all) > 0 && cap(all) <= apiDepMaxFreeCallList && len(a.freeCalls) < apiDepMaxFreeCallLists {
		a.freeCalls = append(a.freeCalls, all[:0])
	}
	return got
}

// apiDepNamedPeer is the host, and the API name under it, that one dialed
// address, port and match key carried on the wire.
type apiDepNamedPeer struct {
	host, dstAPI string
	// mixed: two hosts came to that address with that key, so it names none
	mixed bool
	// namesMixed: one host gave that key two API names (a key keeps 3.0 and
	// v3 but not a bare 3, so /api/3/x and /api/4/x share one), so a call
	// takes the host but keeps its own name
	namesMixed bool
}

// apiDepMaxNamedPeers bounds the addresses and keys remembered per service
// instance (a few hundred bytes each).
const apiDepMaxNamedPeers = 1024

// apiDepNamedKey is an address dialed and the key of a call made to it.
type apiDepNamedKey struct {
	host   string
	port   int
	dstKey string
}

func namedPeerKey(span *request.Span, dstKey string) apiDepNamedKey {
	return apiDepNamedKey{host: span.Host, port: span.HostPort, dstKey: dstKey}
}

// apiDepUnreadConn is the host a connection whose host went unread was named
// after. A connection carries one host (a proxy pools connections per
// upstream cluster, and a cluster sends one host), so when two of its keys
// name different hosts, the names learnt for its address are not its own and
// it keeps its address.
type apiDepUnreadConn struct {
	host     string
	conflict bool
}

// apiDepConnKey is a connection: its two ends.
type apiDepConnKey struct {
	peer     string
	peerPort int
	host     string
	hostPort int
}

func connKey(span *request.Span) apiDepConnKey {
	return apiDepConnKey{peer: span.Peer, peerPort: span.PeerPort, host: span.Host, hostPort: span.HostPort}
}

// unreadConnHostLocked returns the host the call's connection takes for a key
// whose address names host, or "" when the connection's keys disagree.
func (a *apiDepTracker) unreadConnHostLocked(span *request.Span, host string) string {
	if span.PeerPort == 0 {
		return ""
	}
	k := connKey(span)
	c, ok := a.conns[k]
	switch {
	case !ok:
		if len(a.connsFIFO) >= apiDepMaxNamedPeers {
			delete(a.conns, a.connsFIFO[0])
			a.connsFIFO = a.connsFIFO[1:]
		}
		a.connsFIFO = append(a.connsFIFO, k)
		a.conns[k] = apiDepUnreadConn{host: host}
		return host
	case c.conflict:
		return ""
	case c.host != host:
		a.conns[k] = apiDepUnreadConn{conflict: true}
		return ""
	}
	return host
}

// apiDepHostUnknown says whether an HTTP or gRPC call is still known only by
// the IP address it dialed once nameFromPeersLocked has run: its host did not
// come off the wire (every HTTP/1.1 and HTTP/2 client sends one) and its
// process's other calls did not name it. Such a call is left out of the rows:
// named by an address and the generic shape of its path, it would show one
// destination twice. A call whose Host header itself is an IP address keeps
// it, and other protocols, which carry no host, keep the address they dialed.
func apiDepHostUnknown(span *request.Span, c *apiDepCall) bool {
	if span.Type != request.EventTypeHTTPClient && span.Type != request.EventTypeGRPCClient {
		return false
	}
	if span.RequestAuthority != "" || request.HostFromSchemeHost(span) != "" {
		return false
	}
	return c.serverAddr == apiDepHost(request.HostWithoutPort(request.DialedAddr(span))) && isIPAddress(c.serverAddr)
}

// nameFromPeersLocked names a call whose host is not on the wire after the
// calls of the same process that carried one. An HTTP/2 client sends a host
// in full once per connection and refers to it by table index after, so a
// call on a connection whose first header block went unread shows only the
// address it dialed. When this process's readable calls to that address and
// port with the same match key all carried one host, that host is the call's,
// and so is the API name it gave the key while it gave only one; with two
// hosts the call keeps its address, and so does a connection whose keys name
// different hosts.
func (a *apiDepTracker) nameFromPeersLocked(span *request.Span, c *apiDepCall) {
	// only a key read from the call's own path names an API: a call whose
	// path went unread too (an unnamed "grpc" call) keys by its span name,
	// which every unread call to the address shares
	if c.dstKey == "" || span.Host == "" || span.Path == "" ||
		(span.Type != request.EventTypeHTTPClient && span.Type != request.EventTypeGRPCClient) {
		return
	}
	k := namedPeerKey(span, c.dstKey)
	if c.serverAddr != apiDepHost(request.HostWithoutPort(request.DialedAddr(span))) {
		p, ok := a.named[k]
		switch {
		case !ok:
			if len(a.namedFIFO) >= apiDepMaxNamedPeers {
				delete(a.named, a.namedFIFO[0])
				a.namedFIFO = a.namedFIFO[1:]
			}
			a.namedFIFO = append(a.namedFIFO, k)
			a.named[k] = apiDepNamedPeer{host: c.serverAddr, dstAPI: c.dstAPI}
		case p.mixed:
		case p.host != c.serverAddr:
			a.named[k] = apiDepNamedPeer{mixed: true}
		case p.dstAPI != c.dstAPI && !p.namesMixed:
			p.namesMixed = true
			a.named[k] = p
		}
		return
	}
	if p, ok := a.named[k]; ok && !p.mixed && a.unreadConnHostLocked(span, p.host) != "" {
		c.serverAddr, c.server = p.host, apiDepPlace{}
		if !p.namesMixed {
			c.dstAPI = p.dstAPI
		}
	}
}

func (a *apiDepTracker) addEntryLocked(dst []apiDepRecord, span *request.Span, client apiDepPlace, key string) ([]apiDepRecord, apiDepEntry, bool) {
	entry := apiDepEntry{
		spanID: span.SpanID,
		start:  span.RequestStart,
		end:    span.End,
		api:    span.TraceName(),
		key:    key,
		host:   entryHost(span),
		client: client,
	}
	records := a.rememberEntryLocked(dst, span.TraceID, entry)
	if a.proxy == apiDepProxyYes {
		a.rememberKindLocked(entry)
	}
	// Alias patch: the app echoed its own trace id for this request, so its
	// egress calls may carry either id — remember the entry under both.
	if span.AliasTraceID.IsValid() && span.AliasTraceID != span.TraceID {
		alias := entry
		alias.viaAlias = true
		records = a.rememberEntryLocked(records, span.AliasTraceID, alias)
	}
	return records, entry, true
}

// rememberEntryLocked stores the entry for its trace and attributes the calls
// that name it as their parent. The rest wait for the sweeper.
func (a *apiDepTracker) rememberEntryLocked(dst []apiDepRecord, id trace2.TraceID, entry apiDepEntry) []apiDepRecord {
	t := a.traceLocked(id)
	if len(t.entries) < apiDepMaxEntriesPerTrace {
		t.entries = append(t.entries, entry)
	}
	t.lastEntry = a.stamp()

	if entry.viaAlias {
		return dst
	}
	return a.takeCallsUnderLocked(dst, t, entry.spanID)
}

// takeCallsUnderLocked attributes the trace's waiting calls whose parent is
// the span, or an internal span below it, to that span's entry, appending
// their records to dst.
func (a *apiDepTracker) takeCallsUnderLocked(dst []apiDepRecord, t *apiDepTrace, span trace2.SpanID) []apiDepRecord {
	if len(t.calls) == 0 {
		return dst
	}
	kept := t.calls[:0]
	for _, c := range t.calls {
		if e := t.entryFor(c.parentID); c.parentID.IsValid() && e != nil && e.spanID == span {
			dst = append(dst, apiDepRecord{entry: *e, call: c, join: joinSpan})
			continue
		}
		kept = append(kept, c)
	}
	t.calls = a.keepCallsLocked(t.calls, kept)
	return dst
}

// keepCalls returns the calls still waiting, reusing the list's array. Slots
// past them are zeroed so their strings can go, and an empty list gives its
// array back: a trace stays remembered long after its calls are attributed,
// and its array (up to apiDepMaxCallsPerTrace calls) need not stay with it.
func keepCalls(all, kept []apiDepCall) []apiDepCall {
	clear(all[len(kept):])
	if len(kept) == 0 {
		return nil
	}
	return kept
}

// addLinkLocked remembers an internal span under its parent; calls already
// waiting under it may now reach their entry
func (a *apiDepTracker) addLinkLocked(dst []apiDepRecord, span *request.Span) []apiDepRecord {
	if !span.ParentSpanID.IsValid() {
		return dst
	}
	t := a.traceLocked(span.TraceID)
	if t.links == nil {
		t.links = map[trace2.SpanID]trace2.SpanID{}
	}
	if len(t.links) >= apiDepMaxLinksPerTrace {
		return dst
	}
	t.links[span.SpanID] = span.ParentSpanID
	e := t.entryFor(span.SpanID)
	if e == nil {
		return dst
	}
	return a.takeCallsUnderLocked(dst, t, e.spanID)
}

// traceLocked returns the trace's state, creating it (and evicting the oldest
// trace beyond the cap) when it is new.
func (a *apiDepTracker) traceLocked(id trace2.TraceID) *apiDepTrace {
	if t := a.traces[id]; t != nil {
		return t
	}
	var t *apiDepTrace
	if len(a.fifo) >= apiDepMaxTraces {
		oldest := a.fifo[0]
		a.fifo = a.fifo[1:]
		// the evicted trace's state is taken over by the new one
		t = a.traces[oldest]
		delete(a.traces, oldest)
		delete(a.waiting, oldest)
	}
	if t == nil {
		t = &apiDepTrace{}
	} else {
		a.resetTraceLocked(t)
	}
	a.traces[id] = t
	a.fifo = append(a.fifo, id)
	return t
}

// resetTraceLocked empties an evicted trace for a new one, keeping its entry
// list and handing its call list back.
func (a *apiDepTracker) resetTraceLocked(t *apiDepTrace) {
	a.keepCallsLocked(t.calls, nil)
	clear(t.entries)
	*t = apiDepTrace{entries: t.entries[:0]}
}

// sweep attributes every waiting call whose wait is over.
func (a *apiDepTracker) sweep(now time.Time) {
	a.mu.Lock()
	var records []apiDepRecord
	for id := range a.waiting {
		t := a.traces[id]
		if t == nil {
			delete(a.waiting, id)
			continue
		}
		// most waiting calls keep waiting: the list is rewritten only from the
		// first call that leaves it
		var kept []apiDepCall
		left := false
		for i, c := range t.calls {
			rec, done := attributeWaiting(t, c, now)
			if rec != nil {
				records = append(records, *rec)
			}
			switch {
			case done && !left:
				left, kept = true, t.calls[:i]
			case !done && left:
				kept = append(kept, c)
			}
		}
		if left {
			t.calls = a.keepCallsLocked(t.calls, kept)
		}
		if len(t.calls) == 0 {
			delete(a.waiting, id)
		}
	}
	records = a.joinProxyForwardsLocked(records)
	records = append(records, a.sweepProxyLocked(now)...)
	cluster, local := a.cluster, a.local
	a.mu.Unlock()

	a.record(records, cluster, local)
}

// attributeWaiting decides the entry of a waiting call. done reports whether
// the call leaves the waiting list (attributed, counted as ambiguous, or
// dropped). Before choosing by window, the call and the trace's latest entry
// must both be settle-old: a sibling entry that also holds the call, or the
// entry the call names as parent, may still be on its way. A parent no entry
// carries may also be a span id from another process (a foreign wire id).
func attributeWaiting(t *apiDepTrace, c apiDepCall, now time.Time) (rec *apiDepRecord, done bool) {
	entries := t.entries
	if e := t.entryFor(c.parentID); e != nil {
		return &apiDepRecord{entry: *e, call: c, join: joinSpan}, true
	}
	waited := now.Sub(c.arrived)
	if waited < apiDepSettle || now.Sub(t.lastEntry) < apiDepSettle {
		return nil, false
	}
	if rec := placeByWindow(entries, c); rec != nil {
		return rec, true
	}
	// No entry holds the call yet: one may still be open. Past the wait,
	// attribute it only when the trace leaves nothing to choose.
	if waited < apiDepMaxWait {
		return nil, false
	}
	if len(entries) == 0 {
		return nil, true
	}
	if sameAPI(entries) {
		return &apiDepRecord{entry: entries[0], call: c, join: joinTrace}, true
	}
	return ambiguousRecord(c), true
}

// placeByWindow attributes a call to the innermost known entry whose window
// contains it. Nil means no known entry contains the call.
func placeByWindow(entries []apiDepEntry, c apiDepCall) *apiDepRecord {
	var containing []*apiDepEntry
	for i := range entries {
		if entries[i].contains(&c) {
			containing = append(containing, &entries[i])
		}
	}
	if len(containing) == 0 {
		return nil
	}
	join := joinWindow
	if sameAPI(entries) {
		join = joinTrace
	}
	if e := innermost(containing); e != nil {
		return &apiDepRecord{entry: *e, call: c, join: join}
	}
	return ambiguousRecord(c)
}

// innermost returns the entry that every other candidate contains, or one of
// several candidates sharing a single API. Nil means the candidates disagree.
func innermost(candidates []*apiDepEntry) *apiDepEntry {
	smallest := candidates[0]
	for _, e := range candidates[1:] {
		if e.end-e.start < smallest.end-smallest.start {
			smallest = e
		}
	}
	nested := true
	for _, e := range candidates {
		if e.start > smallest.start || e.end < smallest.end {
			nested = false
			break
		}
	}
	if nested {
		return smallest
	}
	for _, e := range candidates {
		if e.api != smallest.api {
			return nil
		}
	}
	return smallest
}

func sameAPI(entries []apiDepEntry) bool {
	for i := 1; i < len(entries); i++ {
		if entries[i].api != entries[0].api {
			return false
		}
	}
	return true
}

// learnProxy decides once, from the span's process, whether the instance is a
// forwarding proxy.
func (a *apiDepTracker) learnProxy(span *request.Span) {
	pid := span.Service.ProcPID
	if pid == 0 {
		return
	}
	program := apiDepProgram(pid)
	kind := apiDepProxyNo
	if _, ok := apiDepProxyPrograms[program]; ok {
		kind = apiDepProxyYes
	}

	a.mu.Lock()
	a.proxy = kind
	a.mu.Unlock()
	if kind == apiDepProxyYes {
		slog.Debug("api_dependency: forwards joined by request kind", "program", program, "pid", pid)
	}
}

// rememberKindLocked keeps the latest request the proxy received of the
// entry's match key and host.
func (a *apiDepTracker) rememberKindLocked(e apiDepEntry) {
	if e.key == "" {
		return
	}
	kinds, known := a.recent[e.key]
	if !known && len(a.recent) >= apiDepProxyRecentKeys {
		return
	}
	latest := apiDepRecent{entry: e, seen: a.now()}
	for i := range kinds {
		if kinds[i].entry.host == e.host {
			kinds[i] = latest
			return
		}
	}
	if len(kinds) < apiDepProxyHostsPerKind {
		a.recent[e.key] = append(kinds, latest)
	}
}

// joinProxyForwardsLocked moves each forward the wire did not tie to a
// request of its kind to a request of its own kind. A forward with none known
// yet waits in proxyWaiting.
func (a *apiDepTracker) joinProxyForwardsLocked(records []apiDepRecord) []apiDepRecord {
	if a.proxy != apiDepProxyYes {
		return records
	}

	kept := records[:0]
	for _, r := range records {
		if wireForwardOfAnotherKind(&r) {
			if joined, ok := a.joinInTraceLocked(r.call); ok {
				kept = append(kept, joined)
			} else if len(a.wireWaiting) < apiDepProxyMaxWaiting {
				a.wireWaiting = append(a.wireWaiting, r)
			} else {
				kept = append(kept, r)
			}
			continue
		}
		if !a.forwardOfAnotherKindLocked(&r) {
			kept = append(kept, r)
			continue
		}
		if joined, ok := a.joinByKindLocked(r.call); ok {
			kept = append(kept, joined)
			continue
		}
		if len(a.proxyWaiting) < apiDepProxyMaxWaiting {
			a.proxyWaiting = append(a.proxyWaiting, r.call)
		}
	}
	return kept
}

// wireForwardOfAnotherKind says whether the wire's trace context tied a
// forward to a request of another kind.
func wireForwardOfAnotherKind(r *apiDepRecord) bool {
	switch {
	case !r.call.parentFromWire, r.join == joinKey, r.call.dstKey == "":
		return false
	case strings.HasPrefix(r.call.dstKey, apiDepProxyOwnPrefix):
		return false
	}
	return r.call.dstKey != r.entry.key
}

// joinInTraceLocked joins a forward to a request of its own kind in its own
// trace, sent to the forward's host first.
func (a *apiDepTracker) joinInTraceLocked(c apiDepCall) (apiDepRecord, bool) {
	t := a.traces[c.trace]
	if t == nil {
		return apiDepRecord{}, false
	}
	var found *apiDepEntry
	for i := range t.entries {
		e := &t.entries[i]
		if e.key != c.dstKey {
			continue
		}
		if e.host == c.serverAddr {
			found = e
			break
		}
		if found == nil {
			found = e
		}
	}
	if found == nil {
		return apiDepRecord{}, false
	}
	return apiDepRecord{entry: *found, call: c, join: joinKey}, true
}

// forwardOfAnotherKindLocked says whether a proxy's record joins a forward,
// through a trace or parent the wire did not decide, to a request of another
// kind, or to one of its kind sent to another host while the proxy receives
// that kind on the forward's own host.
func (a *apiDepTracker) forwardOfAnotherKindLocked(r *apiDepRecord) bool {
	switch {
	case r.join == joinKey, r.call.parentFromWire, r.call.dstKey == "":
		return false
	case strings.HasPrefix(r.call.dstKey, apiDepProxyOwnPrefix):
		return false
	case r.call.dstKey != r.entry.key:
		return true
	case r.call.serverAddr == "", r.call.serverAddr == r.entry.host:
		return false
	}
	// A forward the proxy sent on under a host of its own choosing names no
	// request host, and keeps the thread's request.
	for _, k := range a.recent[r.call.dstKey] {
		if k.entry.host == r.call.serverAddr {
			return true
		}
	}
	return false
}

// joinByKindLocked joins a forward to the latest request of its kind sent to
// its own host, or else to any host when every host names the kind alike.
func (a *apiDepTracker) joinByKindLocked(c apiDepCall) (apiDepRecord, bool) {
	kinds := a.recent[c.dstKey]
	if len(kinds) == 0 {
		return apiDepRecord{}, false
	}

	latest := kinds[0]
	for _, k := range kinds {
		if k.entry.host == c.serverAddr {
			return apiDepRecord{entry: k.entry, call: c, join: joinKey}, true
		}
		if k.entry.api != latest.entry.api {
			return apiDepRecord{}, false
		}
		if k.seen.After(latest.seen) {
			latest = k
		}
	}
	return apiDepRecord{entry: latest.entry, call: c, join: joinKey}, true
}

// sweepProxyLocked joins the waiting forwards whose kind is now known, drops
// those that waited apiDepMaxWait, and forgets kinds not received for as long.
func (a *apiDepTracker) sweepProxyLocked(now time.Time) []apiDepRecord {
	if a.proxy != apiDepProxyYes {
		return nil
	}

	var records []apiDepRecord
	wire := a.wireWaiting[:0]
	for _, r := range a.wireWaiting {
		if joined, ok := a.joinInTraceLocked(r.call); ok {
			records = append(records, joined)
			continue
		}
		if now.Sub(r.call.arrived) < apiDepSettle {
			wire = append(wire, r)
			continue
		}
		records = append(records, r)
	}
	a.wireWaiting = wire

	kept := a.proxyWaiting[:0]
	for _, c := range a.proxyWaiting {
		if joined, ok := a.joinByKindLocked(c); ok {
			records = append(records, joined)
			continue
		}
		if now.Sub(c.arrived) < apiDepMaxWait {
			kept = append(kept, c)
		}
	}
	a.proxyWaiting = kept

	for key, kinds := range a.recent {
		fresh := kinds[:0]
		for _, k := range kinds {
			if now.Sub(k.seen) <= apiDepMaxWait {
				fresh = append(fresh, k)
			}
		}
		if len(fresh) == 0 {
			delete(a.recent, key)
			continue
		}
		a.recent[key] = fresh
	}
	return records
}

// entryFor is the entry span a call with this parent belongs to, following
// internal spans up to it
func (t *apiDepTrace) entryFor(parent trace2.SpanID) *apiDepEntry {
	for range apiDepMaxLinkDepth {
		if e := entryBySpan(t.entries, parent); e != nil {
			return e
		}
		next, ok := t.links[parent]
		if !ok {
			return nil
		}
		parent = next
	}
	return nil
}

func entryBySpan(entries []apiDepEntry, parent trace2.SpanID) *apiDepEntry {
	if !parent.IsValid() {
		return nil
	}
	for i := range entries {
		if entries[i].spanID == parent && !entries[i].viaAlias {
			return &entries[i]
		}
	}
	return nil
}

func ambiguousRecord(c apiDepCall) *apiDepRecord {
	return &apiDepRecord{entry: apiDepEntry{api: apiDepAmbiguous}, call: c, join: joinAmbiguous}
}

// entryHost is the host the request was sent to: the HTTP/2 :authority, or the
// HTTP/1 Host header, without the port, in apiDepHost form. Callers'
// server_address names the same host, which stitches services together.
func entryHost(span *request.Span) string {
	if span.RequestAuthority != "" {
		return apiDepHost(request.HostWithoutPort(span.RequestAuthority))
	}
	return apiDepHost(request.HostWithoutPort(request.HostFromSchemeHost(span)))
}

// recordEntry counts one entry span by API, the host it was sent to and
// where the caller runs.
func (a *apiDepTracker) recordEntry(e *apiDepEntry, cluster string, local apiDepPlace) {
	if a.entries == nil {
		return
	}
	a.mu.Lock()
	instance := a.instance
	// a label set stored under the entry's own key holds that key as its
	// match key: the key was within the per-API bound when the set was
	// built, and keys, like sets, are never forgotten, so it still is
	key := apiDepEntryKey{api: e.api, key: e.key, host: e.host, client: e.client}
	if cached, known := a.hosts[key]; known && cached.builtFor(cluster, instance, local) {
		a.mu.Unlock()
		addInt64(a.ctx, a.entries, 1, cached.set)
		return
	}
	matchKey := a.boundedKeyLocked([4]string{"entry", e.api, e.host}, e.key)
	key.key = matchKey
	cached, known := a.hosts[key]
	if !known && len(a.hosts) >= apiDepMaxEntryKeys {
		a.mu.Unlock()
		a.countOverflow(instance)
		return
	}
	if !known || !cached.builtFor(cluster, instance, local) {
		attrs := []attribute.KeyValue{
			attribute.String("entry_api", e.api),
			attribute.String("entry_key", matchKey),
			attribute.String("entry_host", e.host),
		}
		if cluster != "" {
			attrs = append(attrs, attribute.String(string(attr.K8sClusterName.OTEL()), cluster))
		}
		attrs = a.appendIdentity(attrs, instance)
		attrs = appendLocal(attrs, local)
		attrs = appendIfSet(attrs, "client_cluster", e.client.cluster)
		attrs = appendIfSet(attrs, "client_zone", e.client.zone)
		attrs = appendIfSet(attrs, "client_workload", e.client.workload)
		cached = newAPIDepSet(attrs, cluster, instance, local)
		a.hosts[key] = cached
	}
	a.mu.Unlock()
	addInt64(a.ctx, a.entries, 1, cached.set)
}

// apiDepSet is a counter's label set with the tracker context it was built
// for: the cluster, instance and local place, which a span may learn later.
type apiDepSet struct {
	set      attribute.Set
	cluster  string
	instance string
	local    apiDepPlace
}

func newAPIDepSet(attrs []attribute.KeyValue, cluster, instance string, local apiDepPlace) apiDepSet {
	set := attribute.NewSet(attrs...)
	return apiDepSet{set: set, cluster: cluster, instance: instance, local: local}
}

func (s *apiDepSet) builtFor(cluster, instance string, local apiDepPlace) bool {
	return s.cluster == cluster && s.instance == instance && s.local == local
}

// apiDepPairLabels are the call-specific labels of an entry -> egress pair.
type apiDepPairLabels struct {
	entryAPI, entryHost, dstAPI, dstKey, serverAddr string
	parented, join, serverWorkload, serverZone      string
}

func (a *apiDepTracker) record(records []apiDepRecord, cluster string, local apiDepPlace) {
	for i := range records {
		a.recordPair(&records[i], cluster, local)
	}
}

// countOverflow counts a drop from the label-set caps, per instance like the
// counters themselves.
func (a *apiDepTracker) countOverflow(instance string) {
	attrs := a.appendIdentity(nil, instance)
	a.overfl.Add(a.ctx, 1, instrument.WithAttributeSet(attribute.NewSet(attrs...)))
}

// appendIdentity adds who owns the series: the service instance (pod) and
// the counters' epoch. The hub vmagent sums both away before storage.
func (a *apiDepTracker) appendIdentity(attrs []attribute.KeyValue, instance string) []attribute.KeyValue {
	attrs = appendIfSet(attrs, string(attr.ServiceInstanceID.OTEL()), instance)
	return append(attrs, attribute.String(apiDepEpochLabel, a.epoch))
}

// appendLocal adds the emitting instance's zone and region.
func appendLocal(attrs []attribute.KeyValue, local apiDepPlace) []attribute.KeyValue {
	attrs = appendIfSet(attrs, "zone", local.zone)
	return appendIfSet(attrs, "region", local.region)
}

func appendIfSet(attrs []attribute.KeyValue, key, value string) []attribute.KeyValue {
	if value == "" {
		return attrs
	}
	return append(attrs, attribute.String(key, value))
}

// boundedKeyLocked returns key while api has few match keys, and "" for a new
// key past apiDepMaxKeysPerAPI: the call or entry is still counted under its
// API name, and only loses the label that matches it across services.
func (a *apiDepTracker) boundedKeyLocked(api [4]string, key string) string {
	seen := a.keys[api]
	if _, known := seen[key]; known || key == "" {
		return key
	}
	if len(seen) >= apiDepMaxKeysPerAPI || (seen == nil && len(a.keys) >= apiDepMaxEntryKeys) {
		return ""
	}
	if seen == nil {
		seen = map[string]struct{}{}
		a.keys[api] = seen
	}
	seen[key] = struct{}{}

	return key
}

// recordPair counts one entry -> egress call. parented says how the call was
// tied to its entry on the wire: "w3c" (parent span on the wire), "alias"
// (joined through the trace id the app echoed in traceresponse), or "inferred"
// (same trace id, no parent span). join says how the entry was chosen.
func (a *apiDepTracker) recordPair(r *apiDepRecord, cluster string, local apiDepPlace) {
	parented := "inferred"
	switch {
	case r.entry.viaAlias:
		parented = "alias"
	case r.call.parented:
		parented = "w3c"
	}
	labels := apiDepPairLabels{
		entryAPI: r.entry.api, entryHost: r.entry.host,
		dstAPI: r.call.dstAPI, dstKey: r.call.dstKey, serverAddr: r.call.serverAddr,
		parented: parented, join: r.join,
		serverWorkload: r.call.server.workload, serverZone: r.call.server.zone,
	}
	a.mu.Lock()
	instance := a.instance
	// a label set stored under the call's own match key holds that key: it
	// was within the per-API bound, and its pair counted, when the set was
	// built, and keys, pairs and sets are never forgotten
	if cached, built := a.pairSet[labels]; built && cached.builtFor(cluster, instance, local) {
		a.mu.Unlock()
		addInt64(a.ctx, a.counter, 1, cached.set)
		return
	}
	dstKey := a.boundedKeyLocked([4]string{"call", r.entry.api, r.entry.host, r.call.dstAPI}, r.call.dstKey)
	key := [4]string{r.entry.api, r.entry.host, r.call.dstAPI, dstKey}
	labels.dstKey = dstKey
	if _, known := a.pairs[key]; !known {
		if len(a.pairs) >= apiDepMaxPairs {
			a.mu.Unlock()
			a.countOverflow(instance)
			return
		}
		a.pairs[key] = struct{}{}
	}
	cached, built := a.pairSet[labels]
	if !built || !cached.builtFor(cluster, instance, local) {
		attrs := []attribute.KeyValue{
			attribute.String("entry_api", labels.entryAPI),
			attribute.String("entry_host", labels.entryHost),
			attribute.String("dst_api", labels.dstAPI),
			attribute.String("dst_key", labels.dstKey),
			attribute.String("server_address", labels.serverAddr),
			attribute.String("parented", labels.parented),
			attribute.String("join", labels.join),
		}
		if cluster != "" {
			attrs = append(attrs, attribute.String(string(attr.K8sClusterName.OTEL()), cluster))
		}
		attrs = a.appendIdentity(attrs, instance)
		attrs = appendLocal(attrs, local)
		attrs = appendIfSet(attrs, "server_workload", labels.serverWorkload)
		attrs = appendIfSet(attrs, "server_zone", labels.serverZone)
		cached = newAPIDepSet(attrs, cluster, instance, local)
		if built || len(a.pairSet) < apiDepMaxPairSets {
			a.pairSet[labels] = cached
		}
	}
	a.mu.Unlock()
	addInt64(a.ctx, a.counter, 1, cached.set)
}
