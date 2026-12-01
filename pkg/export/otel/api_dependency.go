// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Meesho fork patch P5: api_dependency_total — per-request join of a service
// instance's egress CLIENT spans to their entry (SERVER/CONSUMER) span,
// aggregated at the edge into a bounded counter:
//
//	api_dependency_total{entry_api, dst_api, server_address, parented}
//
// Ordering: client spans complete before their enclosing entry span, but they
// are not always delivered before it. Egress spans are buffered per trace id
// and flushed when the entry span arrives; the finished entry is then kept for
// a short while so that egress spans delivered after it, and that ran inside
// its time window, still join it.
//
// Calls that never join an entry (background jobs, consumers, buffer
// eviction, per-request cap, a parent the settler refused) are dropped, never
// guessed, and counted in api_dependency_dropped_total{reason}. The service-graph metric still covers
// them at service granularity.
//
// Bounds (cannot regress into a leak):
//   - pending traces per service instance: capped FIFO (evict oldest), and
//     expired after apiDepPendingTTL
//   - buffered egress calls per trace: capped (drop excess, count it)
//   - finished entries kept for late calls: capped FIFO, expired after
//     apiDepFinishedTTL
//   - distinct (entry_api, dst_api) pairs per instance: capped LRU-less set
//     (excess increments api_dependency_overflow_total instead)
package otel

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	trace2 "go.opentelemetry.io/otel/trace"

	instrument "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

const (
	// APIDependencyTotal counts entry-API -> downstream-API calls.
	APIDependencyTotal = "api_dependency_total"
	// APIDependencyOverflow counts drops from the cardinality/pair cap.
	APIDependencyOverflow = "api_dependency_overflow_total"
	// APIDependencyDropped counts egress calls that never joined an entry.
	APIDependencyDropped = "api_dependency_dropped_total"

	apiDepMaxPendingTraces = 8192 // in-flight traces buffered per service instance
	apiDepMaxCallsPerTrace = 64   // distinct egress calls buffered per trace
	apiDepMaxPairs         = 2048 // distinct (entry,dst) label pairs per instance
	apiDepMaxFinished      = 8192 // finished entries remembered for late calls

	// how long buffered calls wait for their entry span
	apiDepPendingTTL = 30 * time.Second
	// how long a finished entry accepts calls delivered after it
	apiDepFinishedTTL = 5 * time.Second
)

// apiDepDrops tallies dropped calls while the lock is held; they are counted
// after it is released.
type apiDepDrops struct {
	perRequestCap int64 // reason="per_request_cap"
	evicted       int64 // reason="pending_evicted"
	noEntry       int64 // reason="no_entry"
	detached      int64 // reason="parent_detached"
}

type apiDepCall struct {
	dstAPI     string
	serverAddr string
	parented   bool
}

type apiDepPending struct {
	traceID trace2.TraceID
	calls   []apiDepCall
	since   time.Time
}

// apiDepFinished is an entry span that already flushed its buffered calls.
type apiDepFinished struct {
	entry      string
	spanID     trace2.SpanID
	start, end int64 // span monotonic timestamps
	expires    time.Time
}

// apiDepQueued keeps insertion order for capped eviction and expiry. The
// timestamp tells a live map entry apart from a later one with the same id.
type apiDepQueued struct {
	traceID trace2.TraceID
	at      time.Time
}

// apiDepTracker is owned by one per-service-instance Metrics set; methods are
// called from the (single-goroutine) metrics record path, but a mutex keeps it
// safe if that ever changes.
type apiDepTracker struct {
	mu      sync.Mutex
	ctx     context.Context
	counter instrument.Int64Counter
	overfl  instrument.Int64Counter
	dropped instrument.Int64Counter
	now     func() time.Time

	pending      map[trace2.TraceID]*apiDepPending
	pendingOrder []apiDepQueued
	finished     map[trace2.TraceID]apiDepFinished
	finishOrder  []apiDepQueued
	pairs        map[[2]string]struct{}
}

func newAPIDepTracker(ctx context.Context, counter, overflow, dropped instrument.Int64Counter) *apiDepTracker {
	return &apiDepTracker{
		ctx:      ctx,
		counter:  counter,
		overfl:   overflow,
		dropped:  dropped,
		now:      time.Now,
		pending:  map[trace2.TraceID]*apiDepPending{},
		finished: map[trace2.TraceID]apiDepFinished{},
		pairs:    map[[2]string]struct{}{},
	}
}

// Span feeds every span of the service instance through the tracker.
func (a *apiDepTracker) Span(span *request.Span) {
	if a == nil {
		return
	}
	if !span.TraceID.IsValid() {
		return
	}
	if span.IsClientSpan() {
		a.addEgress(span)
	} else {
		a.flushEntry(span)
	}
}

// parentDetached tells a call whose parent the conditional-parent settler
// refused (it started after its request had ended). The settler keeps the trace
// id for downstream consistency, so the trace id alone is no link to an entry.
func parentDetached(span *request.Span) bool {
	return span.ParentConditional && !span.ParentSpanID.IsValid()
}

func (a *apiDepTracker) addEgress(span *request.Span) {
	if parentDetached(span) {
		a.countDrops(&apiDepDrops{detached: 1})
		return
	}

	call := apiDepCall{
		dstAPI:     span.TraceName(),
		serverAddr: request.HTTPClientHost(span),
		parented:   span.ParentSpanID.IsValid(),
	}
	var drops apiDepDrops
	defer a.countDrops(&drops)

	a.mu.Lock()
	now := a.now()
	a.expire(now, &drops)

	if entry, ok := a.lateEntry(span, now); ok {
		a.mu.Unlock()
		a.recordPair(entry, call)
		return
	}
	defer a.mu.Unlock()

	p := a.pending[span.TraceID]
	if p == nil {
		p = a.newPending(span.TraceID, now, &drops)
	}
	if len(p.calls) >= apiDepMaxCallsPerTrace {
		drops.perRequestCap++
		return
	}
	p.calls = append(p.calls, call)
}

// lateEntry returns the finished entry a call delivered after its entry span
// belongs to: same trace, and either the call's parent is that entry span (a
// call made after the response, e.g. fire-and-forget) or the call ran inside
// the entry's time window. A later request of the same trace entering this
// service has another span id and runs later, so it is not mistaken for it.
func (a *apiDepTracker) lateEntry(span *request.Span, now time.Time) (string, bool) {
	f, ok := a.finished[span.TraceID]
	if !ok || now.After(f.expires) {
		return "", false
	}
	if f.spanID.IsValid() && span.ParentSpanID == f.spanID {
		return f.entry, true
	}
	if span.Start < f.start || span.End > f.end {
		return "", false
	}
	return f.entry, true
}

func (a *apiDepTracker) newPending(id trace2.TraceID, now time.Time, drops *apiDepDrops) *apiDepPending {
	if len(a.pending) >= apiDepMaxPendingTraces {
		a.evictOldestPending(drops)
	}
	p := &apiDepPending{traceID: id, since: now}
	a.pending[id] = p
	a.pendingOrder = append(a.pendingOrder, apiDepQueued{traceID: id, at: now})
	return p
}

// evictOldestPending drops the oldest pending trace (its entry span never
// showed up in time).
func (a *apiDepTracker) evictOldestPending(drops *apiDepDrops) {
	for len(a.pendingOrder) > 0 {
		q := a.pendingOrder[0]
		a.pendingOrder = a.pendingOrder[1:]
		p, ok := a.pending[q.traceID]
		if !ok || !p.since.Equal(q.at) {
			continue // already flushed or replaced
		}
		delete(a.pending, q.traceID)
		drops.evicted += int64(len(p.calls))
		return
	}
}

// expire drops pending traces whose entry never arrived and forgets finished
// entries past their late-call window. Both queues are in insertion order.
func (a *apiDepTracker) expire(now time.Time, drops *apiDepDrops) {
	for len(a.pendingOrder) > 0 {
		q := a.pendingOrder[0]
		p, ok := a.pending[q.traceID]
		if ok && p.since.Equal(q.at) {
			if now.Sub(p.since) < apiDepPendingTTL {
				break
			}
			delete(a.pending, q.traceID)
			drops.noEntry += int64(len(p.calls))
		}
		a.pendingOrder = a.pendingOrder[1:]
	}
	for len(a.finishOrder) > 0 {
		q := a.finishOrder[0]
		f, ok := a.finished[q.traceID]
		if ok && f.expires.Equal(q.at) && now.Before(f.expires) {
			break
		}
		if ok && f.expires.Equal(q.at) {
			delete(a.finished, q.traceID)
		}
		a.finishOrder = a.finishOrder[1:]
	}
}

func (a *apiDepTracker) flushEntry(span *request.Span) {
	var drops apiDepDrops
	defer a.countDrops(&drops)

	entry := span.TraceName()
	a.mu.Lock()
	now := a.now()
	a.expire(now, &drops)
	p := a.pending[span.TraceID]
	delete(a.pending, span.TraceID)
	a.rememberFinished(span, entry, now)
	a.mu.Unlock()

	if p == nil {
		return
	}
	for _, c := range p.calls {
		a.recordPair(entry, c)
	}
}

func (a *apiDepTracker) rememberFinished(span *request.Span, entry string, now time.Time) {
	if len(a.finished) >= apiDepMaxFinished {
		a.forgetOldestFinished()
	}
	expires := now.Add(apiDepFinishedTTL)
	a.finished[span.TraceID] = apiDepFinished{entry: entry, spanID: span.SpanID, start: span.Start, end: span.End, expires: expires}
	a.finishOrder = append(a.finishOrder, apiDepQueued{traceID: span.TraceID, at: expires})
}

func (a *apiDepTracker) forgetOldestFinished() {
	for len(a.finishOrder) > 0 {
		q := a.finishOrder[0]
		a.finishOrder = a.finishOrder[1:]
		if f, ok := a.finished[q.traceID]; ok && f.expires.Equal(q.at) {
			delete(a.finished, q.traceID)
			return
		}
	}
}

func (a *apiDepTracker) countDrops(drops *apiDepDrops) {
	a.countDrop("per_request_cap", drops.perRequestCap)
	a.countDrop("pending_evicted", drops.evicted)
	a.countDrop("no_entry", drops.noEntry)
	a.countDrop("parent_detached", drops.detached)
}

func (a *apiDepTracker) countDrop(reason string, n int64) {
	if n == 0 {
		return
	}
	a.dropped.Add(a.ctx, n, instrument.WithAttributeSet(attribute.NewSet(attribute.String("reason", reason))))
}

func (a *apiDepTracker) recordPair(entry string, c apiDepCall) {
	key := [2]string{entry, c.dstAPI}
	a.mu.Lock()
	_, known := a.pairs[key]
	if !known {
		if len(a.pairs) >= apiDepMaxPairs {
			a.mu.Unlock()
			a.overfl.Add(a.ctx, 1)
			return
		}
		a.pairs[key] = struct{}{}
	}
	a.mu.Unlock()
	parented := "inferred"
	if c.parented {
		parented = "w3c"
	}
	a.counter.Add(a.ctx, 1, instrument.WithAttributeSet(attribute.NewSet(
		attribute.String("entry_api", entry),
		attribute.String("dst_api", c.dstAPI),
		attribute.String("server_address", c.serverAddr),
		attribute.String("parented", parented),
	)))
}
