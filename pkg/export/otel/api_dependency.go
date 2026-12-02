// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Meesho fork patch P5: api_dependency_total — per-request join of a service
// instance's egress CLIENT spans to their entry (SERVER/CONSUMER) span,
// aggregated at the edge into a bounded counter:
//
//	api_dependency_total{entry_api, dst_api, server_address, parented}
//
// Ordering: client spans complete BEFORE their enclosing entry span, so
// egress spans are buffered per trace id and flushed when the entry span
// arrives (an entry span always completes after all the calls it caused).
// Traces whose entry span never arrives (background jobs, buffer eviction)
// are dropped, never guessed — the service-graph metric still covers them
// at service granularity.
//
// Bounds (cannot regress into a leak):
//   - pending traces per service instance: capped FIFO (evict oldest)
//   - buffered egress calls per trace: capped (drop excess, count overflow)
//   - distinct (entry_api, dst_api) pairs per instance: capped LRU-less set
//     (excess increments api_dependency_overflow_total instead)
package otel

import (
	"context"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	trace2 "go.opentelemetry.io/otel/trace"

	instrument "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

const (
	// APIDependencyTotal counts entry-API -> downstream-API calls.
	APIDependencyTotal = "api_dependency_total"
	// APIDependencyOverflow counts drops from the cardinality/pair cap.
	APIDependencyOverflow = "api_dependency_overflow_total"

	apiDepMaxPendingTraces = 8192 // in-flight traces buffered per service instance
	apiDepMaxCallsPerTrace = 64   // distinct egress calls buffered per trace
	apiDepMaxPairs         = 2048 // distinct (entry,dst) label pairs per instance
)

type apiDepCall struct {
	dstAPI     string
	serverAddr string
	parented   bool
}

// apiDepEntry is a flushed entry span remembered for late egress. viaAlias marks
// the id it is stored under as the app-echoed alias rather than the span's own id.
type apiDepEntry struct {
	api      string
	viaAlias bool
}

type apiDepPending struct {
	traceID trace2.TraceID
	calls   []apiDepCall
}

// apiDepTracker is owned by one per-service-instance Metrics set; methods are
// called from the (single-goroutine) metrics record path, but a mutex keeps it
// safe if that ever changes.
type apiDepTracker struct {
	mu      sync.Mutex
	ctx     context.Context
	counter instrument.Int64Counter
	overfl  instrument.Int64Counter

	pending map[trace2.TraceID]*apiDepPending
	fifo    []trace2.TraceID // insertion order for capped eviction
	pairs   map[[2]string]struct{}

	// entries remembers recently flushed entry spans so egress spans that are
	// DELIVERED after their entry (pipeline ordering is not guaranteed) still
	// join: on v3.44+, HTTP/1 server events can reach the metrics path before
	// the client events of the calls they caused.
	entries     map[trace2.TraceID]apiDepEntry
	entriesFifo []trace2.TraceID

	// cluster is the k8s cluster name, captured once from the first span's
	// service metadata and emitted as a datapoint attribute so it survives
	// Prometheus remote-write (resource attributes do not).
	cluster string
}

func newAPIDepTracker(ctx context.Context, counter, overflow instrument.Int64Counter) *apiDepTracker {
	return &apiDepTracker{
		ctx:     ctx,
		counter: counter,
		overfl:  overflow,
		pending: map[trace2.TraceID]*apiDepPending{},
		pairs:   map[[2]string]struct{}{},
		entries: map[trace2.TraceID]apiDepEntry{},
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
	// Spans the application creates itself (captured by the Go auto SDK) share
	// the trace id but are not requests: an otelhttp client wrapper ends before
	// the server span and would become the entry ("HTTP POST" instead of the
	// route), and a manual client span would repeat a call the probes counted.
	if span.Type == request.EventTypeManualSpan {
		return
	}
	if span.IsClientSpan() {
		a.addEgress(span)
	} else {
		a.flushEntry(span)
	}
}

func (a *apiDepTracker) addEgress(span *request.Span) {
	call := apiDepCall{
		dstAPI:     span.TraceName(),
		serverAddr: request.HTTPClientServerAddr(span),
		parented:   span.ParentSpanID.IsValid(),
	}
	a.mu.Lock()
	if a.cluster == "" {
		a.cluster = span.Service.Metadata[attr.K8sClusterName]
	}
	cluster := a.cluster
	// Entry already seen for this trace: the pipeline delivered the entry span
	// first (delivery order is not guaranteed; on v3.44+ HTTP/1 server events
	// can precede the client events of the calls they caused). Join now
	// instead of buffering an egress that would never be flushed.
	entry, entrySeen := a.entries[span.TraceID]
	if !entrySeen {
		p := a.pending[span.TraceID]
		if p == nil {
			if len(a.fifo) >= apiDepMaxPendingTraces {
				// evict the oldest pending trace (its entry span never showed up)
				oldest := a.fifo[0]
				a.fifo = a.fifo[1:]
				delete(a.pending, oldest)
			}
			p = &apiDepPending{traceID: span.TraceID}
			a.pending[span.TraceID] = p
			a.fifo = append(a.fifo, span.TraceID)
		}
		if len(p.calls) < apiDepMaxCallsPerTrace {
			p.calls = append(p.calls, call)
		}
	}
	a.mu.Unlock()

	if entrySeen {
		a.recordPair(entry.api, call, cluster, entry.viaAlias)
	}
}

func (a *apiDepTracker) flushEntry(span *request.Span) {
	a.mu.Lock()
	if a.cluster == "" {
		a.cluster = span.Service.Metadata[attr.K8sClusterName]
	}
	cluster := a.cluster
	entry := span.TraceName()
	// Remember the entry so egress spans delivered after it still join
	// (bounded: same cap and FIFO eviction scheme as pending traces).
	a.rememberEntryLocked(span.TraceID, apiDepEntry{api: entry})
	// Alias patch: the app echoed its own trace id for this request, so its
	// egress calls may carry either id — join under both.
	var pAlias *apiDepPending
	if span.AliasTraceID.IsValid() {
		a.rememberEntryLocked(span.AliasTraceID, apiDepEntry{api: entry, viaAlias: true})
		if pAlias = a.pending[span.AliasTraceID]; pAlias != nil {
			delete(a.pending, span.AliasTraceID)
		}
	}
	p := a.pending[span.TraceID]
	if p != nil {
		delete(a.pending, span.TraceID)
		// lazy FIFO cleanup: entries for deleted traces are skipped at eviction
		// time; do a compaction sweep when the slice grows far beyond the map.
		if len(a.fifo) > 2*apiDepMaxPendingTraces {
			kept := a.fifo[:0]
			for _, id := range a.fifo {
				if _, ok := a.pending[id]; ok {
					kept = append(kept, id)
				}
			}
			a.fifo = kept
		}
	}
	a.mu.Unlock()
	if p != nil {
		for _, c := range p.calls {
			a.recordPair(entry, c, cluster, false)
		}
	}
	if pAlias != nil {
		for _, c := range pAlias.calls {
			a.recordPair(entry, c, cluster, true)
		}
	}
}

// rememberEntryLocked records a flushed entry under the given trace id so
// late-delivered egress spans still join. Callers hold a.mu.
func (a *apiDepTracker) rememberEntryLocked(id trace2.TraceID, entry apiDepEntry) {
	if _, known := a.entries[id]; !known {
		if len(a.entriesFifo) >= apiDepMaxPendingTraces {
			oldest := a.entriesFifo[0]
			a.entriesFifo = a.entriesFifo[1:]
			delete(a.entries, oldest)
		}
		a.entriesFifo = append(a.entriesFifo, id)
	}
	a.entries[id] = entry
}

// recordPair counts one entry -> egress call. parented says how the call was tied
// to its entry: "w3c" (same trace, parent span on the wire), "alias" (joined through
// the trace id the app echoed in traceresponse — exact), or "inferred" (same trace
// id, no parent span).
func (a *apiDepTracker) recordPair(entry string, c apiDepCall, cluster string, viaAlias bool) {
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
	switch {
	case viaAlias:
		parented = "alias"
	case c.parented:
		parented = "w3c"
	}
	attrs := []attribute.KeyValue{
		attribute.String("entry_api", entry),
		attribute.String("dst_api", c.dstAPI),
		attribute.String("server_address", c.serverAddr),
		attribute.String("parented", parented),
	}
	if cluster != "" {
		attrs = append(attrs, attribute.String(string(attr.K8sClusterName.OTEL()), cluster))
	}
	a.counter.Add(a.ctx, 1, instrument.WithAttributeSet(attribute.NewSet(attrs...)))
}
