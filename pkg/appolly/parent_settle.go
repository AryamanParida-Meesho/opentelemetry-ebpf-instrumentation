// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package appolly // import "go.opentelemetry.io/obi/pkg/appolly"

import (
	"container/list"
	"context"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// At the moment an instrumented process makes an outgoing call, eBPF cannot
// always tell whether the inbound request it would join is still being served:
// once a response has started, only its content says where it ends. Those
// children arrive marked ParentConditional and are held here until their
// parent span shows up carrying the request's real end timestamp. A child that
// started before the parent ended was part of serving it and keeps the link; a
// child that started afterwards was not, and is detached so finished requests
// stop parenting the process' later, unrelated calls.
//
// A parent that never arrives within the transaction bound leaves its children
// unprovable, and unprovable links are refused the same way.

const (
	// bounds memory, not correctness: on overflow the oldest held span is
	// settled as unproven
	maxHeldSpans = 8192
	// spans this stage has seen, for resolving children that arrive after
	// their parent
	seenSpanEnds = 65536

	settleTick = 500 * time.Millisecond
)

type spanKey struct {
	traceID [16]byte
	spanID  [8]byte
}

type heldSpan struct {
	span     request.Span
	deadline time.Time
}

type parentSettler struct {
	output *msg.Queue[[]request.Span]
	maxTx  time.Duration

	ends *spanEnds
	// held children by the parent they wait for; order tracks deadlines
	held  map[spanKey][]*list.Element
	order *list.List // of heldSpan
}

// SettleConditionalParents resolves conditionally-parented spans against their
// parent's end timestamp before anything downstream sees them.
func SettleConditionalParents(
	maxTx time.Duration,
	input, output *msg.Queue[[]request.Span],
) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		s := &parentSettler{
			output: output,
			maxTx:  maxTx,
			ends:   newSpanEnds(seenSpanEnds),
			held:   map[spanKey][]*list.Element{},
			order:  list.New(),
		}
		in := input.Subscribe(msg.SubscriberName("appolly.SettleConditionalParents"))

		return s.run(in), nil
	}
}

func (s *parentSettler) run(in <-chan []request.Span) swarm.RunFunc {
	return func(ctx context.Context) {
		defer s.output.Close()

		ticker := time.NewTicker(settleTick)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				s.flush(ctx)
				return
			case spans, ok := <-in:
				if !ok {
					s.flush(ctx)
					return
				}
				s.process(ctx, spans)
			case now := <-ticker.C:
				s.expire(ctx, now)
			}
		}
	}
}

// process settles a batch in place and forwards it; a held span leaves a gap
// that the spans after it close up. Children released by a parent in the batch
// need room of their own, so from the first release on the batch is built in a
// new slice.
func (s *parentSettler) process(ctx context.Context, spans []request.Span) {
	kept := 0 // spans[:kept] are settled, while out is nil
	var out []request.Span

	for i := range spans {
		span := &spans[i]

		// every span is a potential parent for children that arrived first
		key := spanKey{traceID: span.TraceID, spanID: span.SpanID}
		s.ends.add(key, span.End)
		if released := s.release(key, span.End); len(released) > 0 {
			if out == nil {
				out = make([]request.Span, 0, len(spans)+len(released))
				out = append(out, spans[:kept]...)
			}
			out = append(out, released...)
		}

		if span.ParentConditional && span.ParentSpanID.IsValid() {
			parent := spanKey{traceID: span.TraceID, spanID: span.ParentSpanID}
			end, ok := s.ends.get(parent)
			if !ok {
				s.hold(ctx, parent, *span)
				continue
			}
			settle(span, end)
		}

		switch {
		case out != nil:
			out = append(out, *span)
		case kept != i:
			spans[kept] = *span
			kept++
		default:
			kept++
		}
	}

	if out == nil {
		out = spans[:kept]
	}
	if len(out) > 0 {
		s.output.SendCtx(ctx, out)
	}
}

// settle keeps the parent link only when the child started while the parent
// was still running
func settle(span *request.Span, parentEnd int64) {
	if span.Start >= parentEnd {
		detachParent(span)
	}
}

// detachParent removes a stale parent without changing the trace identity that
// the span may already have propagated to downstream services.
func detachParent(span *request.Span) {
	span.ParentSpanID = [8]byte{}
}

func (s *parentSettler) hold(ctx context.Context, parent spanKey, span request.Span) {
	// refusing the link is better than unbounded memory
	if s.order.Len() >= maxHeldSpans {
		s.expireOldest(ctx)
	}

	el := s.order.PushBack(heldSpan{span: span, deadline: time.Now().Add(s.maxTx)})
	s.held[parent] = append(s.held[parent], el)
}

func (s *parentSettler) release(parent spanKey, parentEnd int64) []request.Span {
	els := s.held[parent]
	if els == nil {
		return nil
	}
	delete(s.held, parent)

	out := make([]request.Span, 0, len(els))
	for _, el := range els {
		held, ok := s.order.Remove(el).(heldSpan)
		if !ok {
			continue
		}
		settle(&held.span, parentEnd)
		out = append(out, held.span)
	}

	return out
}

func (s *parentSettler) expire(ctx context.Context, now time.Time) {
	var out []request.Span

	for front := s.order.Front(); front != nil; front = s.order.Front() {
		held, ok := front.Value.(heldSpan)
		if !ok || held.deadline.After(now) {
			break
		}
		out = append(out, s.removeHeld(front))
	}

	if len(out) > 0 {
		s.output.SendCtx(ctx, out)
	}
}

func (s *parentSettler) expireOldest(ctx context.Context) {
	front := s.order.Front()
	if front == nil {
		return
	}

	span := s.removeHeld(front)
	s.output.SendCtx(ctx, []request.Span{span})
}

// removeHeld drops the element from both indexes and settles it as unproven
func (s *parentSettler) removeHeld(el *list.Element) request.Span {
	held, _ := s.order.Remove(el).(heldSpan)

	parent := spanKey{traceID: held.span.TraceID, spanID: held.span.ParentSpanID}
	els := s.held[parent]
	for i, e := range els {
		if e == el {
			s.held[parent] = append(els[:i], els[i+1:]...)
			break
		}
	}
	if len(s.held[parent]) == 0 {
		delete(s.held, parent)
	}

	detachParent(&held.span)
	return held.span
}

// flush settles everything still held as unproven so no span is lost
func (s *parentSettler) flush(ctx context.Context) {
	var out []request.Span
	for front := s.order.Front(); front != nil; front = s.order.Front() {
		out = append(out, s.removeHeld(front))
	}

	if len(out) > 0 {
		s.output.SendCtx(ctx, out)
	}
}

// spanEnds remembers the end of the latest spans the settler saw: at least
// the last limit of them, and up to twice that. The settler's one loop is its
// only user, so it takes no lock, and remembering a span allocates nothing
// once both generations have grown.
type spanEnds struct {
	cur, prev map[spanKey]int64
	limit     int
}

func newSpanEnds(limit int) *spanEnds {
	return &spanEnds{cur: map[spanKey]int64{}, prev: map[spanKey]int64{}, limit: limit}
}

func (e *spanEnds) add(k spanKey, end int64) {
	if len(e.cur) >= e.limit {
		e.prev, e.cur = e.cur, e.prev
		clear(e.cur)
	}
	e.cur[k] = end
}

func (e *spanEnds) get(k spanKey) (int64, bool) {
	if end, ok := e.cur[k]; ok {
		return end, true
	}
	end, ok := e.prev[k]
	return end, ok
}
