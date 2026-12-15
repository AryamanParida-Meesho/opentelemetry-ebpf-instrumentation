// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Meesho fork (alias patch): trace context the app itself put in HTTP/2 headers.
// Header injection is off, so on HTTP/2 the kernel side gives a span either the
// trace of the thread that sent it or a fresh one; for grpc-java that is never
// the app's trace, because frames are written from Netty event-loop threads.
// The app's own traceparent (and the traceresponse it echoes) carry the real id.

package ebpfcommon

import (
	"encoding/hex"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/bhpack"
)

// wireTraceContext is a W3C trace context value read off the wire.
type wireTraceContext struct {
	traceID trace.TraceID
	spanID  trace.SpanID
}

func (c wireTraceContext) valid() bool {
	return c.traceID.IsValid()
}

const (
	w3cValueLen   = 55 // 00-<32 hex>-<16 hex>-<2 hex>
	w3cTraceStart = 3
	w3cSpanStart  = w3cTraceStart + 32 + 1
	w3cFlagsStart = w3cSpanStart + 16 + 1
)

// parseW3CValue parses a version-00 traceparent/traceresponse value.
func parseW3CValue(v string) (wireTraceContext, bool) {
	var c wireTraceContext
	if len(v) != w3cValueLen || v[0] != '0' || v[1] != '0' ||
		v[w3cTraceStart-1] != '-' || v[w3cSpanStart-1] != '-' || v[w3cFlagsStart-1] != '-' {
		return c, false
	}
	if _, err := hex.Decode(c.traceID[:], []byte(v[w3cTraceStart:w3cSpanStart-1])); err != nil {
		return c, false
	}
	if _, err := hex.Decode(c.spanID[:], []byte(v[w3cSpanStart:w3cFlagsStart-1])); err != nil {
		return c, false
	}
	var flags [1]byte
	if _, err := hex.Decode(flags[:], []byte(v[w3cFlagsStart:])); err != nil {
		return c, false
	}
	return c, c.valid()
}

// wireTraceContextField reports the trace context of a decoded header field
// named name. A field whose name the decoder could not resolve (it references
// a table entry from before a gap) is taken by its value's shape: a request
// header block carries no other W3C-shaped value than traceparent, and a
// response block none other than traceresponse.
func wireTraceContextField(hf bhpack.HeaderField, name string) (wireTraceContext, bool) {
	if hf.Name != name && hf.Name != "<BAD INDEX>" {
		return wireTraceContext{}, false
	}
	return parseW3CValue(hf.Value)
}

// applyH2WireContext reconciles an HTTP/2 span with the trace context the app
// put on the wire.
//
// A client span takes the app's traceparent when the kernel could not tie it
// to a request in the process, or tied it to a request of another trace: the
// trace on the wire is the one the callee and the entry span join on. A proxy
// such as Envoy serves many requests per thread, so the thread's request is
// not the one the call belongs to. A client span whose thread request shares
// the wire's trace keeps that request as its parent.
//
// A client span that takes the wire's parent goes out as soon as it is parsed:
// the app named that parent itself, so the span carries no inferred link for
// SettleConditionalParents to hold it on.
//
// A server span keeps its own id, which calls made on its thread inherited, and
// records the app's id as its alias — the inbound traceparent, or else the
// traceresponse the app echoed when nothing came in.
func applyH2WireContext(span *request.Span, tp wireTraceContext, alias trace.TraceID) {
	if span.IsClientSpan() {
		if tp.valid() && (!span.ParentSpanID.IsValid() || tp.traceID != span.TraceID) {
			span.TraceID = tp.traceID
			span.ParentSpanID = tp.spanID
			span.ParentConditional = false
		}
		return
	}

	switch {
	case tp.valid() && tp.traceID != span.TraceID:
		span.AliasTraceID = tp.traceID
	case !tp.valid() && alias.IsValid() && alias != span.TraceID:
		span.AliasTraceID = alias
	}
}
