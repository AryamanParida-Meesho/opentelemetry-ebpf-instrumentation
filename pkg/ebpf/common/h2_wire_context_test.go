// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/net/http2/hpack"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func w3c(i int) string {
	return fmt.Sprintf("00-%032x-%016x-01", 0xabc000+i, 0xdef000+i)
}

func w3cTrace(i int) trace.TraceID {
	c, ok := parseW3CValue(w3c(i))
	if !ok {
		panic("bad test value")
	}
	return c.traceID
}

var kernelTrace = trace.TraceID{0x99, 1, 2, 3}

// an event the kernel produced without tying the call to a request in the
// process: fresh trace, no parent (grpc-java writes from Netty threads)
func kernelEvent(frame, response []byte, connID uint64, streamID uint32, eventType request.EventType, trustedNew bool) BPFHTTP2Info {
	ev := h2Event(frame, response, connID, streamID)
	if !trustedNew {
		ev.HpackFlags = 0
	}
	ev.Type = uint8(eventType)
	ev.Tp.TraceId = kernelTrace
	ev.Tp.SpanId = [8]uint8{7}
	return ev
}

// The decoder attaches mid-connection (beyla restarted under a live grpc-java
// channel): every call's client span must still carry the app's traceparent,
// and the method name must come back once traceparent churn re-inserts :path.
func TestH2ClientSpanTakesAppTraceparentAfterMidConnectionAttach(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	// calls made before beyla attached: never observed
	for i := 0; i < 3; i++ {
		enc.frame(t, requestFields(pathA, w3c(i)))
	}

	resolvedAt := -1
	for i := 3; i < 120; i++ {
		ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(i))), nil, 77, uint32(2*i+1), request.EventTypeHTTPClient, false)
		observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
		span := completeH2(t, parseContext, ev)

		require.Equal(t, w3cTrace(i), span.TraceID, "call %d", i)
		if span.Path == pathA && resolvedAt < 0 {
			resolvedAt = i
		}
		if resolvedAt >= 0 {
			require.Equal(t, pathA, span.Path, "method stays resolved after recovery (call %d)", i)
		}
	}
	require.GreaterOrEqual(t, resolvedAt, 0, "method name recovers through traceparent churn")
	t.Logf("method resolved from call %d after attach", resolvedAt)
}

// An HTTP/2 request's span carries its user-agent, as an HTTP/1.1 one does;
// a request without one leaves it empty.
func TestH2SpanCarriesTheRequestsUserAgent(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(1))), nil, 80, 1, request.EventTypeHTTPClient, true)
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, ev)
	assert.Equal(t, "grpc-java-netty/1.60.1 (linux/amd64; openjdk 17.0.9)", span.UserAgent)

	var noUA []hpack.HeaderField
	for _, f := range requestFields(pathA, w3c(2)) {
		if f.Name != "user-agent" {
			noUA = append(noUA, f)
		}
	}
	ev = kernelEvent(enc.frame(t, noUA), nil, 80, 3, request.EventTypeHTTPClient, true)
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
	span = completeH2(t, parseContext, ev)
	assert.Empty(t, span.UserAgent)
}

// A client span the kernel tied to a request of the same trace keeps that
// request as its parent.
func TestH2ClientSpanKeepsInProcessParentOfSameTrace(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(1))), nil, 78, 1, request.EventTypeHTTPClient, true)
	ev.Tp.TraceId = w3cTrace(1)
	ev.Tp.ParentId = [8]uint8{5}
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, ev)
	assert.Equal(t, w3cTrace(1), span.TraceID)
	assert.Equal(t, trace.SpanID{5}, span.ParentSpanID)
}

// A proxy (Envoy) serves many requests per thread: the kernel can tie a call
// to another request on the thread. The trace on the wire wins.
func TestH2ClientSpanTakesWireTraceOverOtherRequest(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(1))), nil, 78, 1, request.EventTypeHTTPClient, true)
	ev.Tp.ParentId = [8]uint8{5}
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, ev)
	assert.Equal(t, w3cTrace(1), span.TraceID)
}

// A Go client's call goes out on whichever OS thread its goroutine runs on, so
// the kernel can tie it to an earlier request that thread served, one whose
// response already went out (a conditional parent). The app's traceparent names
// the real parent, and the span is ready for export with it at once.
func TestH2ClientSpanOnWireParentIsReadyAtOnce(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(1))), nil, 78, 1, request.EventTypeHTTPClient, true)
	ev.Tp.TraceId = w3cTrace(2)
	ev.Tp.ParentId = [8]uint8{5}
	ev.ParentStatus = parentStatusConditional
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, ev)

	wire, ok := parseW3CValue(w3c(1))
	require.True(t, ok)
	assert.Equal(t, wire.traceID, span.TraceID)
	assert.Equal(t, wire.spanID, span.ParentSpanID)
	assert.False(t, span.ParentConditional)
}

// A call with no parent of its own in the kernel takes the wire's parent the
// same way, ready at once.
func TestH2ClientSpanWithoutKernelParentTakesWireParent(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(3))), nil, 78, 1, request.EventTypeGRPCClient, true)
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, ev)

	wire, ok := parseW3CValue(w3c(3))
	require.True(t, ok)
	assert.Equal(t, wire.traceID, span.TraceID)
	assert.Equal(t, wire.spanID, span.ParentSpanID)
	assert.False(t, span.ParentConditional)
}

// A conditional parent of the wire's own trace is the request being served or
// one that just ended: the span keeps it, and SettleConditionalParents decides
// against that request's end.
func TestH2ClientSpanKeepsConditionalParentOfSameTrace(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(4))), nil, 78, 1, request.EventTypeHTTPClient, true)
	ev.Tp.TraceId = w3cTrace(4)
	ev.Tp.ParentId = [8]uint8{6}
	ev.ParentStatus = parentStatusConditional
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, ev)

	assert.Equal(t, w3cTrace(4), span.TraceID)
	assert.Equal(t, trace.SpanID{6}, span.ParentSpanID)
	assert.True(t, span.ParentConditional)
}

// Java -> Java over gRPC: the server span keeps the kernel's id (calls on its
// thread inherited it) and aliases the inbound traceparent the agent continues.
func TestH2ServerSpanAliasesInboundTraceparent(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	for i := 0; i < 5; i++ {
		ev := kernelEvent(enc.frame(t, requestFields(pathA, w3c(i))), nil, 79, uint32(2*i+1), request.EventTypeHTTP, true)
		observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
		span := completeH2(t, parseContext, ev)
		assert.Equal(t, kernelTrace, span.TraceID)
		assert.Equal(t, w3cTrace(i), span.AliasTraceID, "call %d", i)
		assert.Equal(t, pathA, span.Path)
	}
}

// Go -> Java first hop over gRPC: nothing comes in, so the alias is the
// traceresponse the app echoed in its trailers.
func TestH2ServerSpanAliasesTraceresponseTrailer(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	reqEnc := &h2ConnEncoder{}
	reqEnc.enc = hpack.NewEncoder(&reqEnc.buf)
	respEnc := &h2ConnEncoder{}
	respEnc.enc = hpack.NewEncoder(&respEnc.buf)

	noTP := func() []hpack.HeaderField {
		f := requestFields(pathA, "")
		return f[:len(f)-2] // no traceparent, no grpc-timeout: a plain Go client
	}

	for i := 0; i < 5; i++ {
		stream := uint32(2*i + 1)
		ev := kernelEvent(reqEnc.frame(t, noTP()), nil, 80, stream, request.EventTypeHTTP, true)
		observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)

		headers := respEnc.frame(t, []hpack.HeaderField{
			{Name: ":status", Value: "200"},
			{Name: "content-type", Value: "application/grpc"},
		})
		trailers := respEnc.frame(t, []hpack.HeaderField{
			{Name: "traceresponse", Value: w3c(100 + i)},
			{Name: "grpc-status", Value: "0"},
		})
		for _, block := range [][]byte{headers, trailers} {
			resp := kernelEvent(nil, block, 80, stream, request.EventTypeHTTP, false)
			observeH2Headers(t, parseContext, resp, EventTypeKHTTP2ResponseHeaders)
		}

		span := completeH2(t, parseContext, ev)
		assert.Equal(t, kernelTrace, span.TraceID)
		assert.Equal(t, w3cTrace(100+i), span.AliasTraceID, "call %d", i)
		assert.Equal(t, pathA, span.Path)
	}
}

// The kernel's poisoning is sticky: only a new generation restarts tracking.
func TestHpackGapSinceOnlyReportsNewGenerations(t *testing.T) {
	var last uint8
	assert.False(t, hpackGapSince(&last, 0, false))
	assert.True(t, hpackGapSince(&last, 0, true), "no generation: the flag decides")
	assert.True(t, hpackGapSince(&last, 1, true))
	assert.False(t, hpackGapSince(&last, 1, true), "same gap reported again")
	assert.True(t, hpackGapSince(&last, 2, true))
	assert.False(t, hpackGapSince(&last, 1, true), "late event from an older gap")
	last = 255
	assert.True(t, hpackGapSince(&last, 1, true), "wraps past 255, skipping 0")
}

func TestParseW3CValue(t *testing.T) {
	c, ok := parseW3CValue("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	require.True(t, ok)
	assert.Equal(t, "0af7651916cd43dd8448eb211c80319c", c.traceID.String())
	assert.Equal(t, "b7ad6b7169203331", c.spanID.String())

	for _, bad := range []string{
		"", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",
		"00-00000000000000000000000000000000-b7ad6b7169203331-01", // zero trace id
		"00-0af7651916cd43dd8448eb211c80319Z-b7ad6b7169203331-01",
		"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	} {
		_, ok := parseW3CValue(bad)
		assert.False(t, ok, bad)
	}
}

// rawLiteral encodes a literal-with-incremental-indexing field with a new name
// and no Huffman coding, as Netty sends values shorter than 512 bytes.
func rawLiteral(name, value string) []byte {
	b := []byte{0x40, byte(len(name))}
	b = append(b, name...)
	b = append(b, byte(len(value)))
	return append(b, value...)
}

// grpc-java (Netty) trailers carrying the traceresponse take 80 bytes on the
// wire: the whole frame must be captured for the alias to be read.
func TestH2ServerSpanAliasesRawNettyTrailers(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	reqEnc := &h2ConnEncoder{}
	reqEnc.enc = hpack.NewEncoder(&reqEnc.buf)

	fields := requestFields(pathA, "")
	ev := kernelEvent(reqEnc.frame(t, fields[:len(fields)-2]), nil, 81, 1, request.EventTypeHTTP, true)
	observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)

	block := append(rawLiteral("traceresponse", w3c(7)), rawLiteral("grpc-status", "0")...)
	trailers := makeHeadersFrame(t, block)
	require.Greater(t, len(trailers), 64, "the frame that overflowed the old capture")
	require.LessOrEqual(t, len(trailers), len(BPFHTTP2Info{}.RetData))

	resp := kernelEvent(nil, trailers, 81, 1, request.EventTypeHTTP, false)
	observeH2Headers(t, parseContext, resp, EventTypeKHTTP2ResponseHeaders)

	span := completeH2(t, parseContext, ev)
	assert.Equal(t, w3cTrace(7), span.AliasTraceID)
	assert.Zero(t, span.Status)
}

// A stream completed without its header block having been observed in order
// is decoded on the side: the tracked table keeps resolving later streams.
func TestH2OutOfOrderStreamKeepsTrackedTable(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)

	first := kernelEvent(enc.frame(t, requestFields(pathA, w3c(1))), nil, 82, 1, request.EventTypeHTTPClient, true)
	observeH2Headers(t, parseContext, first, EventTypeKHTTP2RequestHeaders)
	require.Equal(t, pathA, completeH2(t, parseContext, first).Path)

	// stream 3's header event is observed only after its completion arrives
	late := kernelEvent(enc.frame(t, requestFields(pathA, w3c(2))), nil, 82, 3, request.EventTypeHTTPClient, false)
	completeH2(t, parseContext, late)
	observeH2Headers(t, parseContext, late, EventTypeKHTTP2RequestHeaders)

	next := kernelEvent(enc.frame(t, requestFields(pathA, w3c(3))), nil, 82, 5, request.EventTypeHTTPClient, false)
	observeH2Headers(t, parseContext, next, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, next)
	assert.Equal(t, pathA, span.Path, "the table still resolves the indexed :path")
	assert.Equal(t, w3cTrace(3), span.TraceID)
}

// The kernel can lose a client stream by the time its trailers arrive and label
// the trailers block a request. Decoding it with the request table would insert
// the traceresponse there and break every later :path lookup.
func TestH2TrailersLabelledRequestKeepRequestTableInSync(t *testing.T) {
	parseContext := NewEBPFParseContext(nil, nil, nil)
	reqEnc := &h2ConnEncoder{}
	reqEnc.enc = hpack.NewEncoder(&reqEnc.buf)
	respEnc := &h2ConnEncoder{}
	respEnc.enc = hpack.NewEncoder(&respEnc.buf)

	for i := 0; i < 40; i++ {
		stream := uint32(2*i + 1)
		ev := kernelEvent(reqEnc.frame(t, requestFields(pathA, w3c(i))), nil, 83, stream, request.EventTypeHTTPClient, i == 0)
		observeH2Headers(t, parseContext, ev, EventTypeKHTTP2RequestHeaders)
		span := completeH2(t, parseContext, ev)
		require.Equal(t, pathA, span.Path, "call %d", i)

		trailers := respEnc.frame(t, []hpack.HeaderField{
			{Name: "traceresponse", Value: w3c(500 + i)},
			{Name: "grpc-status", Value: "0"},
		})
		mislabelled := kernelEvent(trailers, nil, 83, stream, request.EventTypeHTTP, false)
		observeH2Headers(t, parseContext, mislabelled, EventTypeKHTTP2RequestHeaders)
	}
}
