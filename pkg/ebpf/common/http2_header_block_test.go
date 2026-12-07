// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

const proxiedAuthority = "storefront-web.stg.example.int"

// proxiedRequestFields mirrors a request an Envoy proxy forwards upstream: the
// authority and credentials repeat on every request of a connection, so from
// the second request on they ride as dynamic-table indexes, while the request
// id is new each time.
func proxiedRequestFields(path, requestID string) []hpack.HeaderField {
	return []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: proxiedAuthority},
		{Name: ":path", Value: path},
		{Name: "content-type", Value: "application/json"},
		{Name: "user-agent", Value: "okhttp/4.9.3"},
		{Name: "authorization", Value: "Bearer " + strings.Repeat("eyJhbGciOiJIUzI1NiJ9", 12)},
		{Name: "x-forwarded-for", Value: "10.20.30.40"},
		{Name: "x-forwarded-proto", Value: "https"},
		{Name: "x-envoy-expected-rq-timeout-ms", Value: "15000"},
		{Name: "x-request-id", Value: requestID},
	}
}

// proxiedResponseFields mirrors an upstream response through Envoy: the status
// repeats, so the second response carries it as a dynamic-table index.
func proxiedResponseFields(date string) []hpack.HeaderField {
	return []hpack.HeaderField{
		{Name: ":status", Value: "503"},
		{Name: "content-type", Value: "application/json"},
		{Name: "server", Value: "envoy"},
		{Name: "date", Value: date},
		{Name: "set-cookie", Value: "session=" + strings.Repeat("c2Vzc2lvbg", 8) + "; Path=/; HttpOnly"},
		{Name: "x-envoy-upstream-service-time", Value: "12"},
	}
}

type proxiedConnection struct {
	first, second, third []byte
}

func newProxiedConnection(t *testing.T) proxiedConnection {
	t.Helper()
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)
	frame := func(path, requestID string) []byte {
		return append([]byte(nil), enc.frame(t, proxiedRequestFields(path, requestID))...)
	}
	conn := proxiedConnection{
		first:  frame("/api/1.0/catalog", "0b4f6c1e-7a9d-4c1b-9d2e-1f0a3b5c7d9e"),
		second: frame("/api/2.0/product", "5e8d2c4a-1b3f-4e6d-8a9c-0d2e4f6a8b1c"),
		third:  frame("/api/1.0/catalog", "9a7c5e3b-2d4f-4a6c-8e1b-3c5d7f9a1b2e"),
	}

	var inline BPFHTTP2Info
	require.Greater(t, len(conn.first), len(inline.Data), "the first block must not fit the inline capture")
	require.LessOrEqual(t, len(conn.second), len(inline.Data), "the second block must fit the inline capture")
	require.LessOrEqual(t, len(conn.third), len(inline.Data), "the third block must fit the inline capture")
	return conn
}

// allPIDs lets every process's events through.
type allPIDs struct{ ServiceFilter }

func (allPIDs) ValidPID(app.PID, uint32, PIDType) bool { return true }

// h2HeaderRecord is the ring buffer record of a header event: the fixed event,
// then the header block when the kernel appended one.
func h2HeaderRecord(event BPFHTTP2Info, eventType uint8, block []byte) *ringbuf.Record {
	event.Flags = eventType
	fixed := unsafe.Slice((*byte)(unsafe.Pointer(&event)), unsafe.Sizeof(event))
	return &ringbuf.Record{RawSample: append(append([]byte(nil), fixed...), block...)}
}

func readH2HeaderRecord(t *testing.T, parseContext *EBPFParseContext, record *ringbuf.Record) {
	t.Helper()
	require.NoError(t, ReadHTTP2HeaderEvent(parseContext, record, allPIDs{}))
}

// observeCutRequests feeds a connection whose first request block is longer
// than the inline capture and appended nowhere, as the kernel reports it: the
// later blocks carry the poisoning generation the cut moved the request table
// to. It returns the spans of the second and third requests.
func observeCutRequests(t *testing.T, conn proxiedConnection, connID uint64, firstFlags uint8) (request.Span, request.Span) {
	t.Helper()
	parseContext := NewEBPFParseContext(nil, nil, nil)

	first := h2Event(conn.first, nil, connID, 1)
	first.HpackFlags = firstFlags
	observeH2Headers(t, parseContext, first, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, first)
	require.Equal(t, "/api/1.0/catalog", span.Path)
	require.Equal(t, proxiedAuthority, span.RequestAuthority)

	var spans []request.Span
	for _, next := range []struct {
		frame    []byte
		streamID uint32
	}{{conn.second, 3}, {conn.third, 5}} {
		event := h2Event(next.frame, nil, connID, next.streamID)
		// the kernel poisons the request table after a block it could not capture whole
		event.HpackFlags = h2HpackRequestUnreliable
		event.ReqHpackGen = 1
		observeH2Headers(t, parseContext, event, EventTypeKHTTP2RequestHeaders)
		spans = append(spans, completeH2(t, parseContext, event))
	}
	return spans[0], spans[1]
}

// A request block longer than the inline capture, with no whole block appended
// (one past k_h2_header_block_max), leaves a gap in the request table. On a
// connection seen from its start, the next request's reference to the
// :authority counts the entries the cut hid, so its indexed :authority and the
// third request's indexed :path read again.
func TestHeaderBlockPastInlineCaptureRealignsOnAuthority(t *testing.T) {
	second, third := observeCutRequests(t, newProxiedConnection(t), 820, h2HpackNewConnection)
	require.Equal(t, "/api/2.0/product", second.Path)
	require.Equal(t, proxiedAuthority, second.RequestAuthority)
	require.Equal(t, "/api/1.0/catalog", third.Path)
	require.Equal(t, proxiedAuthority, third.RequestAuthority)
}

// On a connection first seen mid-way, an earlier block may have carried another
// :authority, so nothing anchors the count: the request table restarts after
// the cut, and the next request's indexed :authority stays unread while its
// literal :path reads.
func TestHeaderBlockPastInlineCaptureOnJoinedConnectionLosesIndexedAuthority(t *testing.T) {
	second, third := observeCutRequests(t, newProxiedConnection(t), 824, 0)
	require.Equal(t, "/api/2.0/product", second.Path)
	require.Empty(t, second.RequestAuthority)
	require.Empty(t, third.RequestAuthority)
}

// A request block the kernel appends whole keeps the request table in step, so
// every later request on the connection reads its indexed :authority.
func TestAppendedHeaderBlockKeepsIndexedAuthority(t *testing.T) {
	conn := newProxiedConnection(t)
	parseContext := NewEBPFParseContext(nil, nil, nil)

	first := h2Event(conn.first, nil, 821, 1)
	readH2HeaderRecord(t, parseContext, h2HeaderRecord(first, EventTypeKHTTP2RequestHeaders, conn.first))
	span := completeH2(t, parseContext, first)
	require.Equal(t, "/api/1.0/catalog", span.Path)
	require.Equal(t, proxiedAuthority, span.RequestAuthority)

	for _, next := range []struct {
		frame    []byte
		streamID uint32
		path     string
	}{
		{conn.second, 3, "/api/2.0/product"},
		{conn.third, 5, "/api/1.0/catalog"},
	} {
		event := h2Event(next.frame, nil, 821, next.streamID)
		event.HpackFlags = 0
		readH2HeaderRecord(t, parseContext, h2HeaderRecord(event, EventTypeKHTTP2RequestHeaders, nil))
		span = completeH2(t, parseContext, event)
		require.Equal(t, next.path, span.Path)
		require.Equal(t, proxiedAuthority, span.RequestAuthority, "stream %d", next.streamID)
	}
}

// An appended block cut short of its frame (the frame ran past the read, or
// past k_h2_header_block_max) still yields what precedes the cut, and leaves a
// gap the next request realigns on, as an inline-only capture does.
func TestCutAppendedHeaderBlockRealignsOnAuthority(t *testing.T) {
	conn := newProxiedConnection(t)
	parseContext := NewEBPFParseContext(nil, nil, nil)

	cut := conn.first[:len(conn.first)-20]
	first := h2Event(conn.first, nil, 822, 1)
	first.Len = int32(len(cut))
	readH2HeaderRecord(t, parseContext, h2HeaderRecord(first, EventTypeKHTTP2RequestHeaders, cut))
	require.Equal(t, proxiedAuthority, completeH2(t, parseContext, first).RequestAuthority)

	second := h2Event(conn.second, nil, 822, 3)
	second.HpackFlags = h2HpackRequestUnreliable
	second.ReqHpackGen = 1
	readH2HeaderRecord(t, parseContext, h2HeaderRecord(second, EventTypeKHTTP2RequestHeaders, nil))
	span := completeH2(t, parseContext, second)
	require.Equal(t, "/api/2.0/product", span.Path)
	require.Equal(t, proxiedAuthority, span.RequestAuthority)
}

// The response side gets the same: a response block past the inline capture,
// appended whole, keeps the next response's indexed :status readable.
func TestAppendedResponseHeaderBlockKeepsIndexedStatus(t *testing.T) {
	respEnc := &h2ConnEncoder{}
	respEnc.enc = hpack.NewEncoder(&respEnc.buf)
	firstResponse := append([]byte(nil), respEnc.frame(t, proxiedResponseFields("Sun, 06 Dec 2026 10:00:00 GMT"))...)
	secondResponse := append([]byte(nil), respEnc.frame(t, proxiedResponseFields("Sun, 06 Dec 2026 10:00:01 GMT"))...)
	var inline BPFHTTP2Info
	require.Greater(t, len(firstResponse), len(inline.RetData))
	require.LessOrEqual(t, len(secondResponse), len(inline.RetData))

	for _, appended := range []bool{false, true} {
		parseContext := NewEBPFParseContext(nil, nil, nil)
		const connID = 823

		first := h2Event(nil, firstResponse, connID, 1)
		first.Len = int32(len(firstResponse))
		var block []byte
		if appended {
			block = firstResponse
		}
		readH2HeaderRecord(t, parseContext, h2HeaderRecord(first, EventTypeKHTTP2ResponseHeaders, block))

		second := h2Event(nil, secondResponse, connID, 3)
		second.Len = int32(len(secondResponse))
		if appended {
			second.HpackFlags = 0
		} else {
			second.HpackFlags = h2HpackResponseUnreliable
			second.RespHpackGen = 1
		}
		readH2HeaderRecord(t, parseContext, h2HeaderRecord(second, EventTypeKHTTP2ResponseHeaders, nil))

		h2c, ok := parseContext.h2c.Peek(connID)
		require.True(t, ok)
		response := h2c.streams[3].response
		if appended {
			require.True(t, response.ok)
			require.Equal(t, 503, response.status)
		} else {
			require.False(t, response.ok)
		}
	}
}

func TestAppendedHeaderBlockOfRecord(t *testing.T) {
	fixed := int(unsafe.Sizeof(BPFHTTP2Info{}))
	require.Nil(t, h2AppendedHeaderBlock(make([]byte, fixed-1)))
	require.Nil(t, h2AppendedHeaderBlock(make([]byte, fixed)))
	raw := make([]byte, fixed+3)
	copy(raw[fixed:], []byte{1, 2, 3})
	require.Equal(t, []byte{1, 2, 3}, h2AppendedHeaderBlock(raw))
}

// h2Step is one request header event of a connection and the generation and
// flags the kernel reports with it.
type h2Step struct {
	frame    []byte
	streamID uint32
	flags    uint8
	gen      uint8
}

func observeSteps(t *testing.T, connID uint64, steps ...h2Step) []request.Span {
	t.Helper()
	parseContext := NewEBPFParseContext(nil, nil, nil)
	var spans []request.Span
	for _, step := range steps {
		event := h2Event(step.frame, nil, connID, step.streamID)
		event.HpackFlags = step.flags
		event.ReqHpackGen = step.gen
		observeH2Headers(t, parseContext, event, EventTypeKHTTP2RequestHeaders)
		spans = append(spans, completeH2(t, parseContext, event))
	}
	return spans
}

// A generation past the one the cut moved to means a block was lost outright:
// it may have inserted anything, another :authority included, so the table
// restarts and the connection anchors nothing from then on.
func TestLostBlockAfterCutRestartsRequestTable(t *testing.T) {
	conn := newProxiedConnection(t)
	spans := observeSteps(t, 825,
		h2Step{conn.first, 1, h2HpackNewConnection, 0},
		h2Step{conn.second, 5, h2HpackRequestUnreliable, 2},
		h2Step{conn.third, 7, h2HpackRequestUnreliable, 2},
	)
	require.Equal(t, proxiedAuthority, spans[0].RequestAuthority)
	require.Equal(t, "/api/2.0/product", spans[1].Path)
	require.Empty(t, spans[1].RequestAuthority)
	require.Empty(t, spans[2].RequestAuthority)
}

const otherAuthority = "other-web.stg.example.int"

func newFramer(t *testing.T) func(fields ...hpack.HeaderField) []byte {
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)
	return func(fields ...hpack.HeaderField) []byte {
		return append([]byte(nil), enc.frame(t, fields)...)
	}
}

func getRequest(authority, path string, extra ...hpack.HeaderField) []hpack.HeaderField {
	return append([]hpack.HeaderField{
		{Name: ":authority", Value: authority},
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: path},
		{Name: ":scheme", Value: "http"},
	}, extra...)
}

var hiddenFields = []hpack.HeaderField{
	{Name: "authorization", Value: "Bearer " + strings.Repeat("eyJhbGciOiJIUzI1NiJ9", 24)},
	{Name: "x-hidden-1", Value: "1"},
	{Name: "x-hidden-2", Value: "2"},
}

// A connection that carries a second :authority (a proxy forwarding the
// original host) anchors nothing: a cut on it restarts the request table. Were
// the first host still taken as the anchor, the next request's reference to the
// second host would count to the first one's entry, and name the wrong host.
func TestSecondAuthorityOnConnectionStopsRealign(t *testing.T) {
	frame := newFramer(t)
	first := frame(getRequest(proxiedAuthority, "/a")...)
	other := frame(getRequest(otherAuthority, "/b")...)
	cut := frame(getRequest(otherAuthority, "/c", hiddenFields...)...)
	next := frame(getRequest(otherAuthority, "/d")...)
	require.Greater(t, len(cut), len(BPFHTTP2Info{}.Data))

	spans := observeSteps(t, 826,
		h2Step{first, 1, h2HpackNewConnection, 0},
		h2Step{other, 3, 0, 0},
		h2Step{cut, 5, 0, 0},
		h2Step{next, 7, h2HpackRequestUnreliable, 1},
	)
	require.Equal(t, otherAuthority, spans[2].RequestAuthority)
	require.Equal(t, "/d", spans[3].Path)
	require.Empty(t, spans[3].RequestAuthority)
}

// A cut block whose :authority falls past the cut may insert another host
// unseen, so the connection anchors nothing from then on.
func TestUnreadAuthorityInCutBlockStopsRealign(t *testing.T) {
	frame := newFramer(t)
	first := frame(getRequest(proxiedAuthority, "/a")...)
	cut := frame(
		hpack.HeaderField{Name: ":method", Value: "GET"},
		hpack.HeaderField{Name: ":scheme", Value: "http"},
		hpack.HeaderField{Name: ":path", Value: "/" + strings.Repeat("p", 300)},
		hpack.HeaderField{Name: ":authority", Value: otherAuthority},
		hpack.HeaderField{Name: "x-hidden-1", Value: "1"},
		hpack.HeaderField{Name: "x-hidden-2", Value: "2"},
		hpack.HeaderField{Name: "x-hidden-3", Value: "3"},
	)
	next := frame(getRequest(otherAuthority, "/x")...)

	spans := observeSteps(t, 828,
		h2Step{first, 1, h2HpackNewConnection, 0},
		h2Step{cut, 3, 0, 0},
		h2Step{next, 5, h2HpackRequestUnreliable, 1},
	)
	require.Empty(t, spans[1].RequestAuthority)
	require.Equal(t, "/x", spans[2].Path)
	require.Empty(t, spans[2].RequestAuthority)
}

// A connection userspace tracked before its first header block (from a
// completion or a gRPC detection) cannot vouch that it saw every block, even
// when that block carries the kernel's new-connection mark.
func TestConnectionKnownBeforeItsFirstBlockAnchorsNothing(t *testing.T) {
	conn := newProxiedConnection(t)
	parseContext := NewEBPFParseContext(nil, nil, nil)
	const connID = 829
	protocolIsGRPC(parseContext.h2c, connID)

	first := h2Event(conn.first, nil, connID, 1)
	observeH2Headers(t, parseContext, first, EventTypeKHTTP2RequestHeaders)
	require.Equal(t, proxiedAuthority, completeH2(t, parseContext, first).RequestAuthority)

	second := h2Event(conn.second, nil, connID, 3)
	second.HpackFlags = h2HpackRequestUnreliable
	second.ReqHpackGen = 1
	observeH2Headers(t, parseContext, second, EventTypeKHTTP2RequestHeaders)
	require.Empty(t, completeH2(t, parseContext, second).RequestAuthority)
}

// A completion event can reach userspace after the kernel moved to the cut's
// generation; it reports that generation as the cut userspace counted, not as
// a lost block, and the next request still realigns.
func TestCompletionWithCutGenerationKeepsRealign(t *testing.T) {
	conn := newProxiedConnection(t)
	parseContext := NewEBPFParseContext(nil, nil, nil)

	first := h2Event(conn.first, nil, 827, 1)
	observeH2Headers(t, parseContext, first, EventTypeKHTTP2RequestHeaders)
	first.HpackFlags = h2HpackRequestUnreliable
	first.ReqHpackGen = 1
	require.Equal(t, proxiedAuthority, completeH2(t, parseContext, first).RequestAuthority)

	second := h2Event(conn.second, nil, 827, 3)
	second.HpackFlags = h2HpackRequestUnreliable
	second.ReqHpackGen = 1
	observeH2Headers(t, parseContext, second, EventTypeKHTTP2RequestHeaders)
	require.Equal(t, proxiedAuthority, completeH2(t, parseContext, second).RequestAuthority)
}

func TestNextHpackGenSkipsZero(t *testing.T) {
	require.Equal(t, uint8(1), nextHpackGen(0))
	require.Equal(t, uint8(8), nextHpackGen(7))
	require.Equal(t, uint8(1), nextHpackGen(255))
}
