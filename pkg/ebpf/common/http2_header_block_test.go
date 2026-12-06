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

// A request block longer than the inline capture, with no whole block appended
// (one past k_h2_header_block_max), leaves the request table unreliable: the
// next request's indexed :authority cannot be read, its literal :path can.
func TestHeaderBlockPastInlineCaptureLosesIndexedAuthority(t *testing.T) {
	conn := newProxiedConnection(t)
	parseContext := NewEBPFParseContext(nil, nil, nil)

	first := h2Event(conn.first, nil, 820, 1)
	observeH2Headers(t, parseContext, first, EventTypeKHTTP2RequestHeaders)
	span := completeH2(t, parseContext, first)
	require.Equal(t, "/api/1.0/catalog", span.Path)
	require.Equal(t, proxiedAuthority, span.RequestAuthority)

	second := h2Event(conn.second, nil, 820, 3)
	// the kernel poisons the request table after a block it could not capture whole
	second.HpackFlags = h2HpackRequestUnreliable
	second.ReqHpackGen = 1
	observeH2Headers(t, parseContext, second, EventTypeKHTTP2RequestHeaders)
	span = completeH2(t, parseContext, second)
	require.Equal(t, "/api/2.0/product", span.Path)
	require.Empty(t, span.RequestAuthority)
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
// past k_h2_header_block_max) still yields what precedes the cut, and leaves
// the table unreliable as an inline-only capture does.
func TestCutAppendedHeaderBlockLeavesTableUnreliable(t *testing.T) {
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
	require.Empty(t, span.RequestAuthority)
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
