// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
)

func grpcRequest(path string, extra ...hpack.HeaderField) []hpack.HeaderField {
	return append([]hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: path},
		{Name: ":authority", Value: "identity-grpc.example.int"},
		{Name: "content-type", Value: "application/grpc"},
		{Name: "te", Value: "trailers"},
	}, extra...)
}

// The ring buffer had no room for the second request's header event. The kernel
// counted the one entry its block inserted, so the third request's references
// still resolve to its own path and host.
func TestDroppedRequestBlockKeepsNames(t *testing.T) {
	frame := newFramer(t)
	first := frame(grpcRequest(pathA)...)
	frame(grpcRequest(pathA, hpack.HeaderField{Name: "x-request-id", Value: "7f3a"})...) // dropped
	third := frame(grpcRequest(pathA)...)

	for _, counted := range []bool{true, false} {
		parseContext := NewEBPFParseContext(nil, nil, nil)
		const connID = 901

		event := h2Event(first, nil, connID, 1)
		observeH2Headers(t, parseContext, event, EventTypeKHTTP2RequestHeaders)
		require.Equal(t, pathA, completeH2(t, parseContext, event).Path)

		event = h2Event(third, nil, connID, 5)
		event.HpackFlags = 0
		if counted {
			event.ReqHpackLost = 1
		} else {
			// a kernel without bpf_loop reports a gap instead
			event.HpackFlags, event.ReqHpackGen = h2HpackRequestUnreliable, 1
		}
		observeH2Headers(t, parseContext, event, EventTypeKHTTP2RequestHeaders)
		h2c, ok := parseContext.h2c.Peek(connID)
		require.True(t, ok)
		if counted {
			require.Equal(t, pathA, h2c.streams[5].request.path)
			require.Equal(t, "identity-grpc.example.int", h2c.streams[5].request.authority)
		} else {
			require.Equal(t, "*", h2c.streams[5].request.path, "a restarted table cannot tell the path")
		}
	}
}

// The count is a running total: a report seen before adds nothing, a late event
// with an older one neither, and a connection first seen mid-life starts from
// the total it comes with.
func TestDroppedBlockCountIsARunningTotal(t *testing.T) {
	var last uint32
	require.Equal(t, uint32(3), hpackLostSince(&last, 3))
	require.Zero(t, hpackLostSince(&last, 3))
	require.Zero(t, hpackLostSince(&last, 2))
	require.Equal(t, uint32(2), hpackLostSince(&last, 5))
	last = ^uint32(0)
	require.Equal(t, uint32(2), hpackLostSince(&last, 1), "the total wraps")

	frame := newFramer(t)
	parseContext := NewEBPFParseContext(nil, nil, nil)
	event := h2Event(frame(grpcRequest(pathA)...), nil, 902, 41)
	event.HpackFlags = 0
	event.ReqHpackLost = 90
	observeH2Headers(t, parseContext, event, EventTypeKHTTP2RequestHeaders)
	h2c, ok := parseContext.h2c.Peek(902)
	require.True(t, ok)
	entries, _, _ := h2c.hdec.DebugState()
	require.Equal(t, 4, entries, "only the block's own insertions")
}
