// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bhpack

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
)

const gapHost = "svc.example.int"

var gapAnchor = HeaderField{Name: ":authority", Value: gapHost}

// encodeCut encodes fields as one block and returns it with the offset where
// the field at index cutBefore starts: a capture cut there sees every field
// before it whole and none of the rest.
func encodeCut(t *testing.T, enc *hpack.Encoder, buf *bytes.Buffer, cutBefore int, fields ...hpack.HeaderField) ([]byte, int) {
	t.Helper()
	buf.Reset()
	cut := -1
	for i, f := range fields {
		if i == cutBefore {
			cut = buf.Len()
		}
		require.NoError(t, enc.WriteField(f))
	}
	require.GreaterOrEqual(t, cut, 0)
	return append([]byte{}, buf.Bytes()...), cut
}

// decodeCut decodes a block captured up to cut, as a decoder sees a header
// event's inline capture, and records the gap.
func decodeCut(t *testing.T, d *Decoder, block []byte, cut int) []HeaderField {
	t.Helper()
	fields := decodeAll(t, d, block[:cut])
	_ = d.Close()
	d.MarkGap()
	return fields
}

func fieldValue(fields []HeaderField, name string) (string, bool) {
	for _, f := range fields {
		if f.Name == name {
			return f.Value, true
		}
	}
	return "", false
}

func goOrderRequest(path string) []hpack.HeaderField {
	return []hpack.HeaderField{
		{Name: ":authority", Value: gapHost},
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: path},
		{Name: ":scheme", Value: "http"},
		{Name: "cookie", Value: "session=" + strings.Repeat("c", 200)},
		{Name: "authorization", Value: "Bearer " + strings.Repeat("t", 200)},
	}
}

// The case a 256-byte capture runs into: the host and path are inserted before
// the cut, the cookie and authorization after it. The next request references
// the host as #65, which the decoder holds at #63; that reference counts the
// two hidden entries, and the path's #64 resolves with them.
func TestGapCountedFromTheHostReference(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	first, cut := encodeCut(t, enc, &buf, 4, goOrderRequest("/api/x")...)
	second := encodeFields(t, enc, &buf, goOrderRequest("/api/x")...)

	d := NewDecoder(4096, nil)
	seen := decodeCut(t, d, first, cut)
	host, _ := fieldValue(seen, ":authority")
	require.Equal(t, gapHost, host)
	require.True(t, d.GapPending())

	require.Equal(t, byte(0x80|65), second[0], "the host rides as #65")
	require.True(t, d.RealignOn(second, gapAnchor))
	require.False(t, d.GapPending())

	fields := decodeAll(t, d, second)
	host, _ = fieldValue(fields, ":authority")
	path, _ := fieldValue(fields, ":path")
	assert.Equal(t, gapHost, host)
	assert.Equal(t, "/api/x", path)
	_, cookieKnown := fieldValue(fields, "cookie")
	assert.False(t, cookieKnown, "a hidden entry stays unknown")
	assert.Equal(t, badIndexName, fields[4].Name)
}

// Without RealignOn, a pending gap leaves references past the newer entries
// unknown, and later insertions still resolve.
func TestGapLeavesOlderReferencesUnknown(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	first, cut := encodeCut(t, enc, &buf, 4, goOrderRequest("/api/x")...)
	second := encodeFields(t, enc, &buf, append(goOrderRequest("/api/x"),
		hpack.HeaderField{Name: "x-request-id", Value: "r-2"})...)
	third := encodeFields(t, enc, &buf, hpack.HeaderField{Name: "x-request-id", Value: "r-2"})

	d := NewDecoder(4096, nil)
	decodeCut(t, d, first, cut)

	fields := decodeAll(t, d, second)
	_, hostKnown := fieldValue(fields, ":authority")
	assert.False(t, hostKnown)
	assert.True(t, d.GapPending(), "an unresolved reference does not reset a gap")

	fields = decodeAll(t, d, third)
	assert.Equal(t, []HeaderField{{Name: "x-request-id", Value: "r-2"}}, fields, "an entry inserted since the gap resolves")
}

// A client that sends :path before :authority: each unresolved reference is
// tried as the host's, and only the true one gives a well formed request.
func TestGapCountedWithPathBeforeAuthority(t *testing.T) {
	request := func() []hpack.HeaderField {
		return []hpack.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/pkg.Service/Method"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: gapHost},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "user-agent", Value: "grpc-java-netty/1.68.1"},
			{Name: "x-big", Value: strings.Repeat("b", 300)},
		}
	}
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	first, cut := encodeCut(t, enc, &buf, 6, request()...)
	second := encodeFields(t, enc, &buf, request()...)

	d := NewDecoder(4096, nil)
	decodeCut(t, d, first, cut)
	require.True(t, d.RealignOn(second, gapAnchor))

	fields := decodeAll(t, d, second)
	path, _ := fieldValue(fields, ":path")
	host, _ := fieldValue(fields, ":authority")
	agent, _ := fieldValue(fields, "user-agent")
	assert.Equal(t, "/pkg.Service/Method", path)
	assert.Equal(t, gapHost, host)
	assert.Equal(t, "grpc-java-netty/1.68.1", agent, "seen before the cut, so it resolves too")
}

// A :path the block inserts before referencing the host moves the host one
// index further; the count leaves that insertion out.
func TestGapCountedPastAPathInsertedFirst(t *testing.T) {
	request := func(path string) []hpack.HeaderField {
		return []hpack.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":path", Value: path},
			{Name: ":authority", Value: gapHost},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "x-big", Value: strings.Repeat("b", 300)},
		}
	}
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	first, cut := encodeCut(t, enc, &buf, 5, request("/pkg.Service/First")...)
	second := encodeFields(t, enc, &buf, request("/pkg.Service/Second")...)

	d := NewDecoder(4096, nil)
	decodeCut(t, d, first, cut)
	require.True(t, d.RealignOn(second, gapAnchor))

	fields := decodeAll(t, d, second)
	path, _ := fieldValue(fields, ":path")
	host, _ := fieldValue(fields, ":authority")
	contentType, _ := fieldValue(fields, "content-type")
	assert.Equal(t, "/pkg.Service/Second", path)
	assert.Equal(t, gapHost, host)
	assert.Equal(t, "application/grpc", contentType)
}

// Two references, each of which gives a well formed request when taken as the
// host's: with the table [/p1, host, /p2], one hidden entry reads #64 #65 as
// host and /p1, two read them as /p2 and host. Neither count is taken.
func TestGapNotCountedWhenTwoCountsHold(t *testing.T) {
	insertPath := func(p string) []byte { return append([]byte{0x44, byte(len(p))}, p...) }
	var block []byte
	block = append(block, insertPath("/p1")...)
	block = append(block, 0x41, byte(len(gapHost)))
	block = append(block, gapHost...)
	block = append(block, insertPath("/p2")...)

	d := NewDecoder(4096, nil)
	decodeAll(t, d, block)
	d.MarkGap()

	assert.False(t, d.RealignOn([]byte{0x80 | 64, 0x82, 0x80 | 65, 0x86}, gapAnchor))
	assert.True(t, d.GapPending())
}

// The peer evicts its oldest entries when the hidden ones fill its table; the
// decoder, which cannot size them, keeps those entries. The count holds anyway:
// an eviction renumbers nothing, and the peer never references what it evicted.
func TestGapCountHoldsAcrossPeerEvictions(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	enc.SetMaxDynamicTableSize(300)
	old := encodeFields(t, enc, &buf, hpack.HeaderField{Name: "x-old", Value: "1"})
	request := func() []hpack.HeaderField {
		return []hpack.HeaderField{
			{Name: ":authority", Value: gapHost},
			{Name: ":method", Value: "GET"},
			{Name: ":path", Value: "/api/x"},
			{Name: ":scheme", Value: "http"},
			{Name: "x-big", Value: strings.Repeat("b", 130)},
		}
	}
	first, cut := encodeCut(t, enc, &buf, 4, request()...)
	second := encodeFields(t, enc, &buf, request()...)

	d := NewDecoder(4096, nil)
	decodeAll(t, d, old)
	decodeCut(t, d, first, cut)
	require.True(t, d.RealignOn(second, gapAnchor))

	fields := decodeAll(t, d, second)
	host, _ := fieldValue(fields, ":authority")
	path, _ := fieldValue(fields, ":path")
	assert.Equal(t, gapHost, host)
	assert.Equal(t, "/api/x", path)
}

// Two copies of the anchor's entry from before the gap: either could be the
// one referenced, so nothing is counted.
func TestGapNotCountedWhenTheAnchorRepeats(t *testing.T) {
	d := NewDecoder(4096, nil)
	insertHost := append([]byte{0x41, byte(len(gapHost))}, gapHost...)
	decodeAll(t, d, append(append([]byte{}, insertHost...), insertHost...))
	d.MarkGap()

	assert.False(t, d.RealignOn([]byte{0x80 | 66, 0x82, 0x84, 0x86}, gapAnchor))
	assert.True(t, d.GapPending())
}

// A count that does not decode to a well formed request is not taken: here the
// reference would make a second :authority.
func TestGapNotCountedWhenTheRequestIsMalformed(t *testing.T) {
	d := NewDecoder(4096, nil)
	insertHost := append([]byte{0x41, byte(len(gapHost))}, gapHost...)
	decodeAll(t, d, insertHost)
	d.MarkGap()

	literalHost := append([]byte{0x01, byte(len(gapHost))}, gapHost...)
	frag := append(append([]byte{0x80 | 64}, literalHost...), 0x82, 0x84, 0x86)
	assert.False(t, d.RealignOn(frag, gapAnchor))

	// no :path at all
	assert.False(t, d.RealignOn([]byte{0x80 | 64, 0x82, 0x86}, gapAnchor))
	assert.True(t, d.GapPending())
}

// A second gap before the first is counted cannot be counted from one
// reference: tracking restarts.
func TestSecondGapRestartsTracking(t *testing.T) {
	d := NewDecoder(4096, nil)
	decodeAll(t, d, append([]byte{0x41, byte(len(gapHost))}, gapHost...))
	d.MarkGap()
	d.MarkGap()
	entries, _, partial := d.DebugState()
	assert.False(t, d.GapPending())
	assert.True(t, partial)
	assert.Zero(t, entries)
}

// Once the entries inserted since the gap leave no room for another in the
// peer's table, every hidden entry is gone on the peer too, and the gap with
// them.
func TestGapDroppedOnceNewerEntriesFillTheTable(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	enc.SetMaxDynamicTableSize(256)
	first, cut := encodeCut(t, enc, &buf, 1,
		hpack.HeaderField{Name: ":authority", Value: gapHost},
		hpack.HeaderField{Name: "x-hidden", Value: "h"},
	)

	d := NewDecoder(256, nil)
	decodeCut(t, d, first, cut)
	// each entry is 3 + 80 + 32 = 115 bytes
	decodeAll(t, d, encodeFields(t, enc, &buf, hpack.HeaderField{Name: "x-a", Value: strings.Repeat("a", 80)}))
	_ = d.Close()
	assert.True(t, d.GapPending(), "room is left for a hidden entry")

	decodeAll(t, d, encodeFields(t, enc, &buf, hpack.HeaderField{Name: "x-b", Value: strings.Repeat("b", 80)}))
	assert.False(t, d.GapPending())
	entries, size, partial := d.DebugState()
	assert.Equal(t, 2, entries, "only the entries inserted since remain")
	assert.Equal(t, uint32(230), size)
	assert.False(t, partial)
}
