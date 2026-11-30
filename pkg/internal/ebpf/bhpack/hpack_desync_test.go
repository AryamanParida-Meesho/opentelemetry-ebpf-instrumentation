// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bhpack

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
)

func decodeAll(t *testing.T, d *Decoder, block []byte) []HeaderField {
	t.Helper()
	var fields []HeaderField
	d.SetEmitFunc(func(hf HeaderField) { fields = append(fields, hf) })
	_, err := d.Write(block)
	require.NoError(t, err)
	return fields
}

func encodeFields(t *testing.T, enc *hpack.Encoder, buf *bytes.Buffer, fields ...hpack.HeaderField) []byte {
	t.Helper()
	buf.Reset()
	for _, f := range fields {
		require.NoError(t, enc.WriteField(f))
	}
	return append([]byte{}, buf.Bytes()...)
}

// A failed lookup while in sync means insertions were missed: every entry from
// before it becomes unknown, so earlier dynamic references must not resolve.
func TestDesyncForgetsEntriesFromBeforeIt(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	xa := hpack.HeaderField{Name: "x-a", Value: "1"}
	xb := hpack.HeaderField{Name: "x-b", Value: "2"}
	insertions := encodeFields(t, enc, &buf, xa, xb)
	indexedRefs := encodeFields(t, enc, &buf, xa, xb)

	d := NewDecoder(4096, nil)
	require.Equal(t, []HeaderField{{Name: "x-a", Value: "1"}, {Name: "x-b", Value: "2"}}, decodeAll(t, d, insertions))

	fields := decodeAll(t, d, indexedRefs)
	require.Equal(t, "x-a", fields[0].Name)
	require.Equal(t, "x-b", fields[1].Name)

	// indexed reference far past the table: the desync signal
	fields = decodeAll(t, d, []byte{0x80 | 100})
	require.Equal(t, "<BAD INDEX>", fields[0].Name)

	fields = decodeAll(t, d, indexedRefs)
	assert.Equal(t, "<BAD INDEX>", fields[0].Name)
	assert.Equal(t, "<BAD INDEX>", fields[1].Name)

	// static table entries stay valid (index 2 = ":method: GET")
	fields = decodeAll(t, d, []byte{0x80 | 2})
	assert.Equal(t, ":method", fields[0].Name)
	assert.Equal(t, "GET", fields[0].Value)
}

// After a gap, entries the peer inserts from then on are tracked exactly:
// references to them resolve while references to older entries do not.
func TestPartialTableResolvesEntriesInsertedAfterGap(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	path := hpack.HeaderField{Name: ":path", Value: "/work.Work/DoWork"}
	old := hpack.HeaderField{Name: "user-agent", Value: "grpc-java-netty/1.60.0"}

	// the peer inserts entries the decoder never sees (attach mid-connection)
	encodeFields(t, enc, &buf, old)

	d := NewDecoder(4096, nil)
	d.MarkUnreliable()

	// first observed block: :path inserted, user-agent referenced from before the gap
	fields := decodeAll(t, d, encodeFields(t, enc, &buf, path, old))
	require.Equal(t, HeaderField{Name: ":path", Value: "/work.Work/DoWork"}, fields[0])
	require.Equal(t, "<BAD INDEX>", fields[1].Name)

	// later block: both are now table references; :path resolves, user-agent does not
	fields = decodeAll(t, d, encodeFields(t, enc, &buf, path, old))
	assert.Equal(t, HeaderField{Name: ":path", Value: "/work.Work/DoWork"}, fields[0])
	assert.Equal(t, "<BAD INDEX>", fields[1].Name)
}

// Per-call unique values (a traceparent per request) churn the table until the
// entries from before the gap are evicted; the decoder is then fully in sync.
func TestPartialTableRecoversFullSyncThroughChurn(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	path := hpack.HeaderField{Name: ":path", Value: "/work.Work/DoWork"}
	encodeFields(t, enc, &buf, path) // inserted before the decoder attached

	d := NewDecoder(4096, nil)
	d.MarkUnreliable()

	resolved := false
	for i := 0; i < 200 && !resolved; i++ {
		tp := hpack.HeaderField{Name: "traceparent", Value: tpValue(i)}
		fields := decodeAll(t, d, encodeFields(t, enc, &buf, path, tp))
		resolved = fields[0].Name == ":path"
		require.Equal(t, tpValue(i), fields[1].Value, "a fresh literal value always decodes")
	}
	require.True(t, resolved, ":path must resolve once the churn re-inserts it")

	for i := 200; i < 400; i++ {
		tp := hpack.HeaderField{Name: "traceparent", Value: tpValue(i)}
		fields := decodeAll(t, d, encodeFields(t, enc, &buf, path, tp))
		require.Equal(t, HeaderField{Name: ":path", Value: "/work.Work/DoWork"}, fields[0])
		require.Equal(t, HeaderField{Name: "traceparent", Value: tpValue(i)}, fields[1])
	}
	assert.False(t, d.partial, "tracked entries fill the table, so no unknown entry remains")
}

func tpValue(i int) string {
	const hex = "0123456789abcdef"
	b := []byte("00-00000000000000000000000000000000-0000000000000000-01")
	for k := 0; k < 8; k++ {
		b[3+k] = hex[(i>>(4*k))&0xf]
	}
	return string(b)
}

func TestPeekFirstFieldTellsRequestsFromTrailers(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	d := NewDecoder(4096, nil)

	req := encodeFields(t, enc, &buf, hpack.HeaderField{Name: ":method", Value: "POST"}, hpack.HeaderField{Name: ":path", Value: "/a.B/C"})
	n, _, ok := d.PeekFirstField(req)
	require.True(t, ok)
	assert.Equal(t, ":method", n)

	tr := encodeFields(t, enc, &buf, hpack.HeaderField{Name: "traceresponse", Value: tpValue(1)}, hpack.HeaderField{Name: "grpc-status", Value: "0"})
	n, v, ok := d.PeekFirstField(tr)
	require.True(t, ok)
	assert.Equal(t, "traceresponse", n)
	assert.Equal(t, tpValue(1), v)

	// peeking leaves the table untouched
	entries, _, _ := d.DebugState()
	assert.Zero(t, entries)
}
