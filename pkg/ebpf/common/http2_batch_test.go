// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"fmt"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

const h2TestAuthority = "orders.example:8080"

func newH2Encoder() *h2ConnEncoder {
	enc := &h2ConnEncoder{}
	enc.enc = hpack.NewEncoder(&enc.buf)
	return enc
}

// h2Batch builds the event one send or read becomes.
type h2Batch struct {
	header BpfHttp2BatchT
	items  []byte
}

func newH2Batch(connID uint64) *h2Batch {
	return &h2Batch{header: BpfHttp2BatchT{Flags: EventTypeKHTTP2Batch, NewConnId: connID}}
}

func (b *h2Batch) item(kind uint8, streamID uint32, payload []byte) *h2Batch {
	item := BpfHttp2BatchItemT{Kind: kind, Type: uint8(request.EventTypeHTTPClient), Len: uint16(len(payload)), StreamId: streamID}
	b.items = append(b.items, unsafe.Slice((*byte)(unsafe.Pointer(&item)), h2BatchItemLen)...)
	b.items = append(b.items, payload...)
	for len(b.items)%h2BatchAlign != 0 {
		b.items = append(b.items, 0xff)
	}
	return b
}

// end adds a finished request with no capture of its HEADERS frame: its name
// can only come from its header block.
func (b *h2Batch) end(streamID uint32, start, end uint64) *h2Batch {
	e := BpfHttp2BatchEndT{StartMonotimeNs: start, EndMonotimeNs: end, Len: 300}
	e.ConnInfo.S_port, e.ConnInfo.D_port = 40000, 8080
	return b.item(EventTypeKHTTP2, streamID, unsafe.Slice((*byte)(unsafe.Pointer(&e)), h2BatchEndLen))
}

func (b *h2Batch) record() *ringbuf.Record {
	b.header.Len = uint32(len(b.items))
	raw := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(&b.header)), h2BatchHeaderLen)...)
	return &ringbuf.Record{RawSample: append(raw, b.items...)}
}

// h2BatchReader collects the spans of every batch it reads, in order.
type h2BatchReader struct {
	ctx   *EBPFParseContext
	spans []request.Span
}

func newH2BatchReader() *h2BatchReader {
	r := &h2BatchReader{ctx: NewEBPFParseContext(nil, nil, nil)}
	r.ctx.emitSpans = func(s []request.Span) { r.spans = append(r.spans, s...) }
	return r
}

func (r *h2BatchReader) read(b *h2Batch) error { return r.readRecord(b.record()) }

func (r *h2BatchReader) readRecord(rec *ringbuf.Record) error {
	span, ignore, err := ReadHTTP2BatchIntoSpan(r.ctx, rec, &IdentityPidsFilter{})
	if !ignore {
		r.spans = append(r.spans, span)
	}
	return err
}

func h2OrderFields(path string) []hpack.HeaderField {
	return []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: path},
		{Name: ":authority", Value: h2TestAuthority},
		{Name: "content-type", Value: "application/grpc"},
		{Name: "te", Value: "trailers"},
	}
}

// All the requests of one send, then all their responses of one read, are two
// events, and every call has its own name and times.
func TestHTTP2BatchReadsABurst(t *testing.T) {
	const calls = 60
	r, enc := newH2BatchReader(), newH2Encoder()

	requests := newH2Batch(1)
	requests.header.HpackFlags = h2HpackNewConnection
	for i := range uint32(calls) {
		path := fmt.Sprintf("/shop.Orders/Get%d", i%3)
		requests.item(EventTypeKHTTP2RequestHeaders, 2*i+1, enc.frame(t, h2OrderFields(path)))
	}
	require.NoError(t, r.read(requests))
	require.Empty(t, r.spans, "nothing has finished yet")

	responses, respEnc := newH2Batch(1), newH2Encoder()
	for i := range uint32(calls) {
		responses.item(EventTypeKHTTP2ResponseHeaders, 2*i+1, respEnc.frame(t, []hpack.HeaderField{
			{Name: ":status", Value: "200"}, {Name: "content-type", Value: "application/grpc"},
		}))
		responses.item(EventTypeKHTTP2ResponseHeaders, 2*i+1, respEnc.frame(t, []hpack.HeaderField{{Name: "grpc-status", Value: "0"}}))
		responses.end(2*i+1, uint64(1000+i), uint64(5000+i))
	}
	require.NoError(t, r.read(responses))

	require.Len(t, r.spans, calls)
	for i, span := range r.spans {
		assert.Equal(t, fmt.Sprintf("/shop.Orders/Get%d", i%3), span.Path)
		assert.Equal(t, h2TestAuthority, span.RequestAuthority)
		assert.Equal(t, request.EventTypeGRPCClient, span.Type)
		assert.EqualValues(t, 1000+i, span.Start)
		assert.EqualValues(t, 5000+i, span.End)
	}
}

// The new connection flag opens the tables at the first block only: opening them
// again at the second would forget what the first added.
func TestHTTP2BatchOpensAConnectionOnce(t *testing.T) {
	r, enc := newH2BatchReader(), newH2Encoder()
	b := newH2Batch(2)
	b.header.HpackFlags = h2HpackNewConnection
	first, second := enc.frame(t, h2OrderFields("/shop.Orders/Get")), enc.frame(t, h2OrderFields("/shop.Orders/Get"))
	require.Less(t, len(second), len(first)/2, "the second names its path by its table entry")
	b.item(EventTypeKHTTP2RequestHeaders, 1, first)
	b.item(EventTypeKHTTP2RequestHeaders, 3, second)
	b.end(1, 1, 2).end(3, 1, 2)
	require.NoError(t, r.read(b))
	require.Len(t, r.spans, 2)
	assert.Equal(t, "/shop.Orders/Get", r.spans[0].Path)
	assert.Equal(t, "/shop.Orders/Get", r.spans[1].Path)
}

// A batch the ring buffer had no room for is a count of table entries in the
// next one, and the names of the calls after it stay.
func TestHTTP2BatchAfterDroppedBatch(t *testing.T) {
	for _, reported := range []bool{true, false} {
		t.Run(fmt.Sprintf("count reported %v", reported), func(t *testing.T) {
			r, enc := newH2BatchReader(), newH2Encoder()
			b := newH2Batch(3)
			b.header.HpackFlags = h2HpackNewConnection
			b.item(EventTypeKHTTP2RequestHeaders, 1, enc.frame(t, h2OrderFields("/shop.Orders/Get"))).end(1, 1, 2)
			require.NoError(t, r.read(b))

			// dropped: three calls that add an entry each
			for i := range 3 {
				enc.frame(t, append(h2OrderFields("/shop.Orders/Get"), hpack.HeaderField{Name: "x-id", Value: fmt.Sprint(i)}))
			}

			b = newH2Batch(3)
			if reported {
				b.header.ReqHpackLost = 3
			}
			b.item(EventTypeKHTTP2RequestHeaders, 9, enc.frame(t, h2OrderFields("/shop.Orders/Get"))).end(9, 1, 2)
			require.NoError(t, r.read(b))

			require.Len(t, r.spans, 2)
			if reported {
				assert.Equal(t, "/shop.Orders/Get", r.spans[1].Path)
				assert.Equal(t, h2TestAuthority, r.spans[1].RequestAuthority)
			} else {
				assert.NotEqual(t, "/shop.Orders/Get", r.spans[1].Path, "the count is what keeps the name")
			}
		})
	}
}

// A batch that is cut or broken gives what came before the break, and an error.
func TestHTTP2BatchBroken(t *testing.T) {
	build := func(t *testing.T) *h2Batch {
		b := newH2Batch(4)
		b.header.HpackFlags = h2HpackNewConnection
		return b.item(EventTypeKHTTP2RequestHeaders, 1, newH2Encoder().frame(t, h2OrderFields("/shop.Orders/Get"))).end(1, 1, 2)
	}
	cut := func(b *h2Batch, n int) *ringbuf.Record {
		rec := b.record()
		rec.RawSample = rec.RawSample[:n]
		return rec
	}
	tests := []struct {
		name string
		brk  func(b *h2Batch) *ringbuf.Record
		good bool // whether what came before the break is read
		err  string
	}{
		{"shorter than a batch", func(b *h2Batch) *ringbuf.Record { return cut(b, h2BatchHeaderLen-1) }, false, ""},
		{"record cut", func(b *h2Batch) *ringbuf.Record { return cut(b, h2BatchHeaderLen+len(b.items)-1) }, false, "past its record"},
		{"item longer than the batch", func(b *h2Batch) *ringbuf.Record {
			b.item(EventTypeKHTTP2ResponseHeaders, 3, nil)
			b.items[len(b.items)-h2BatchItemLen+2] = 9
			return b.record()
		}, true, "past its batch"},
		{"unknown item", func(b *h2Batch) *ringbuf.Record { return b.item(99, 3, nil).record() }, true, "unknown HTTP/2 batch item 99"},
		{"end without its times", func(b *h2Batch) *ringbuf.Record { return b.item(EventTypeKHTTP2, 3, make([]byte, 8)).record() }, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newH2BatchReader()
			err := r.readRecord(tt.brk(build(t)))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.err)
			if !tt.good {
				assert.Empty(t, r.spans)
				return
			}
			require.Len(t, r.spans, 1)
			assert.Equal(t, "/shop.Orders/Get", r.spans[0].Path)
		})
	}
}

// The kernel reads the same layout.
func TestHTTP2BatchLayout(t *testing.T) {
	assert.Equal(t, 40, h2BatchHeaderLen)
	assert.Equal(t, 8, h2BatchItemLen)
	assert.Zero(t, h2BatchEndLen%h2BatchAlign)
}

func BenchmarkHTTP2Batch(b *testing.B) {
	for _, calls := range []int{1, 16} {
		b.Run(fmt.Sprintf("calls=%d", calls), func(b *testing.B) {
			r, enc := newH2BatchReader(), newH2Encoder()
			r.ctx.emitSpans = func([]request.Span) {}
			frame := func(path string) []byte {
				enc.buf.Reset()
				for _, f := range h2OrderFields(path) {
					_ = enc.enc.WriteField(f)
				}
				return append([]byte{0, 0, byte(enc.buf.Len()), 1, 4, 0, 0, 0, 1}, enc.buf.Bytes()...)
			}
			open := newH2Batch(5)
			open.header.HpackFlags = h2HpackNewConnection
			_ = r.read(open.item(EventTypeKHTTP2RequestHeaders, 1, frame("/shop.Orders/Get")))
			block := frame("/shop.Orders/Get")
			if strings.Contains(string(block), "Orders") {
				b.Fatal("the path is not in the table")
			}
			id := uint32(3)
			for b.Loop() {
				batch := newH2Batch(5)
				for range calls {
					batch.item(EventTypeKHTTP2RequestHeaders, id, block).end(id, 1, 2)
					id += 2
				}
				r.spans = r.spans[:0]
				if err := r.read(batch); err != nil || r.spans[0].Path != "/shop.Orders/Get" {
					b.Fatal(err, r.spans)
				}
			}
		})
	}
}
