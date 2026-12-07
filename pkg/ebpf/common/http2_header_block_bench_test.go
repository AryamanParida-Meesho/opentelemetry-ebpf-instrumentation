// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

// benchH2Requests is the number of requests on one benchmark connection.
const benchH2Requests = 4096

const benchH2Authority = "nginx.bench.example.int:8080"

// benchH2Connection encodes the request header blocks of one connection whose
// blocks all outgrow the inline capture: a short path, thirty headers that
// repeat (indexed from the second request on), and a large header the encoder
// never indexes. With inserting, each request also inserts a new request id
// after the large header, past the inline capture.
func benchH2Connection(tb testing.TB, inserting bool) [][]byte {
	tb.Helper()
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	pad := strings.Repeat("h", 3200)
	frames := make([][]byte, benchH2Requests)
	for i := range frames {
		buf.Reset()
		fields := []hpack.HeaderField{
			{Name: ":method", Value: "GET"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: benchH2Authority},
			// nghttp2 never indexes :path, nor a field over 3/4 of the table
			{Name: ":path", Value: fmt.Sprintf("/y/%d", i), Sensitive: true},
		}
		for h := 1; h <= 30; h++ {
			fields = append(fields, hpack.HeaderField{Name: fmt.Sprintf("x-h%d", h), Value: fmt.Sprintf("%040d", h)})
		}
		fields = append(fields, hpack.HeaderField{Name: "x-pad", Value: pad, Sensitive: true})
		if inserting {
			fields = append(fields, hpack.HeaderField{Name: "x-request-id", Value: fmt.Sprintf("%036d", i)})
		}
		for _, f := range fields {
			if err := enc.WriteField(f); err != nil {
				tb.Fatal(err)
			}
		}
		block := buf.Bytes()
		frame := []byte{byte(len(block) >> 16), byte(len(block) >> 8), byte(len(block)), 0x1, 0x4, 0, 0, 0, 0x1}
		frames[i] = append(frame, block...)
	}
	return frames
}

// benchH2Feed feeds benchmark connections one request at a time.
type benchH2Feed struct {
	frames       [][]byte
	whole        bool
	parseContext *EBPFParseContext
	connID       uint64
	gen          uint8
}

func newBenchH2Feed(tb testing.TB, whole, inserting bool) *benchH2Feed {
	return &benchH2Feed{frames: benchH2Connection(tb, inserting), whole: whole, parseContext: NewEBPFParseContext(nil, nil, nil)}
}

// next feeds request i: the header event as the kernel reports it, then the
// stream's completion, and returns the completed span. Each connection carries
// benchH2Requests requests; whole has every block appended (#13), cut has every
// block after a connection's first one cut at the inline capture.
func (f *benchH2Feed) next(tb testing.TB, i int) request.Span {
	j := i % benchH2Requests
	if j == 0 {
		f.connID++
		f.gen = 0
	}
	frame := f.frames[j]
	event := makeBPFHTTP2Info(frame, nil, len(frame))
	event.ConnInfo.D_port, event.ConnInfo.S_port = 1, 1
	event.NewConnId = f.connID
	event.StreamId = uint32(2*j + 1)
	var block []byte
	switch {
	case j == 0:
		event.HpackFlags = h2HpackNewConnection
		block = frame
	case f.whole:
		block = frame
	default:
		// the kernel moves to its next generation after each cut block
		event.ReqHpackGen = f.gen
		if j > 1 {
			event.HpackFlags = h2HpackRequestUnreliable
		}
		f.gen = nextHpackGen(f.gen)
	}
	event.Flags = EventTypeKHTTP2RequestHeaders
	if err := readHTTP2HeaderEvent(f.parseContext, &event, block); err != nil {
		tb.Fatal(err)
	}
	event.Flags = EventTypeKHTTP2
	span, _, err := http2FromBuffers(f.parseContext, &event)
	if err != nil {
		tb.Fatal(err)
	}
	return span
}

var benchH2Cases = []struct {
	name             string
	whole, inserting bool
}{
	{"whole", true, false},
	{"cut", false, false},
	{"whole-inserting", true, true},
	{"cut-inserting", false, true},
}

// BenchmarkH2RequestHeaderEvents decodes request header events as the kernel
// reports them, then completes each stream.
func BenchmarkH2RequestHeaderEvents(b *testing.B) {
	for _, bc := range benchH2Cases {
		b.Run(bc.name, func(b *testing.B) {
			feed := newBenchH2Feed(b, bc.whole, bc.inserting)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				feed.next(b, i)
			}
		})
	}
}

// The benchmark's connections read every request's path and never a wrong
// host. Each reads every host, so the benchmark times the realigned path rather
// than a fallback, but for cut-inserting: once the peer's table evicts the
// :authority, the peer inserts it again in a block that references nothing to
// count the pending gap from, and a second cut then restarts the table, so the
// host goes unread for the rest of the connection.
func TestBenchH2ConnectionsReadEveryHost(t *testing.T) {
	for _, bc := range benchH2Cases {
		t.Run(bc.name, func(t *testing.T) {
			feed := newBenchH2Feed(t, bc.whole, bc.inserting)
			for i := range benchH2Requests + 300 {
				span := feed.next(t, i)
				require.Equal(t, fmt.Sprintf("/y/%d", i%benchH2Requests), span.Path, "request %d", i)
				if bc.inserting && !bc.whole && span.RequestAuthority == "" {
					continue
				}
				require.Equal(t, benchH2Authority, span.RequestAuthority, "request %d", i)
			}
		})
	}
}
