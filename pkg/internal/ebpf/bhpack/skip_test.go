// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bhpack

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
)

// countInserts is what the kernel reports for a block it dropped.
func countInserts(t *testing.T, p []byte) uint32 {
	t.Helper()
	var n uint32
	for len(p) > 0 {
		var err error
		switch b := p[0]; {
		case b&0x80 != 0:
			_, p, err = readVarInt(7, p)
		case b&0xc0 == 0x40:
			n++
			p, err = skipLiteral(6, p)
		default:
			p, err = skipLiteral(4, p)
		}
		require.NoError(t, err)
	}
	return n
}

// Blocks are dropped at random and in bursts from connections that send the
// same headers each time, a few new ones each time, or for several hosts. What
// decodes is then the request's own path and host, or unknown: never another's.
// A name is unknown only while its own insertion was dropped.
func TestSkippedInsertsNeverMisnameARequest(t *testing.T) {
	for _, changing := range []int{0, 1, 4} {
		for _, hosts := range []int{1, 3} {
			for _, burst := range []int{1, 40} {
				for _, drop := range []float64{0.001, 0.02, 0.3} {
					t.Run(fmt.Sprintf("%d changing, %d hosts, burst %d, drop %v", changing, hosts, burst, drop), func(t *testing.T) {
						rnd := rand.New(rand.NewSource(7))
						var buf bytes.Buffer
						enc := hpack.NewEncoder(&buf)
						var path, host string
						dec := NewDecoder(4096, func(f HeaderField) {
							switch f.Name {
							case ":path":
								path = f.Value
							case ":authority":
								host = f.Value
							}
						})
						// whether each value's latest insertion reached the decoder
						inserted := map[string]bool{}
						dropping := 0
						for range 4000 {
							wantPath := fmt.Sprintf("/identity.v1.TokenService/Method%d", rnd.Intn(6))
							wantHost := fmt.Sprintf("identity-%d.example.int", rnd.Intn(hosts))
							fields := []hpack.HeaderField{
								{Name: ":method", Value: "POST"},
								{Name: ":scheme", Value: "http"},
								{Name: ":path", Value: wantPath},
								{Name: ":authority", Value: wantHost},
								{Name: "content-type", Value: "application/grpc"},
							}
							for i := range changing {
								fields = append(fields, hpack.HeaderField{Name: fmt.Sprintf("x-id-%d", i), Value: fmt.Sprintf("%0*x", 8+rnd.Intn(80), rnd.Uint64())})
							}
							buf.Reset()
							if dropping == 0 && rnd.Float64() < drop/float64(burst) {
								dropping = 1 + rnd.Intn(2*burst)
							}
							for _, f := range fields {
								before := buf.Len()
								require.NoError(t, enc.WriteField(f))
								if buf.Bytes()[before]&0xc0 == 0x40 {
									inserted[f.Value] = dropping == 0
								}
							}
							if dropping > 0 {
								dropping--
								dec.SkipInserts(countInserts(t, buf.Bytes()))
								continue
							}
							path, host = "", ""
							_, err := dec.Write(buf.Bytes())
							require.NoError(t, err)
							require.NoError(t, dec.Close())
							if inserted[wantPath] {
								require.Equal(t, wantPath, path)
							} else {
								require.Empty(t, path)
							}
							if inserted[wantHost] {
								require.Equal(t, wantHost, host)
							} else {
								require.Empty(t, host)
							}
						}
					})
				}
			}
		}
	}
}

// Any count of entries past what the table can hold leaves nothing known.
func TestSkippedInsertsPastTheTableForgetIt(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	d := NewDecoder(4096, nil)
	decodeAll(t, d, encodeFields(t, enc, &buf, hpack.HeaderField{Name: ":authority", Value: gapHost}))
	_ = d.Close()
	d.SkipInserts(1 << 31)
	entries, size, _ := d.DebugState()
	assert.Equal(t, 128, entries)
	assert.Equal(t, uint32(4096), size)
	hf, ok := d.at(uint64(staticTable.len() + 1))
	assert.True(t, ok)
	assert.Equal(t, HeaderField{}, hf)
}
