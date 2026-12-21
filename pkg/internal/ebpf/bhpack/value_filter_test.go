// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bhpack

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	xhpack "golang.org/x/net/http2/hpack"
)

func TestHuffmanDecodedLenMatchesDecode(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 20000 {
		b := make([]byte, r.IntN(40))
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		for _, maxLen := range []int{0, 5} {
			var buf bytes.Buffer
			errDecode := huffmanDecode(&buf, maxLen, b)
			n, errLen := huffmanDecodedLen(maxLen, b)
			require.Equal(t, errDecode, errLen, "input %x", b)
			if errDecode == nil {
				require.Equal(t, buf.Len(), n)
			}
		}
	}
	for range 2000 {
		s := make([]byte, r.IntN(60))
		for i := range s {
			s[i] = byte(32 + r.IntN(95))
		}
		enc := xhpack.AppendHuffmanString(nil, string(s))
		n, err := huffmanDecodedLen(0, enc)
		require.NoError(t, err)
		require.Equal(t, len(s), n)
	}
}

// A decoder that decodes only some values emits the same fields for those
// as one that decodes all, through table evictions, and emits the others with
// their lengths.
func TestValueFilterKeepsTheTableInStep(t *testing.T) {
	var wire bytes.Buffer
	enc := xhpack.NewEncoder(&wire)
	enc.SetMaxDynamicTableSize(256)

	all := NewDecoder(256, nil)
	some := NewDecoder(256, nil)
	some.SetValueFilter(func(name string) bool { return strings.HasPrefix(name, ":") || name == "traceparent" })

	r := rand.New(rand.NewPCG(5, 6))
	for i := range 3000 {
		fields := []xhpack.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: fmt.Sprintf("/svc.v1.S/M%d", r.IntN(7))},
			{Name: ":authority", Value: fmt.Sprintf("host-%d:8080", r.IntN(3))},
			{Name: "x-request-id", Value: fmt.Sprintf("req-%d-%d", i, r.IntN(1000))},
			{Name: "traceparent", Value: fmt.Sprintf("00-%032x-%016x-01", r.Uint64(), r.Uint64())},
			{Name: "x-custom", Value: strings.Repeat("v", r.IntN(30))},
			{Name: "authorization", Value: "secret", Sensitive: r.IntN(2) == 0},
		}
		wire.Reset()
		for _, f := range fields {
			require.NoError(t, enc.WriteField(f))
		}
		var got, want []HeaderField
		all.SetEmitFunc(func(f HeaderField) { want = append(want, f) })
		some.SetEmitFunc(func(f HeaderField) { got = append(got, f) })
		_, err := all.Write(wire.Bytes())
		require.NoError(t, err)
		_, err = some.Write(wire.Bytes())
		require.NoError(t, err)
		require.Len(t, got, len(want))
		for j := range want {
			require.Equal(t, want[j].Name, got[j].Name)
			require.Equal(t, len(want[j].Value), len(got[j].Value), "field %s", want[j].Name)
			if strings.HasPrefix(want[j].Name, ":") || want[j].Name == "traceparent" {
				require.Equal(t, want[j].Value, got[j].Value, "block %d field %s", i, want[j].Name)
			}
		}
		require.Equal(t, all.dynTab.size, some.dynTab.size)
		require.Equal(t, all.dynTab.table.len(), some.dynTab.table.len())
	}
}

// A decoder that emits only the wanted fields emits exactly the wanted fields
// one that emits all does, through table evictions, and keeps its table in
// step.
func TestEmitWantedOnlyEmitsTheWantedFields(t *testing.T) {
	var wire bytes.Buffer
	enc := xhpack.NewEncoder(&wire)
	enc.SetMaxDynamicTableSize(256)

	wanted := func(name string) bool { return strings.HasPrefix(name, ":") || name == "traceparent" }
	all := NewDecoder(256, nil)
	some := NewDecoder(256, nil)
	some.SetValueFilter(wanted)
	some.EmitWantedOnly()

	r := rand.New(rand.NewPCG(7, 8))
	for i := range 3000 {
		fields := []xhpack.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: fmt.Sprintf("/svc.v1.S/M%d", r.IntN(7))},
			{Name: "x-request-id", Value: fmt.Sprintf("req-%d-%d", i, r.IntN(1000))},
			{Name: "traceparent", Value: fmt.Sprintf("00-%032x-%016x-01", r.Uint64(), r.Uint64())},
			{Name: "x-custom", Value: strings.Repeat("v", r.IntN(30))},
			{Name: "authorization", Value: "secret", Sensitive: r.IntN(2) == 0},
		}
		wire.Reset()
		for _, f := range fields {
			require.NoError(t, enc.WriteField(f))
		}
		var got, want []HeaderField
		all.SetEmitFunc(func(f HeaderField) {
			if wanted(f.Name) || f.Name == badIndexName {
				want = append(want, f)
			}
		})
		some.SetEmitFunc(func(f HeaderField) { got = append(got, f) })
		_, err := all.Write(wire.Bytes())
		require.NoError(t, err)
		_, err = some.Write(wire.Bytes())
		require.NoError(t, err)
		require.Equal(t, want, got, "block %d", i)
		require.Equal(t, all.dynTab.size, some.dynTab.size)
		require.Equal(t, all.dynTab.table.len(), some.dynTab.table.len())
	}
}

// A field whose name a lookup cannot tell is still emitted: a reader may take
// it for the trace context it lost the name of.
func TestEmitWantedOnlyEmitsBadIndexFields(t *testing.T) {
	d := NewDecoder(256, nil)
	d.SetValueFilter(func(name string) bool { return name == "traceparent" })
	d.EmitWantedOnly()
	var got []HeaderField
	d.SetEmitFunc(func(f HeaderField) { got = append(got, f) })
	// indexed field 70: past the static table, with an empty dynamic table
	_, _ = d.Write([]byte{0x80 | 70})
	require.Len(t, got, 1)
	require.Equal(t, badIndexName, got[0].Name)
}
