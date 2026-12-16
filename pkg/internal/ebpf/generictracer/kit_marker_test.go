// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package generictracer

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
)

func kitMarker(order binary.ByteOrder, offset, size uint64) []byte {
	b := make([]byte, kitMarkerLen)
	copy(b, kitMarkerMagic)
	order.PutUint64(b[16:], offset)
	order.PutUint64(b[24:], size)
	return b
}

func TestKitMarkerIn(t *testing.T) {
	le := binary.LittleEndian
	cases := []struct {
		name   string
		data   []byte
		offset uint32
		ok     bool
	}{
		{name: "found among other data", data: append(append([]byte("padding."), kitMarker(le, 456, 32)...), 0, 0), offset: 456, ok: true},
		{name: "big-endian binary", data: kitMarker(binary.BigEndian, 448, 32), offset: 448, ok: true},
		{name: "no marker", data: []byte("plain Go binary data")},
		{name: "another field size", data: kitMarker(le, 456, 48)},
		{name: "offset past any goroutine struct", data: kitMarker(le, 1<<20, 32)},
		{name: "unaligned offset", data: kitMarker(le, 457, 32)},
		{name: "cut short", data: kitMarker(le, 456, 32)[:24]},
		{name: "magic alone before the marker", data: append(kitMarker(le, 1, 1), kitMarker(le, 464, 32)...), offset: 464, ok: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			order := binary.ByteOrder(le)
			if c.name == "big-endian binary" {
				order = binary.BigEndian
			}
			offset, ok := kitMarkerIn(c.data, order)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.offset, offset)
		})
	}
}
