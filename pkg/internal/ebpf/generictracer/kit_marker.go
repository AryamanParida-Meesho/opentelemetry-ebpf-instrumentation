// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
)

// Meesho fork: a Go binary built with the Meesho caller kit (a build-time step)
// keeps in its data a marker for the trace field the kit adds to the runtime's
// goroutine struct (g): the 16-byte magic "meesho_trace_kit", then the field's
// offset in g and its size, as two words in the binary's byte order. Stripped
// binaries keep it: it is data, not a symbol.

var kitMarkerMagic = []byte("meesho_trace_kit")

const (
	kitMarkerLen = 32
	// layout version 1 of the field: trace ID, span ID, then mark, flags, version
	kitFieldSize = 32
	// the field sits at the end of g, a few hundred bytes in every Go release
	kitMaxOffset = 1 << 12
)

// kitGoroutineOffset returns the offset of the kit's trace field in the
// runtime's goroutine struct, or false when the binary carries no kit marker.
func kitGoroutineOffset(f *elf.File) (uint32, bool) {
	if f.Section(".go.buildinfo") == nil && f.Section(".gopclntab") == nil {
		return 0, false
	}
	// the marker is a constant-initialized [4]uint64: .noptrdata, or .data in
	// a binary whose linker merged the two
	for _, name := range []string{".noptrdata", ".data"} {
		sec := f.Section(name)
		if sec == nil || sec.Type == elf.SHT_NOBITS {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		if offset, ok := kitMarkerIn(data, f.ByteOrder); ok {
			return offset, true
		}
	}
	return 0, false
}

// kitMarkerIn finds the first kit marker in data whose offset and size words
// describe a layout-1 field.
func kitMarkerIn(data []byte, order binary.ByteOrder) (uint32, bool) {
	for from := 0; from < len(data); {
		i := bytes.Index(data[from:], kitMarkerMagic)
		if i < 0 {
			return 0, false
		}
		at := from + i
		if at+kitMarkerLen <= len(data) {
			offset := order.Uint64(data[at+16:])
			size := order.Uint64(data[at+24:])
			if size == kitFieldSize && offset%8 == 0 && offset < kitMaxOffset {
				return uint32(offset), true
			}
		}
		from = at + 1
	}
	return 0, false
}
