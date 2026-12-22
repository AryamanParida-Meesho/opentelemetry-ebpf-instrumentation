// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	goversion "go/version"
	"strings"
)

// Struct layouts read from the Go runtime's own type descriptors. The linker keeps
// these descriptors in every Go executable, stripped or not, because reflection and
// interface conversions need them, and each struct descriptor lists its fields with
// their names and byte offsets. They give the exact layout a binary was built with
// when it carries neither DWARF nor a module list, as rules_go (Bazel) builds do.

const (
	// internal/abi.Type on 64-bit targets, unchanged from Go 1.14 to Go 1.27.
	rtTypeSize   = 48
	rtTypeTFlag  = 20
	rtTypeKind   = 23
	rtTypeStr    = 40
	rtTypeElem   = rtTypeSize     // ArrayType, ChanType, PtrType and SliceType start their element type here
	rtMapElem    = rtTypeSize + 8 // MapType: Key at rtTypeSize, Elem right after it
	rtKindMask   = 0x1f
	rtKindArray  = 17
	rtKindChan   = 18
	rtKindFunc   = 19
	rtKindIface  = 20
	rtKindMap    = 21
	rtKindPtr    = 22
	rtKindSlice  = 23
	rtKindStruct = 25
	rtKindLast   = 26 // unsafe.Pointer

	rtTFlagUncommon  = 1 << 0
	rtTFlagExtraStar = 1 << 1

	// internal/abi.StructType = Type, PkgPath Name, Fields []StructField.
	rtStructFields     = rtTypeSize + 8
	rtStructSize       = rtTypeSize + 8 + 24
	rtStructFieldSize  = 24
	rtStructFieldTyp   = 8
	rtStructFieldStart = 16

	// Bytes of the other descriptor kinds ahead of their uncommon part, and of the
	// lists that follow it, as Go 1.27 lays descriptors out one after another.
	rtArraySize     = rtTypeSize + 24
	rtChanSize      = rtTypeSize + 16
	rtFuncSize      = rtTypeSize + 8
	rtFuncOutCount  = rtTypeSize + 2
	rtFuncVariadic  = 1 << 15
	rtIfaceSize     = rtTypeSize + 8 + 24
	rtIfaceMethods  = rtTypeSize + 16
	rtMapSize       = rtTypeSize + 88
	rtPtrSize       = rtTypeSize + 8
	rtUncommonSize  = 16
	rtUncommonCount = 4
	rtMethodSize    = 16

	// runtime.moduledata on 64-bit targets, Go 1.20 to Go 1.27.
	rtModuledataText   = 176
	rtModuledataTypes  = 296
	rtModuledataETypes = 304 // Go 1.20 to 1.26
	// Go 1.27 has typedesclen here and etypes one word later: it dropped typelinks and
	// itablinks, and keeps every descriptor in one table that starts one word into types.
	rtModuledataTypeDescLen = 304
	rtTypeTableStart        = 8
	// internal/abi.ITab: Inter, then Type.
	rtITabType = 8

	rtMaxTypes  = 1 << 21
	rtMaxFields = 1 << 12
)

// rtModuledataLinks holds the typelinks and itablinks slice offsets in moduledata:
// Go 1.26 added epclntab ahead of them, Go 1.20 to 1.25 have them one word earlier.
var rtModuledataLinks = [][2]uint64{{360, 384}, {352, 376}}

// The Go language versions whose type descriptors and moduledata match the constants above.
const (
	rtFirstGo     = "go1.20"
	rtTypeTableGo = "go1.27"
	rtLastGo      = "go1.27"
)

// runtimeStructs maps "<package path>.<type name>" to the byte offset of each field.
type runtimeStructs map[string]map[string]uint64

// runtimeStructLayouts returns the layouts of the wanted structs, as the executable's
// own type descriptors record them. Structs the binary has no descriptor for are absent.
func (in *inspection) runtimeStructLayouts(wanted map[string]struct{}) (runtimeStructs, error) {
	ef := in.elf
	if ef.Class != elf.ELFCLASS64 || ef.ByteOrder != binary.LittleEndian {
		return nil, errors.New("runtime type layouts are read only from 64-bit little-endian executables")
	}
	goVersionText, _, err := getGoDetails(ef)
	if err != nil {
		return nil, fmt.Errorf("reading Go version: %w", err)
	}
	if fields := strings.Fields(goVersionText); len(fields) > 0 {
		goVersionText = fields[0]
	}
	lang := goversion.Lang(goVersionText)
	if lang == "" || goversion.Compare(lang, rtFirstGo) < 0 || goversion.Compare(lang, rtLastGo) > 0 {
		return nil, fmt.Errorf("runtime type layouts are read for Go 1.20 to 1.27, not %q", goVersionText)
	}
	md, err := in.moduledata()
	if err != nil {
		return nil, fmt.Errorf("locating moduledata: %w", err)
	}
	relocs := buildRelocationInfo(ef)
	if resolveAddr(ef, md.addr+rtModuledataText, relocs) != md.text {
		return nil, errors.New("moduledata layout is not the Go 1.20-1.27 one")
	}
	w := runtimeTypeWalker{
		ef:     ef,
		relocs: relocs,
		types:  resolveAddr(ef, md.addr+rtModuledataTypes, relocs),
		wanted: wanted,
		seen:   map[uint64]struct{}{},
		found:  runtimeStructs{},
	}
	if goversion.Compare(lang, rtTypeTableGo) >= 0 {
		if err := w.pushTypeTable(readAddr(ef, md.addr+rtModuledataTypeDescLen)); err != nil {
			return nil, err
		}
		if err := w.run(); err != nil {
			return nil, err
		}
		return w.found, nil
	}
	etypes := resolveAddr(ef, md.addr+rtModuledataETypes, relocs)
	if w.types == 0 || etypes <= w.types {
		return nil, errors.New("invalid type descriptor range in moduledata")
	}
	typelinks, itablinks, ok := rtLinkSlices(ef, md.addr, relocs, etypes-w.types)
	if !ok {
		return nil, errors.New("typelinks and itablinks not found in moduledata")
	}

	for i := uint64(0); i < itablinks.len; i++ {
		itab := resolveAddr(ef, itablinks.ptr+8*i, relocs)
		if itab != 0 {
			w.push(resolveAddr(ef, itab+rtITabType, relocs))
		}
	}
	links, err := readVirtualMemory(ef, typelinks.ptr, 4*typelinks.len)
	if err != nil {
		return nil, fmt.Errorf("reading typelinks: %w", err)
	}
	for i := uint64(0); i < typelinks.len; i++ {
		w.push(w.types + uint64(binary.LittleEndian.Uint32(links[4*i:])))
	}
	if err := w.run(); err != nil {
		return nil, err
	}
	return w.found, nil
}

type rtSlice struct{ ptr, len uint64 }

// rtLinkSlices picks the moduledata layout whose typelinks and itablinks are well-formed
// slices: len equals cap, the data is readable, and every typelink lies inside the type range.
func rtLinkSlices(ef *elf.File, md uint64, relocs relocationInfo, typesLen uint64) (rtSlice, rtSlice, bool) {
	slice := func(at uint64) (rtSlice, bool) {
		s := rtSlice{ptr: resolveAddr(ef, md+at, relocs), len: readAddr(ef, md+at+8)}
		return s, s.ptr != 0 && s.len > 0 && s.len < rtMaxTypes && readAddr(ef, md+at+16) == s.len
	}
	for _, layout := range rtModuledataLinks {
		typelinks, ok1 := slice(layout[0])
		itablinks, ok2 := slice(layout[1])
		if !ok1 || !ok2 {
			continue
		}
		links, err := readVirtualMemory(ef, typelinks.ptr, 4*typelinks.len)
		if err != nil {
			continue
		}
		inRange := true
		for i := uint64(0); i < typelinks.len && inRange; i++ {
			inRange = uint64(binary.LittleEndian.Uint32(links[4*i:])) < typesLen
		}
		if inRange {
			return typelinks, itablinks, true
		}
	}
	return rtSlice{}, rtSlice{}, false
}

type runtimeTypeWalker struct {
	ef     *elf.File
	relocs relocationInfo
	types  uint64
	wanted map[string]struct{}
	seen   map[uint64]struct{}
	stack  []uint64
	found  runtimeStructs
}

func (w *runtimeTypeWalker) push(t uint64) {
	if t == 0 {
		return
	}
	if _, ok := w.seen[t]; ok {
		return
	}
	w.seen[t] = struct{}{}
	w.stack = append(w.stack, t)
}

// pushTypeTable adds every descriptor of a Go 1.27 type table, which holds them one after
// another, each at a word boundary.
func (w *runtimeTypeWalker) pushTypeTable(size uint64) error {
	if w.types == 0 || size <= rtTypeTableStart || size > rtMaxTypes*rtTypeSize {
		return errors.New("invalid type descriptor table in moduledata")
	}
	end := w.types + size
	for t := w.types + rtTypeTableStart; t < end; {
		t = (t + 7) &^ 7
		header, err := readVirtualMemory(w.ef, t, rtTypeSize)
		if err != nil {
			return fmt.Errorf("reading type descriptor table: %w", err)
		}
		length, ok := w.descriptorSize(t, header)
		if !ok {
			return errors.New("type descriptor table holds an unknown descriptor")
		}
		w.push(t)
		t += length
	}
	return nil
}

// descriptorSize returns the bytes the descriptor at t takes in a Go 1.27 type table.
func (w *runtimeTypeWalker) descriptorSize(t uint64, header []byte) (uint64, bool) {
	var size, list uint64
	switch kind := header[rtTypeKind] & rtKindMask; kind {
	case 0:
		return 0, false
	case rtKindArray:
		size = rtArraySize
	case rtKindChan:
		size = rtChanSize
	case rtKindFunc:
		counts, err := readVirtualMemory(w.ef, t+rtTypeSize, 4)
		if err != nil {
			return 0, false
		}
		in := binary.LittleEndian.Uint16(counts)
		out := binary.LittleEndian.Uint16(counts[rtFuncOutCount-rtTypeSize:]) &^ rtFuncVariadic
		size, list = rtFuncSize, 8*(uint64(in)+uint64(out))
	case rtKindIface:
		size, list = rtIfaceSize, 8*readAddr(w.ef, t+rtIfaceMethods)
	case rtKindMap:
		size = rtMapSize
	case rtKindPtr, rtKindSlice:
		size = rtPtrSize
	case rtKindStruct:
		size, list = rtStructSize, rtStructFieldSize*readAddr(w.ef, t+rtStructFields+8)
	default:
		if kind > rtKindLast {
			return 0, false
		}
		size = rtTypeSize
	}
	if list > rtMaxFields*rtStructFieldSize {
		return 0, false
	}
	if header[rtTypeTFlag]&rtTFlagUncommon != 0 {
		methods, err := readVirtualMemory(w.ef, t+size+rtUncommonCount, 2)
		if err != nil {
			return 0, false
		}
		size += rtUncommonSize + rtMethodSize*uint64(binary.LittleEndian.Uint16(methods))
	}
	return size + list, true
}

// run follows every type reachable from the roots: element types of pointers, slices,
// arrays, channels and maps, and the field types of structs.
func (w *runtimeTypeWalker) run() error {
	for len(w.stack) > 0 {
		if len(w.seen) > rtMaxTypes {
			return errors.New("too many type descriptors")
		}
		t := w.stack[len(w.stack)-1]
		w.stack = w.stack[:len(w.stack)-1]
		header, err := readVirtualMemory(w.ef, t, rtTypeSize)
		if err != nil {
			continue
		}
		switch header[rtTypeKind] & rtKindMask {
		case rtKindPtr, rtKindSlice, rtKindArray, rtKindChan:
			w.push(resolveAddr(w.ef, t+rtTypeElem, w.relocs))
		case rtKindMap:
			w.push(resolveAddr(w.ef, t+rtTypeElem, w.relocs))
			w.push(resolveAddr(w.ef, t+rtMapElem, w.relocs))
		case rtKindStruct:
			w.visitStruct(t, header)
		}
	}
	return nil
}

func (w *runtimeTypeWalker) visitStruct(t uint64, header []byte) {
	fields := resolveAddr(w.ef, t+rtStructFields, w.relocs)
	count := readAddr(w.ef, t+rtStructFields+8)
	if count > rtMaxFields {
		return
	}
	name := w.structName(t, header)
	_, keep := w.wanted[name]
	var offsets map[string]uint64
	if keep {
		offsets = make(map[string]uint64, count)
	}
	for i := uint64(0); i < count; i++ {
		field := fields + i*rtStructFieldSize
		w.push(resolveAddr(w.ef, field+rtStructFieldTyp, w.relocs))
		if !keep {
			continue
		}
		fieldName, err := goTypeMetadataName(w.ef, resolveAddr(w.ef, field, w.relocs), 0)
		if err != nil || fieldName == "" {
			return
		}
		offsets[fieldName] = readAddr(w.ef, field+rtStructFieldStart)
	}
	if keep {
		w.found[name] = offsets
	}
}

// structName returns "<package path>.<type name>" for a named struct, or "" for an unnamed one.
func (w *runtimeTypeWalker) structName(t uint64, header []byte) string {
	tflag := header[rtTypeTFlag]
	if tflag&rtTFlagUncommon == 0 {
		return ""
	}
	name, err := goTypeMetadataName(w.ef, w.types, int32(binary.LittleEndian.Uint32(header[rtTypeStr:])))
	if err != nil {
		return ""
	}
	if tflag&rtTFlagExtraStar != 0 {
		name = strings.TrimPrefix(name, "*")
	}
	pkgPathOff, err := readVirtualMemory(w.ef, t+rtStructSize, 4)
	if err != nil {
		return ""
	}
	off := int32(binary.LittleEndian.Uint32(pkgPathOff))
	if off == 0 {
		return ""
	}
	pkgPath, err := goTypeMetadataName(w.ef, w.types, off)
	if err != nil || pkgPath == "" {
		return ""
	}
	dot := strings.IndexByte(name, '.')
	if dot < 0 {
		return ""
	}
	return pkgPath + "." + name[dot+1:]
}
