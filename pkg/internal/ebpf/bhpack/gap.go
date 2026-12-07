// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bhpack // import "go.opentelemetry.io/obi/pkg/internal/ebpf/bhpack"

import "slices"

// A gap is a header block cut short: the fields before the cut were decoded,
// but the entries the peer inserted after it went unseen. Unlike a lost block,
// a gap leaves the tracked entries exact. Only their indices are off, by the
// number of hidden entries the peer inserted above them, and one reference to
// a known entry is enough to count those. The dynamic table numbers entries
// from the newest, and an eviction only drops the oldest, so the count is all
// it takes: hidden entries can stay unknown.

// pseudoFieldsMax bounds the fields RealignOn looks at: a request opens with at
// most five pseudo-header fields (RFC 9113 8.3.1, RFC 8441 :protocol).
const pseudoFieldsMax = 5

// GapPending reports whether a gap waits to be counted.
func (d *Decoder) GapPending() bool {
	return d.gapAt >= 0
}

// MarkGap records that the block just decoded was cut short (see above). The
// tracked entries stay; references past the ones inserted from here on stay
// unknown until RealignOn counts the hidden entries. Two uncounted gaps, or a
// gap in partial mode, cannot be counted from one reference, so tracking then
// restarts as with MarkUnreliable.
func (d *Decoder) MarkGap() {
	if d.partial || d.gapAt >= 0 {
		d.MarkUnreliable()
		return
	}
	d.gapAt = d.dynTab.table.len()
}

// RealignOn counts the entries a pending gap hides from frag, the start of the
// next header block in the same direction, and puts as many unknown entries in
// their place, so references to entries from before the gap resolve again.
//
// anchor is a field the direction carries with this one value only: an HTTP/2
// client's :authority on a connection to a single host. Each reference among
// frag's opening fields that the gap leaves unresolved is tried as a reference
// to the anchor's entry, which gives a count. A count holds only when frag
// decoded with it opens with a well formed request: :method, :scheme and :path
// once each, nothing unknown before them, and the anchor as its one :authority.
// RealignOn realigns and reports true only when exactly one count holds, and
// only when the tracked entries from before the gap hold the anchor once: a
// second copy could be the one referenced.
func (d *Decoder) RealignOn(frag []byte, anchor HeaderField) bool {
	if d.gapAt < 0 {
		return false
	}
	slot := d.uniqueOlderEntry(anchor)
	if slot < 0 {
		return false
	}
	entries := d.dynTab.table.len()
	newer := entries - d.gapAt
	// the anchor's dynamic index were no entry hidden
	anchorIndex := entries - slot
	maxHidden := int(d.dynTab.maxSize / entryOverhead)

	found := -1
	for _, ref := range openingReferences(frag) {
		// entries frag inserts before the reference sit above every tracked one
		dyn := int(ref.index) - staticTable.len() - ref.insertedBefore
		if dyn <= newer {
			continue // resolves without a count
		}
		hidden := dyn - anchorIndex
		if hidden < 0 || hidden > maxHidden || hidden == found {
			continue
		}
		if !d.countHolds(frag, hidden, anchor) {
			continue
		}
		if found >= 0 {
			return false // two counts hold: the reference is ambiguous
		}
		found = hidden
	}
	if found < 0 {
		return false
	}
	d.fillGap(found)
	return true
}

// uniqueOlderEntry is the position in the table of the one entry from before
// the gap equal to want, and -1 unless there is exactly one.
func (d *Decoder) uniqueOlderEntry(want HeaderField) int {
	slot := -1
	for i, f := range d.dynTab.table.ents[:d.gapAt] {
		if f.Name != want.Name || f.Value != want.Value {
			continue
		}
		if slot >= 0 {
			return -1
		}
		slot = i
	}
	return slot
}

// fillGap puts hidden unknown entries between the entries from before the gap
// and the ones inserted since. An unknown entry counts the size of an empty
// field, a lower bound of the hidden one, so the table never evicts an entry
// before the peer does.
func (d *Decoder) fillGap(hidden int) {
	if hidden > 0 {
		unknown := make([]HeaderField, hidden)
		for i := range unknown {
			unknown[i].Name = unknownName
		}
		d.dynTab.table.ents = slices.Insert(d.dynTab.table.ents, d.gapAt, unknown...)
		d.dynTab.size += uint32(hidden) * entryOverhead
	}
	d.gapAt = -1
	d.dynTab.evict()
}

// dropGapWhenFull drops a pending gap, with every entry from before it, once
// the entries inserted since leave no room for another in the peer's table:
// the peer has evicted all the others by then.
func (d *Decoder) dropGapWhenFull() {
	if d.gapAt < 0 {
		return
	}
	var newer uint32
	for _, f := range d.dynTab.table.ents[d.gapAt:] {
		newer += f.Size()
	}
	if newer+entryOverhead <= d.dynTab.maxSize {
		return
	}
	d.dynTab.table.evictOldest(d.gapAt)
	d.dynTab.size = newer
	d.gapAt = -1
}

// countHolds decodes frag on a copy of the decoder with hidden entries in the
// gap and reports whether it opens with a well formed request whose
// :authority is anchor.
func (d *Decoder) countHolds(frag []byte, hidden int, anchor HeaderField) bool {
	trial := &Decoder{
		dynTab: dynamicTable{
			size:           d.dynTab.size,
			maxSize:        d.dynTab.maxSize,
			allowedMaxSize: d.dynTab.allowedMaxSize,
		},
		emitEnabled: true,
		maxStrLen:   d.maxStrLen,
		firstField:  true,
		gapAt:       d.gapAt,
	}
	// the trial table reuses d.trialEnts, with room for the hidden entries and a
	// few frag inserts without growing
	if need := len(d.dynTab.table.ents) + hidden + pseudoFieldsMax; cap(d.trialEnts) < need {
		d.trialEnts = make([]HeaderField, 0, need)
	}
	trial.dynTab.table.ents = append(d.trialEnts[:0], d.dynTab.table.ents...)
	trial.fillGap(hidden)

	opening := requestOpening{anchor: anchor}
	trial.emit = opening.add
	// a cut block ends mid-field: what decoded before it is all there is
	_, _ = trial.Write(frag)

	// keep the trial table's storage for the next count, not the fields in it
	ents := trial.dynTab.table.ents
	clear(ents)
	d.trialEnts = ents[:0]
	return opening.wellFormed()
}

// opensWellFormedRequest reports whether fields open with a request's
// pseudo-header fields: each of :method, :scheme, :path and anchor's name
// once, anchor's with anchor's value, and none after a regular or unknown one.
func opensWellFormedRequest(fields []HeaderField, anchor HeaderField) bool {
	opening := requestOpening{anchor: anchor}
	for _, f := range fields {
		opening.add(f)
	}
	return opening.wellFormed()
}

// requestOpening checks a block's fields as they decode (opensWellFormedRequest).
type requestOpening struct {
	anchor                        HeaderField
	method, scheme, path, anchors int
	regular, bad                  bool
}

func (o *requestOpening) add(f HeaderField) {
	if !f.IsPseudo() {
		o.regular = true // also an unknown field: badIndexName opens with '<'
		return
	}
	if o.regular {
		o.bad = true
		return
	}
	switch f.Name {
	case ":method":
		o.method++
	case ":scheme":
		o.scheme++
	case ":path":
		o.path++
	}
	if f.Name == o.anchor.Name {
		if f.Value != o.anchor.Value {
			o.bad = true
		}
		o.anchors++
	}
}

func (o *requestOpening) wellFormed() bool {
	return !o.bad && o.method == 1 && o.scheme == 1 && o.path == 1 && o.anchors == 1
}

// openingRef is an indexed field representation among a block's opening fields.
type openingRef struct {
	index uint64
	// insertedBefore counts the literals with incremental indexing ahead of it
	// in the block: each one moves the tracked entries one index further.
	insertedBefore int
}

// openingReferences returns the indexed field representations among the first
// pseudoFieldsMax fields of frag, stopping at the first one it cannot step over.
func openingReferences(frag []byte) []openingRef {
	const (
		indexed       = 0x80
		withIndexing  = 0x40
		sizeUpdate    = 0x20
		sizeUpdateTop = 0xe0
		withIndexTop  = 0xc0
	)
	var refs []openingRef
	inserted := 0
	p := frag
	for fields := 0; fields < pseudoFieldsMax && len(p) > 0; {
		b := p[0]
		var err error
		switch {
		case b&indexed != 0:
			var idx uint64
			if idx, p, err = readVarInt(7, p); err != nil {
				return refs
			}
			refs = append(refs, openingRef{index: idx, insertedBefore: inserted})
			fields++
		case b&sizeUpdateTop == sizeUpdate:
			if _, p, err = readVarInt(5, p); err != nil {
				return refs
			}
		default:
			prefix := byte(4)
			if b&withIndexTop == withIndexing {
				prefix = 6
				inserted++
			}
			if p, err = skipLiteral(prefix, p); err != nil {
				return refs
			}
			fields++
		}
	}
	return refs
}

// skipLiteral steps over a literal field representation whose name index has
// an n-bit prefix.
func skipLiteral(n byte, p []byte) ([]byte, error) {
	nameIdx, p, err := readVarInt(n, p)
	if err != nil {
		return p, err
	}
	if nameIdx == 0 {
		if p, err = skipString(p); err != nil {
			return p, err
		}
	}
	return skipString(p)
}

func skipString(p []byte) ([]byte, error) {
	strLen, p, err := readVarInt(7, p)
	if err != nil {
		return p, err
	}
	if uint64(len(p)) < strLen {
		return p, errNeedMore
	}
	return p[strLen:], nil
}
