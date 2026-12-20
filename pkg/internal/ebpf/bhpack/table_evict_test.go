// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bhpack

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDynamicTableEvictsTheOldestAndStaysSmall(t *testing.T) {
	var dt dynamicTable
	dt.setMaxSize(200) // 38-byte entries: 5 fit
	for i := range 10_000 {
		dt.add(HeaderField{Name: fmt.Sprintf("n%04d", i), Value: "v"})
		require.LessOrEqual(t, dt.size, dt.maxSize)
		require.Equal(t, fmt.Sprintf("n%04d", i), dt.table.ents[dt.table.len()-1].Name, "the newest entry is last")
		require.LessOrEqual(t, cap(dt.table.ents), 64, "evicted entries do not pile up in the array")
	}
	require.Equal(t, 5, dt.table.len())
	for k, f := range dt.table.ents {
		require.Equal(t, fmt.Sprintf("n%04d", 10_000-5+k), f.Name, "oldest first")
	}
	require.Equal(t, uint64(10_000-5), dt.table.evictCount)
}

func TestDecoderReadsIndexedEntriesAfterManyEvictions(t *testing.T) {
	var got []HeaderField
	d := NewDecoder(256, func(f HeaderField) { got = append(got, f) })
	var enc []byte
	for i := range 2_000 {
		// literal with incremental indexing, new name (0x40), then the same entry indexed (dynamic index 62)
		name, value := fmt.Sprintf("x-n%04d", i), "v"
		enc = append(enc[:0], 0x40, byte(len(name)))
		enc = append(enc, name...)
		enc = append(enc, byte(len(value)))
		enc = append(enc, value...)
		enc = append(enc, 0x80|62)
		got = got[:0]
		_, err := d.Write(enc)
		require.NoError(t, err)
		require.Len(t, got, 2)
		require.Equal(t, name, got[1].Name, "index 62 is the entry just added")
	}
}
