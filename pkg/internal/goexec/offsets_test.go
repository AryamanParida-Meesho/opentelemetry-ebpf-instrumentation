// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"debug/dwarf"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/testutil"
)

// TestProcessNotFound tests that InspectOffsets process exits on context cancellation
// even if the target process wasn't found
func TestProcessNotFound(t *testing.T) {
	finish := make(chan struct{})
	go func() {
		defer close(finish)
		if _, err := InspectOffsets(nil, nil); err == nil {
			t.Log("was expecting error in InspectOffsets")
		}
	}()
	testutil.ReadChannel(t, finish, 5*time.Second)
}

func TestOffsets_HasGoChannelOffsets(t *testing.T) {
	assert.False(t, (*Offsets)(nil).HasGoChannelOffsets())
	assert.False(t, (&Offsets{}).HasGoChannelOffsets())
	assert.False(t, (&Offsets{Field: FieldOffsets{
		HchanDataqsizPos: uint64(8),
		HchanSendxPos:    uint64(48),
		HchanRecvxPos:    uint64(56),
	}}).HasGoChannelOffsets())
	assert.False(t, (&Offsets{Field: FieldOffsets{
		HchanQcountPos:   uint64(0),
		HchanDataqsizPos: uint64(8),
		HchanSendxPos:    uint64(48),
	}}).HasGoChannelOffsets())
	assert.False(t, (&Offsets{Field: FieldOffsets{
		HchanQcountPos:   uint64(0),
		HchanDataqsizPos: uint64(8),
		HchanSendxPos:    uint64(48),
		HchanRecvxPos:    int64(56),
	}}).HasGoChannelOffsets())
	assert.True(t, (&Offsets{Field: FieldOffsets{
		HchanQcountPos:   uint64(0),
		HchanDataqsizPos: uint64(8),
		HchanSendxPos:    uint64(48),
		HchanRecvxPos:    uint64(56),
	}}).HasGoChannelOffsets())
}

func TestOffsets_SupportsGoAutoSDKActivation(t *testing.T) {
	assert.False(t, (*Offsets)(nil).SupportsGoAutoSDKActivation())
	assert.False(t, (&Offsets{}).SupportsGoAutoSDKActivation())
	assert.False(t, (&Offsets{Field: FieldOffsets{
		SpanContextTraceIDPos:      uint64(0),
		SpanContextSpanIDPos:       uint64(16),
		AutoSDKActivationSupported: uint64(1),
	}}).SupportsGoAutoSDKActivation())
	assert.False(t, (&Offsets{Field: FieldOffsets{
		SpanContextTraceIDPos:      uint64(0),
		SpanContextSpanIDPos:       uint64(16),
		SpanContextTraceFlagsPos:   int64(24),
		AutoSDKSpanContextPos:      uint64(80),
		AutoSDKActivationSupported: uint64(1),
	}}).SupportsGoAutoSDKActivation())
	assert.False(t, (&Offsets{Field: FieldOffsets{
		SpanContextTraceIDPos:    uint64(0),
		SpanContextSpanIDPos:     uint64(16),
		SpanContextTraceFlagsPos: uint64(24),
		AutoSDKSpanContextPos:    uint64(80),
	}}).SupportsGoAutoSDKActivation())
	assert.False(t, (&Offsets{Field: FieldOffsets{
		SpanContextTraceIDPos:      uint64(0),
		SpanContextSpanIDPos:       uint64(16),
		SpanContextTraceFlagsPos:   uint64(24),
		AutoSDKSpanContextPos:      uint64(80),
		AutoSDKActivationSupported: uint64(0),
	}}).SupportsGoAutoSDKActivation())
	assert.True(t, (&Offsets{Field: FieldOffsets{
		SpanContextTraceIDPos:      uint64(0),
		SpanContextSpanIDPos:       uint64(16),
		SpanContextTraceFlagsPos:   uint64(24),
		AutoSDKSpanContextPos:      uint64(80),
		AutoSDKActivationSupported: uint64(1),
	}}).SupportsGoAutoSDKActivation())
}

func TestOffsetsSupportsEmbeddedSDKActivation(t *testing.T) {
	offsets := &Offsets{Field: FieldOffsets{
		SpanContextTraceIDPos: uint64(0), SpanContextSpanIDPos: uint64(16),
		SpanContextTraceFlagsPos: uint64(24), EmbeddedSDKSpanContextPos: uint64(16),
		EmbeddedSDKActivationSupported: uint64(1),
	}}
	assert.True(t, offsets.SupportsEmbeddedSDKActivation())
	assert.False(t, offsets.SupportsGoAutoSDKActivation())
	for field := range offsets.Field {
		value := offsets.Field[field]
		delete(offsets.Field, field)
		assert.False(t, offsets.SupportsEmbeddedSDKActivation())
		offsets.Field[field] = value
	}
}

// An offset that several structs define has one value per executable, so the structs of it that one executable
// holds must have the field at the same place.
func TestOffsets_SharedByStructsThatAgree(t *testing.T) {
	type field struct {
		name   string
		offset int64
	}
	found := map[GoOffset][]field{}
	reader := grpcElf.Reader()
	for {
		entry, err := reader.Next()
		require.NoError(t, err)
		if entry == nil {
			break
		}
		name, _ := entry.Val(dwarf.AttrName).(string)
		info, ok := structMembers[name]
		if entry.Tag != dwarf.TagStructType || !ok {
			continue
		}
		typ, err := grpcElf.Type(entry.Offset)
		require.NoError(t, err)
		for _, member := range typ.(*dwarf.StructType).Field {
			if id, ok := info.fields[member.Name]; ok {
				found[id] = append(found[id], field{name: name + "." + member.Name, offset: member.ByteOffset})
			}
		}
	}

	shared := 0
	for _, fields := range found {
		for _, other := range fields[1:] {
			shared++
			assert.Equal(t, fields[0].offset, other.offset, "%s and %s share an offset", fields[0].name, other.name)
		}
	}
	assert.Positive(t, shared, "the executable holds structs that share an offset")
}
