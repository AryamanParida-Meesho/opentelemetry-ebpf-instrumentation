// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"bytes"
	"testing"

	"github.com/grafana/go-offsets-tracker/pkg/offsets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Structs that fill the same offset constant must agree on it at every version, as map iteration
// order decides which of them is looked up first.
func TestSharedOffsetsHaveOneValuePerVersion(t *testing.T) {
	offs, err := offsets.Read(bytes.NewBufferString(prefetchedOffsets))
	require.NoError(t, err)

	type source struct{ lib, structName, fieldName string }
	sources := map[GoOffset][]source{}
	for structName, info := range structMembers {
		for fieldName, constant := range info.fields {
			sources[constant] = append(sources[constant], source{info.lib, structName, fieldName})
		}
	}

	checked := 0
	for constant, shared := range sources {
		for _, lib := range shared {
			versions := map[string]struct{}{"1000.0.0": {}} // newer than the database
			for _, s := range shared {
				if s.lib != lib.lib {
					continue
				}
				field := offs.Data[s.structName][s.fieldName]
				versions[field.Versions.Oldest] = struct{}{}
				versions[field.Versions.Newest] = struct{}{}
				for _, o := range field.Offsets {
					versions[o.Since] = struct{}{}
				}
			}
			for v := range versions {
				values := map[uint64][]string{}
				for _, s := range shared {
					if s.lib != lib.lib || v == "" || renamedStruct(offs, s.structName, s.fieldName, constant, v) {
						continue
					}
					if offset, ok := offs.Find(s.structName, s.fieldName, v); ok {
						values[offset] = append(values[offset], s.structName)
						checked++
					}
				}
				assert.LessOrEqual(t, len(values), 1, "%s %s: %v", offsetName(constant), v, values)
			}
		}
	}
	assert.NotZero(t, checked)
}

func TestRenamedStruct(t *testing.T) {
	offs, err := offsets.Read(bytes.NewBufferString(prefetchedOffsets))
	require.NoError(t, err)

	const before, since = "net/http.http2ClientConn", "net/http/internal/http2.ClientConn"
	for _, tc := range []struct {
		goVersion, structName string
		renamed               bool
	}{
		{"1.26.1", before, false},
		{"1.26.11", before, false},
		{"1.27.0", before, true},
		{"1.27.4", before, true},
		{"1.27.0", since, false},
		{"1.99.0", since, false},
	} {
		assert.Equal(t, tc.renamed, renamedStruct(offs, tc.structName, "fr", CcFramerVendoredPos, tc.goVersion),
			"%s at %s", tc.structName, tc.goVersion)
	}
	assert.False(t, renamedStruct(offs, "net/http.Request", "URL", URLPtrPos, "1.99.0"),
		"a struct with no other name keeps its last known layout")
}
