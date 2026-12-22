// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"debug/dwarf"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/tools"
)

func TestGo127HTTP2BinaryMetadata(t *testing.T) {
	goVersion, _, err := getGoDetails(smallELF)
	require.NoError(t, err)
	if !goVersionAtLeast(goVersion, minGoRuntimeTypeMetadataVersion) {
		t.Skip("Go 1.27 HTTP/2 metadata is not available")
	}
	elfFile := compileELF(
		tools.ProjectDir()+"/pkg/internal/goexec/testdata/http2/main.go",
		"-ldflags", "-s -w",
	)
	t.Cleanup(func() { require.NoError(t, elfFile.Close()) })

	symbols := []string{
		"net/http/internal/http2.(*clientStream).encodeAndWriteHeaders",
		"net/http/internal/http2.(*ClientConn).writeHeader",
		"net/http/internal/http2.(*ClientConn).writeHeaders",
		"net/http/internal/http2.(*Framer).WriteHeaders",
		"net/http/internal/http2.(*responseWriter).handlerDone",
		"net/http/internal/http2.(*responseWriterState).writeHeader",
		"net/http/internal/http2.(*serverConn).processHeaders",
		"net/http/internal/http2.(*serverConn).runHandler",
	}
	points, err := instrumentationPoints(elfFile, symbols)
	require.NoError(t, err)
	for _, symbol := range symbols {
		assert.Contains(t, points, symbol)
	}

	offsets, err := structMemberOffsets(elfFile)
	require.NoError(t, err)
	for _, field := range []GoOffset{
		CcNextStreamIDVendoredPos,
		CcTconnVendoredPos,
		CcTLSVendoredPos,
		CcFramerVendoredPos,
		FramerWPos,
		MetaHeadersFrameFieldsPtrPos,
		ScConnInternalPos,
	} {
		assert.Contains(t, offsets, field)
	}
}

// The probes of net/http/internal/http2 read its request types, which the runtime type metadata of a stripped
// executable does not always name, at these offsets (bpf/gotracer/go_nethttp.c).
func TestGo127HTTP2RequestLayouts(t *testing.T) {
	goVersion, _, err := getGoDetails(smallELF)
	require.NoError(t, err)
	if !goVersionAtLeast(goVersion, minGoRuntimeTypeMetadataVersion) {
		t.Skip("net/http/internal/http2 is not available")
	}
	elfFile := compileELF(tools.ProjectDir() + "/pkg/internal/goexec/testdata/http2/main.go")
	t.Cleanup(func() { require.NoError(t, elfFile.Close()) })
	data, err := elfFile.DWARF()
	require.NoError(t, err)

	want := map[string]map[string]int64{
		"net/http/internal/http2.ClientRequest": {
			"Method": 16, "URL": 32, "Header": 40, "ContentLength": 96,
		},
		"net/http/internal/http2.ServerRequest": {
			"Proto": 16, "ProtoMajor": 32, "ProtoMinor": 40, "Method": 48, "URL": 64, "Host": 104, "ContentLength": 120,
		},
	}
	found := map[string]map[string]int64{}
	reader := data.Reader()
	for {
		entry, err := reader.Next()
		require.NoError(t, err)
		if entry == nil {
			break
		}
		name, _ := entry.Val(dwarf.AttrName).(string)
		fields, ok := want[name]
		if entry.Tag != dwarf.TagStructType || !ok {
			continue
		}
		typ, err := data.Type(entry.Offset)
		require.NoError(t, err)
		found[name] = map[string]int64{}
		for _, field := range typ.(*dwarf.StructType).Field {
			if _, ok := fields[field.Name]; ok {
				found[name][field.Name] = field.ByteOffset
			}
		}
	}
	assert.Equal(t, want, found)
}
