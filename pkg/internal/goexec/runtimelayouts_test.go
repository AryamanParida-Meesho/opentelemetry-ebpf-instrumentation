// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"bytes"
	"debug/elf"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGRPCVersionInText(t *testing.T) {
	pad := strings.Repeat("x", 100)
	cases := map[string]struct {
		text string
		want string
	}{
		"one text":              {text: pad + "grpc-go/1.83.2" + pad, want: "v1.83.2"},
		"same version twice":    {text: "grpc-go/1.79.3" + pad + "grpc-go/1.79.3", want: "v1.79.3"},
		"two versions":          {text: "grpc-go/1.79.3" + pad + "grpc-go/1.83.2", want: ""},
		"no text":               {text: pad + "grpc/1.83.2" + pad, want: ""},
		"prefix without number": {text: pad + "grpc-go/" + pad, want: ""},
		"dev suffix":            {text: pad + "grpc-go/1.84.0-dev" + pad, want: "v1.84.0"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.want, grpcVersionInText(strings.NewReader(c.text), embeddedTextChunk))
		})
	}

	t.Run("text across a chunk boundary", func(t *testing.T) {
		for cut := 1; cut < len("grpc-go/1.83.2"); cut++ {
			text := strings.Repeat("x", 128-cut) + "grpc-go/1.83.2" + pad
			assert.Equal(t, "v1.83.2", grpcVersionInText(strings.NewReader(text), 128), "cut at %d", cut)
		}
	})
}

func TestSetLayoutVersionSwitches(t *testing.T) {
	withUrgency := runtimeStructs{xnetPriorityParam: {"StreamDep": 0, "Exclusive": 4, "Weight": 5, "urgency": 6, "incremental": 7}}
	without := runtimeStructs{xnetPriorityParam: {"StreamDep": 0, "Exclusive": 4, "Weight": 5}}

	offs := FieldOffsets{}
	setLayoutVersionSwitches(offs, map[string]string{"go": "1.26.0"}, withUrgency)
	assert.Equal(t, uint64(1), offs[HTTP2ZeroFortyFive])

	offs = FieldOffsets{}
	setLayoutVersionSwitches(offs, map[string]string{"go": "1.26.0"}, without)
	assert.Equal(t, uint64(0), offs[HTTP2ZeroFortyFive])

	offs = FieldOffsets{}
	setLayoutVersionSwitches(offs, map[string]string{"go": "1.26.0", xnetModule: "v0.40.0"}, withUrgency)
	assert.NotContains(t, offs, HTTP2ZeroFortyFive, "a known x/net version decides the switch")

	offs = FieldOffsets{}
	setLayoutVersionSwitches(offs, map[string]string{"go": "1.26.0"}, runtimeStructs{})
	assert.NotContains(t, offs, HTTP2ZeroFortyFive, "no PriorityParam layout leaves the switch unknown")
}

func TestSetLayoutVersionSwitchesGRPC(t *testing.T) {
	const stream, server, client, http2Server = grpcStreamType, grpcServerStreamType, grpcClientStreamType, grpcHTTP2ServerType
	cases := map[string]struct {
		layouts runtimeStructs
		want    []uint64 // 1.60.0, 1.69.0 and 1.77.0 switches; nil when they stay unknown
	}{
		"1.59":                       {runtimeStructs{stream: {"id": 0, "st": 8, "ct": 24}, http2Server: {"ctx": 8, "conn": 32}}, []uint64{0, 0, 0}},
		"1.60":                       {runtimeStructs{stream: {"id": 0, "st": 8, "ct": 24}, http2Server: {"peer": 64, "conn": 16}}, []uint64{1, 0, 0}},
		"1.69":                       {runtimeStructs{stream: {"id": 0, "method": 24}, server: {"Stream": 0, "st": 8}, client: {"Stream": 0, "ct": 8}}, []uint64{1, 1, 0}},
		"1.77":                       {runtimeStructs{stream: {"id": 108, "method": 16}, server: {"Stream": 0, "st": 112}, client: {"Stream": 0, "ct": 112}}, []uint64{1, 1, 1}},
		"1.77 client only":           {runtimeStructs{stream: {"id": 108}, client: {"Stream": 0, "ct": 112}}, []uint64{1, 1, 1}},
		"no Stream":                  {runtimeStructs{server: {"Stream": 0, "st": 8}}, nil},
		"no http2Server before 1.69": {runtimeStructs{stream: {"id": 0, "st": 8}}, nil},
		"no split stream":            {runtimeStructs{stream: {"id": 0}}, nil},
		"unknown order":              {runtimeStructs{stream: {"id": 0}, server: {"Stream": 16, "st": 0}}, nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			offs := FieldOffsets{}
			setLayoutVersionSwitches(offs, map[string]string{"go": "1.26.0"}, c.layouts)
			for i, constant := range []GoOffset{GrpcOneSixZero, GrpcOneSixNine, GrpcOneSevenSeven} {
				if c.want == nil {
					assert.NotContains(t, offs, constant)
				} else {
					assert.Equal(t, c.want[i], offs[constant])
				}
			}
			offs = FieldOffsets{}
			setLayoutVersionSwitches(offs, map[string]string{"go": "1.26.0", grpcModule: "v1.83.1"}, c.layouts)
			assert.Empty(t, offs, "a known grpc-go version decides the switches")
		})
	}
}

func TestApplyRuntimeLayouts(t *testing.T) {
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	layouts := runtimeStructs{
		"google.golang.org/grpc/internal/transport.ServerStream": {"Stream": 0, "st": 328},
		"google.golang.org/grpc/internal/transport.http2Server":  {"conn": 16},
		"golang.org/x/net/http2.Framer":                          {"w": 120},
	}

	offs := FieldOffsets{GrpcOneSixNine: uint64(1), GrpcServerStreamStPtr: uint64(328)}
	applyRuntimeLayouts(offs, layouts, log)
	assert.Equal(t, uint64(328), offs[GrpcServerStreamStPtr], "an agreeing offset stays")
	assert.Equal(t, uint64(16), offs[GrpcStConnPos], "an unknown offset is filled")
	assert.Equal(t, uint64(0), offs[GrpcServerStreamStream])
	assert.Equal(t, uint64(120), offs[FramerWPos])

	offs = FieldOffsets{GrpcOneSixNine: uint64(1), GrpcOneSixZero: uint64(1), GrpcOneSevenSeven: uint64(1), GrpcServerStreamStPtr: uint64(360), GrpcTransportStreamIDPos: uint64(108)}
	applyRuntimeLayouts(offs, layouts, log)
	assert.Equal(t, uint64(328), offs[GrpcServerStreamStPtr], "a disagreeing offset comes from the descriptor")
	assert.Equal(t, uint64(16), offs[GrpcStConnPos])
	for _, c := range []GoOffset{GrpcTransportStreamIDPos, GrpcOneSixNine, GrpcOneSixZero, GrpcOneSevenSeven} {
		assert.NotContains(t, offs, c, "what the descriptors don't give is unknown (%s)", offsetName(c))
	}
	assert.Equal(t, uint64(120), offs[FramerWPos], "other libraries keep theirs")

	// a development snapshot named 1.77.0 with the stream layout before it
	layouts = runtimeStructs{
		grpcStreamType:       {"id": 0, "method": 24},
		grpcServerStreamType: {"Stream": 0, "st": 8},
		grpcClientStreamType: {"Stream": 0, "ct": 8},
	}
	offs = FieldOffsets{GrpcOneSixNine: uint64(1), GrpcOneSixZero: uint64(1), GrpcOneSevenSeven: uint64(1), GrpcServerStreamStPtr: uint64(328), GrpcTransportStreamIDPos: uint64(108), GrpcStreamMethodPtrPos: uint64(16)}
	applyRuntimeLayouts(offs, layouts, log)
	for c, want := range map[GoOffset]uint64{
		GrpcServerStreamStPtr: 8, GrpcTransportStreamIDPos: 0, GrpcStreamMethodPtrPos: 24,
		GrpcOneSixZero: 1, GrpcOneSixNine: 1, GrpcOneSevenSeven: 0,
	} {
		assert.Equal(t, want, offs[c], "the descriptors decide the layout and the switches (%s)", offsetName(c))
	}
}

func completeGRPCOffsets() FieldOffsets {
	offs := FieldOffsets{}
	for _, c := range grpcProbeOffsets(FieldOffsets{GrpcOneSixNine: uint64(1)}, elf.EM_X86_64) {
		offs[c] = uint64(8)
	}
	offs[GrpcOneSixNine] = uint64(1)
	return offs
}

func TestCheckNoModuleListOffsets(t *testing.T) {
	grpcFuncs := map[string][]FuncOffsets{"google.golang.org/grpc.(*Server).handleStream": nil, "net/http.serverHandler.ServeHTTP": nil}
	httpOnly := map[string][]FuncOffsets{"net/http.serverHandler.ServeHTTP": nil}

	require.NoError(t, checkNoModuleListOffsets(grpcFuncs, completeGRPCOffsets(), elf.EM_X86_64))
	require.NoError(t, checkNoModuleListOffsets(httpOnly, FieldOffsets{}, elf.EM_X86_64), "no gRPC probe, nothing to check")

	offs := completeGRPCOffsets()
	delete(offs, GrpcServerStreamStPtr)
	err := checkNoModuleListOffsets(grpcFuncs, offs, elf.EM_X86_64)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ServerStream.st")

	offs = completeGRPCOffsets()
	offs[GrpcStConnPos] = 16
	require.Error(t, checkNoModuleListOffsets(grpcFuncs, offs, elf.EM_X86_64), "only uint64 values reach the kernel")

	offs = completeGRPCOffsets()
	delete(offs, GrpcOneSixZero)
	require.Error(t, checkNoModuleListOffsets(grpcFuncs, offs, elf.EM_X86_64), "an unknown gRPC version is refused")

	offs = completeGRPCOffsets()
	delete(offs, HTTP2ZeroFortyFive)
	require.Error(t, checkNoModuleListOffsets(grpcFuncs, offs, elf.EM_X86_64))
	require.NoError(t, checkNoModuleListOffsets(grpcFuncs, offs, elf.EM_AARCH64), "arm64 keeps the stream id in a register")

	old := FieldOffsets{}
	for _, c := range grpcProbeOffsets(FieldOffsets{GrpcOneSixNine: uint64(0)}, elf.EM_X86_64) {
		old[c] = uint64(8)
	}
	old[GrpcOneSixNine] = uint64(0)
	require.NoError(t, checkNoModuleListOffsets(grpcFuncs, old, elf.EM_X86_64), "before 1.69 the stream keeps its transport")
	assert.NotContains(t, grpcProbeOffsets(old, elf.EM_X86_64), GrpcServerStreamStPtr)
}

// layoutProbe gets a type descriptor through its fmt.Stringer itab, as library structs do.
type layoutProbe struct {
	flag  uint8
	count uint64
	name  string
	next  *layoutProbe
}

func (layoutProbe) String() string { return "" }

var layoutProbeStringer fmt.Stringer = layoutProbe{}

func TestRuntimeStructLayoutsOfThisExecutable(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("reads the running test executable as a 64-bit ELF")
	}
	require.Empty(t, layoutProbeStringer.String()) // a use, which keeps the type in this executable
	exe, err := os.Executable()
	require.NoError(t, err)
	ef, err := elf.Open(exe)
	require.NoError(t, err)
	defer ef.Close()

	name := "go.opentelemetry.io/obi/pkg/internal/goexec.layoutProbe"
	layouts, err := newInspection(ef).runtimeStructLayouts(map[string]struct{}{name: {}})
	if err != nil && strings.Contains(err.Error(), "read for Go 1.20 to 1.27") {
		t.Skip(err)
	}
	require.NoError(t, err)
	var p layoutProbe
	assert.Equal(t, map[string]uint64{
		"flag":  uint64(unsafe.Offsetof(p.flag)),
		"count": uint64(unsafe.Offsetof(p.count)),
		"name":  uint64(unsafe.Offsetof(p.name)),
		"next":  uint64(unsafe.Offsetof(p.next)),
	}, layouts[name])
}
