// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"debug/elf"
	"fmt"
	"log/slog"
	"sort"
	"strings"
)

const (
	xnetModule = "golang.org/x/net"
	// x/net v0.45.0 added the urgency and incremental fields to PriorityParam, which moved
	// (*Framer).WriteHeaders' HeadersFrameParam argument from registers to the stack on amd64.
	xnetPriorityParam      = "golang.org/x/net/http2.PriorityParam"
	xnetPriorityParamField = "urgency"

	grpcStreamType       = "google.golang.org/grpc/internal/transport.Stream"
	grpcServerStreamType = "google.golang.org/grpc/internal/transport.ServerStream"
	grpcClientStreamType = "google.golang.org/grpc/internal/transport.ClientStream"
	grpcHTTP2ServerType  = "google.golang.org/grpc/internal/transport.http2Server"
)

// wantedRuntimeStructs names the structs whose layout the runtime type descriptors can give:
// those of every library that is not the Go standard library, plus x/net's PriorityParam.
func wantedRuntimeStructs() map[string]struct{} {
	wanted := map[string]struct{}{xnetPriorityParam: {}}
	for name, info := range structMembers {
		if info.lib != "go" {
			wanted[name] = struct{}{}
		}
	}
	return wanted
}

// setLayoutVersionSwitches sets the version switches of x/net and grpc-go from the layout
// of their structs, for each of the two whose version is unknown.
func setLayoutVersionSwitches(fieldOffsets FieldOffsets, libVersions map[string]string, layouts runtimeStructs) {
	if layouts == nil {
		return
	}
	if _, known := libVersions[grpcModule]; !known {
		setGRPCLayoutSwitches(fieldOffsets, layouts)
	}
	if _, known := libVersions[xnetModule]; !known {
		setXNetLayoutSwitch(fieldOffsets, layouts)
	}
}

// setGRPCLayoutSwitches sets the grpc-go switches from the structs each of those versions
// changed. A layout that matches none of them leaves the switches unknown.
func setGRPCLayoutSwitches(fieldOffsets FieldOffsets, layouts runtimeStructs) {
	stream, ok := layouts[grpcStreamType]
	if !ok {
		return
	}
	var sixZero, sixNine, sevenSeven uint64
	if _, before69 := stream["st"]; before69 {
		// 1.60.0 replaced http2Server's ctx with peer when it gave operateHeaders a context
		server := layouts[grpcHTTP2ServerType]
		_, hasCtx := server["ctx"]
		_, hasPeer := server["peer"]
		if hasCtx == hasPeer {
			return
		}
		if hasPeer {
			sixZero = 1
		}
	} else {
		// 1.69.0 split Stream into ServerStream and ClientStream; 1.77.0 made them hold the
		// Stream itself, where they had a one-word pointer to it
		held, next, ok := splitStreamLayout(layouts)
		if !ok || next < held+8 {
			return
		}
		sixZero, sixNine = 1, 1
		if next > held+8 {
			sevenSeven = 1
		}
	}
	fieldOffsets[GrpcOneSixZero] = sixZero
	fieldOffsets[GrpcOneSixNine] = sixNine
	fieldOffsets[GrpcOneSevenSeven] = sevenSeven
}

// splitStreamLayout returns the offset of the Stream that ServerStream or ClientStream
// starts with, and of the field right after it.
func splitStreamLayout(layouts runtimeStructs) (held, next uint64, ok bool) {
	for name, after := range map[string]string{grpcServerStreamType: "st", grpcClientStreamType: "ct"} {
		h, okHeld := layouts[name]["Stream"]
		n, okNext := layouts[name][after]
		if okHeld && okNext {
			return h, n, true
		}
	}
	return 0, 0, false
}

// setXNetLayoutSwitch sets the x/net v0.45.0 switch from PriorityParam's layout.
func setXNetLayoutSwitch(fieldOffsets FieldOffsets, layouts runtimeStructs) {
	priority, ok := layouts[xnetPriorityParam]
	if !ok {
		return
	}
	fieldOffsets[HTTP2ZeroFortyFive] = uint64(0)
	if _, ok := priority[xnetPriorityParamField]; ok {
		fieldOffsets[HTTP2ZeroFortyFive] = uint64(1)
	}
}

// applyRuntimeLayouts fills the library field offsets still unknown from the runtime type
// descriptors, and checks those already known against them. When a library's offsets
// disagree with its descriptors, the version they were looked up by does not describe the
// library that was built (a development snapshot, for example): all of that library's
// offsets, and grpc-go's version switches, then come from the descriptors alone. What the
// descriptors don't give stays unknown.
func applyRuntimeLayouts(fieldOffsets FieldOffsets, layouts runtimeStructs, log *slog.Logger) {
	disagreeing := map[string]struct{}{}
	for name, info := range structMembers {
		if info.lib == "go" {
			continue
		}
		layout, ok := layouts[name]
		if !ok {
			continue
		}
		for field, constant := range info.fields {
			offset, ok := layout[field]
			if !ok {
				continue
			}
			if known, set := fieldOffsets[constant].(uint64); set {
				if known != offset {
					log.Warn("struct offset differs from the executable's type descriptor",
						"struct", name, "field", field, "database", known, "descriptor", offset)
					disagreeing[info.lib] = struct{}{}
				}
				continue
			}
			fieldOffsets[constant] = offset
		}
	}
	for lib := range disagreeing {
		useRuntimeLayouts(fieldOffsets, lib, layouts)
	}
}

// useRuntimeLayouts replaces every offset of a library by the one its runtime type
// descriptors give. An offset two structs give differently stays unknown.
func useRuntimeLayouts(fieldOffsets FieldOffsets, lib string, layouts runtimeStructs) {
	given := map[GoOffset]map[uint64]struct{}{}
	for name, info := range structMembers {
		if info.lib != lib {
			continue
		}
		for field, constant := range info.fields {
			delete(fieldOffsets, constant)
			if offset, ok := layouts[name][field]; ok {
				if given[constant] == nil {
					given[constant] = map[uint64]struct{}{}
				}
				given[constant][offset] = struct{}{}
			}
		}
	}
	for constant, values := range given {
		if len(values) == 1 {
			for offset := range values {
				fieldOffsets[constant] = offset
			}
		}
	}
	if lib == grpcModule {
		delete(fieldOffsets, GrpcOneSixZero)
		delete(fieldOffsets, GrpcOneSixNine)
		delete(fieldOffsets, GrpcOneSevenSeven)
		setGRPCLayoutSwitches(fieldOffsets, layouts)
	}
}

// grpcProbeOffsets returns the offsets the gRPC probes read, for the gRPC version the
// switches in fieldOffsets describe.
func grpcProbeOffsets(fieldOffsets FieldOffsets, machine elf.Machine) []GoOffset {
	required := []GoOffset{
		GrpcOneSixZero, GrpcOneSixNine, GrpcOneSevenSeven,
		GrpcTransportStreamIDPos, GrpcStreamMethodPtrPos, GrpcStConnPos, GrpcTConnPos,
		GrpcTransportBufWriterBufPos, GrpcTransportBufWriterOffsetPos, GrpcTransportBufWriterConnPos,
		FramerWPos, MetaHeadersFrameFieldsPtrPos,
	}
	if fieldOffsets[GrpcOneSixNine] == uint64(1) {
		required = append(required, GrpcServerStreamStream, GrpcServerStreamStPtr, GrpcClientStreamStream)
	} else {
		required = append(required, GrpcStreamStPtrPos)
	}
	if machine == elf.EM_X86_64 {
		required = append(required, HTTP2ZeroFortyFive)
	}
	return required
}

// checkNoModuleListOffsets refuses Go probes for an executable without a module list when
// it links grpc-go and any offset its gRPC probes read is still unknown. The executable is
// then traced like any non-Go program, instead of its probes reading guessed positions.
func checkNoModuleListOffsets(found map[string][]FuncOffsets, fieldOffsets FieldOffsets, machine elf.Machine) error {
	linksGRPC := false
	for fn := range found {
		if strings.HasPrefix(fn, grpcModule) {
			linksGRPC = true
			break
		}
	}
	if !linksGRPC {
		return nil
	}
	var missing []string
	for _, constant := range grpcProbeOffsets(fieldOffsets, machine) {
		if _, ok := fieldOffsets[constant].(uint64); !ok {
			missing = append(missing, offsetName(constant))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("gRPC struct offsets unknown in an executable without a module list: %s",
		strings.Join(missing, ", "))
}

// offsetName names an offset by the struct field it describes, for messages.
func offsetName(constant GoOffset) string {
	for name, info := range structMembers {
		for field, c := range info.fields {
			if c == constant {
				return name[strings.LastIndexByte(name, '/')+1:] + "." + field
			}
		}
	}
	switch constant {
	case GrpcOneSixZero, GrpcOneSixNine, GrpcOneSevenSeven:
		return "grpc-go version"
	case HTTP2ZeroFortyFive:
		return "x/net version"
	}
	return fmt.Sprint(int(constant))
}
