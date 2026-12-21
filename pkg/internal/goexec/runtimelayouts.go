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

// setLayoutVersionSwitches sets the x/net v0.45.0 switch from PriorityParam's layout when
// the x/net version is unknown.
func setLayoutVersionSwitches(fieldOffsets FieldOffsets, libVersions map[string]string, layouts runtimeStructs) {
	if _, known := libVersions[xnetModule]; known || layouts == nil {
		return
	}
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
// disagree with its descriptors, all of that library's offsets are dropped, so no probe
// reads its structs at a guessed position.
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
		for _, info := range structMembers {
			if info.lib != lib {
				continue
			}
			for _, constant := range info.fields {
				delete(fieldOffsets, constant)
			}
		}
		if lib == grpcModule {
			delete(fieldOffsets, GrpcOneSixZero)
			delete(fieldOffsets, GrpcOneSixNine)
			delete(fieldOffsets, GrpcOneSevenSeven)
		}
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
