// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"testing"

	"github.com/stretchr/testify/assert"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
)

// calledFrom is a function's offsets with a direct call at each given file offset, by the name of the caller.
func calledFrom(calls ...any) []goexec.FuncOffsets {
	offs := goexec.FuncOffsets{Start: 1}
	for i := 0; i < len(calls); i += 2 {
		offs.DirectCalls = append(offs.DirectCalls,
			goexec.DirectCall{Caller: calls[i].(string), Offset: uint64(calls[i+1].(int))})
	}
	return []goexec.FuncOffsets{offs}
}

func TestStandInCalls(t *testing.T) {
	const goStatement, debugCall, ready = "runtime.newproc.func1", "runtime.debugCallWrap.func1", "runtime.ready"
	newproc := &ebpfcommon.StandIn{For: "newproc1", Into: []string{goStatement}}
	stream := &ebpfcommon.StandIn{For: "NewStream"}
	invoke := &ebpfcommon.StandIn{
		For: "Invoke", OnlyForCalls: []string{"invoke", "newClientStream"}, NotIn: []string{"cc.NewStream"},
	}
	frame := &ebpfcommon.StandIn{For: "WriteHeaders", Into: []string{"writeHeader", "loopy.*"}}
	header := func(in ...string) *ebpfcommon.StandIn {
		return &ebpfcommon.StandIn{For: "writeSubset", Into: []string{"write"}, OnlyForCalls: []string{"sorted"}, In: in}
	}

	for name, tc := range map[string]struct {
		in     *ebpfcommon.StandIn
		symbol string
		funcs  map[string][]goexec.FuncOffsets
		calls  []uint64
		unseen []string
	}{
		"go statement calls newproc1": {
			newproc, "runqput", map[string][]goexec.FuncOffsets{
				"newproc1": calledFrom(debugCall, 5, goStatement, 6), "runqput": calledFrom(goStatement, 10, ready, 20),
			}, nil, nil,
		},
		"go statement holds a copy of newproc1": {
			newproc, "runqput", map[string][]goexec.FuncOffsets{
				"newproc1": calledFrom(debugCall, 5), "runqput": calledFrom(goStatement, 10, ready, 20),
			}, []uint64{10}, nil,
		},
		"go statement holds copies of newproc1 and runqput": {
			newproc, "runqput", map[string][]goexec.FuncOffsets{
				"newproc1": calledFrom(debugCall, 5), "runqput": calledFrom(ready, 20), goStatement: calledFrom(),
			}, nil, []string{goStatement},
		},
		"direct calls not known for the architecture": {
			newproc, "runqput", map[string][]goexec.FuncOffsets{"newproc1": calledFrom(), "runqput": calledFrom()}, nil, nil,
		},
		"NewStream called through its interface": {
			stream, "headers", map[string][]goexec.FuncOffsets{
				"NewStream": calledFrom(), "headers": calledFrom("NewStream", 30),
			}, nil, nil,
		},
		"NewStream copied into a caller": {
			stream, "headers", map[string][]goexec.FuncOffsets{
				"NewStream": calledFrom(), "headers": calledFrom("NewStream", 30, "attempt", 40),
			}, []uint64{40}, nil,
		},
		"Invoke in no caller": {
			invoke, "newClientStream", map[string][]goexec.FuncOffsets{
				"invoke": calledFrom("Invoke", 1), "newClientStream": calledFrom("invoke", 50, "cc.NewStream", 60),
			}, nil, nil,
		},
		"Invoke copied into a caller, invoke into Invoke": {
			invoke, "newClientStream", map[string][]goexec.FuncOffsets{
				"invoke":          calledFrom("wrapper", 1),
				"newClientStream": calledFrom("Invoke", 45, "invoke", 50, "cc.NewStream", 60),
			}, []uint64{45, 50}, nil,
		},
		"Invoke and invoke copied into a caller": {
			invoke, "newClientStream", map[string][]goexec.FuncOffsets{
				"invoke":          calledFrom(),
				"newClientStream": calledFrom("wrapper", 40, "Invoke", 45, "invoke", 50, "cc.NewStream", 60),
			}, []uint64{40, 45, 50}, nil,
		},
		"Invoke copied into a caller, newClientStream called by none": {
			invoke, "newClientStream", map[string][]goexec.FuncOffsets{"invoke": calledFrom("wrapper", 1)}, nil, []string{"wrapper"},
		},
		"WriteHeaders called by the writer": {
			frame, "endWrite", map[string][]goexec.FuncOffsets{
				"WriteHeaders": calledFrom("writeHeader", 1, "server", 2), "endWrite": calledFrom("WriteHeaders", 3, "WriteData", 4),
			}, nil, nil,
		},
		"WriteHeaders copied into the writer": {
			frame, "endWrite", map[string][]goexec.FuncOffsets{
				"WriteHeaders": calledFrom("server", 2),
				"endWrite":     calledFrom("WriteHeaders", 3, "WriteData", 4, "writeHeader", 5, "loopy.handle", 6, "server", 7),
			}, []uint64{5, 6}, nil,
		},
		"writeSubset called by Request.write": {
			header("writeLoop"), "write", map[string][]goexec.FuncOffsets{
				"sorted": calledFrom("writeSubset", 1), "write": calledFrom("writeLoop", 2),
			}, nil, nil,
		},
		"writeSubset copied into Request.write, seen at its caller": {
			header("writeLoop"), "write", map[string][]goexec.FuncOffsets{
				"sorted": calledFrom("writeSubset", 1, "write", 3), "write": calledFrom("writeLoop", 2, "proxy", 4),
			}, []uint64{2}, nil,
		},
		"writeSubset copied into Request.write, seen inside": {
			header(), "sorted", map[string][]goexec.FuncOffsets{
				"sorted": calledFrom("writeSubset", 1, "write", 3),
			}, []uint64{3}, nil,
		},
		"writeSubset copied into a server's writer": {
			header(), "sorted", map[string][]goexec.FuncOffsets{"sorted": calledFrom("writeSubset", 1, "response", 3)}, nil, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls, unseen := standInCalls(tc.in, tc.funcs, tc.symbol)
			var offsets []uint64
			for _, c := range calls {
				offsets = append(offsets, c.Offset)
			}
			assert.Equal(t, tc.calls, offsets)
			assert.Equal(t, tc.unseen, unseen)
		})
	}
}

func TestGatherGoOffsetsWithStandIns(t *testing.T) {
	probes := func() map[string][]*ebpfcommon.ProbeDesc {
		return map[string][]*ebpfcommon.ProbeDesc{
			"Invoke":          {{}},
			"invoke":          nil,
			"newClientStream": {{StandIn: &ebpfcommon.StandIn{For: "Invoke", OnlyForCalls: []string{"invoke"}, Replaces: true}}},
			"NewStream":       {{}},
			"headers":         {{}, {StandIn: &ebpfcommon.StandIn{For: "NewStream"}}},
			"runqput":         {{StandIn: &ebpfcommon.StandIn{For: "newproc1", Into: []string{"go"}}}},
		}
	}
	starts := func(descs []*ebpfcommon.ProbeDesc) (offsets []uint64) {
		for _, d := range descs {
			if !d.Skip {
				offsets = append(offsets, d.StartOffset)
			}
		}
		return offsets
	}
	own := func(start uint64, calls ...any) []goexec.FuncOffsets {
		offs := calledFrom(calls...)
		offs[0].Start = start
		return offs
	}

	t.Run("nothing copied", func(t *testing.T) {
		i := instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
			"Invoke": own(100), "invoke": own(200, "Invoke", 110), "newClientStream": own(300, "invoke", 210),
			"NewStream": own(400), "headers": own(500, "NewStream", 410),
			"newproc1": own(700, "go", 710), "runqput": own(600, "go", 610),
		}}}
		p := probes()
		i.gatherGoOffsets(p)
		assert.Equal(t, []uint64{100}, starts(p["Invoke"]))
		assert.Empty(t, p["newClientStream"])
		assert.Equal(t, []uint64{400}, starts(p["NewStream"]))
		assert.Equal(t, []uint64{500}, starts(p["headers"]))
		assert.Empty(t, p["runqput"])
	})
	t.Run("both copied into a caller", func(t *testing.T) {
		i := instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
			"Invoke": own(100), "invoke": own(200, "Invoke", 110, "wrapper", 120), "newClientStream": own(300, "invoke", 210),
			"NewStream": own(400), "headers": own(500, "NewStream", 410, "attempt", 420),
			"runqput": own(600, "go", 610),
		}}}
		p := probes()
		i.gatherGoOffsets(p)
		assert.Empty(t, p["Invoke"], "every Invoke, copied or called, is seen at newClientStream")
		assert.Equal(t, []uint64{210}, starts(p["newClientStream"]))
		assert.Equal(t, []uint64{400}, starts(p["NewStream"]), "still reached through its interface")
		assert.Equal(t, []uint64{500, 420}, starts(p["headers"]))
		assert.Equal(t, []uint64{610}, starts(p["runqput"]), "every newproc1 was copied, its own body is gone")
	})
}
