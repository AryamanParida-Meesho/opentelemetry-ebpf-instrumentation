// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gotracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"

import (
	"log/slog"
	"sync"

	"github.com/cilium/ebpf"

	"go.opentelemetry.io/obi/pkg/internal/goexec"
)

// goFuncTakesJobs is k_go_func_takes_jobs.
const goFuncTakesJobs uint16 = 0x8000

// goroutineFuncs keeps the go_goroutine_funcs map: what the functions do that the executables of this node start
// goroutines with.
type goroutineFuncs struct {
	mu          sync.Mutex
	lastID      uint64
	executables map[executableIdentity]goroutineFuncKeys
}

type goroutineFuncKeys struct {
	id      uint64
	entries []uint64
}

// add stores the functions of an executable and returns the id its entries have, 0 when there are none.
func (g *goroutineFuncs) add(m *ebpf.Map, exe executableIdentity, funcs []goexec.GoroutineFunc) uint64 {
	if m == nil || len(funcs) == 0 {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if known, ok := g.executables[exe]; ok {
		return known.id
	}
	g.lastID++
	keys := goroutineFuncKeys{id: g.lastID, entries: make([]uint64, 0, len(funcs))}
	for _, f := range funcs {
		does := f.Given
		if f.TakesJobs {
			does = goFuncTakesJobs
		}
		if err := m.Put(BpfGoGoroutineFuncKeyT{Entry: f.Entry, Exe: keys.id}, does); err != nil {
			// a goroutine started with a function that is not in the map keeps no request after its answer
			slog.Warn("storing goroutine functions", "stored", len(keys.entries), "of", len(funcs), "error", err)
			break
		}
		keys.entries = append(keys.entries, f.Entry)
	}
	if g.executables == nil {
		g.executables = map[executableIdentity]goroutineFuncKeys{}
	}
	g.executables[exe] = keys
	return keys.id
}

// remove deletes the functions of an executable no process runs any more.
func (g *goroutineFuncs) remove(m *ebpf.Map, exe executableIdentity) {
	g.mu.Lock()
	defer g.mu.Unlock()
	keys, ok := g.executables[exe]
	if !ok {
		return
	}
	delete(g.executables, exe)
	for _, entry := range keys.entries {
		_ = m.Delete(BpfGoGoroutineFuncKeyT{Entry: entry, Exe: keys.id})
	}
}
