// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"debug/elf"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/cilium/ebpf"
	lru "github.com/hashicorp/golang-lru/v2"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

// binaries whose kit marker was looked up, by inode
const kitScannedBinaries = 512

type kitScan struct {
	offset uint32
	ok     bool
}

// kitGoroutine (Meesho fork) keeps kit_goroutine_offsets in step with the
// processes the tracer follows: a process built with the caller kit gets the
// offset of the kit's trace field, so the TCP client probes can read it.
type kitGoroutine struct {
	log     *slog.Logger
	scanned *lru.Cache[uint64, kitScan]

	mu   sync.Mutex
	keys map[app.PID]ebpfcommon.BpfPidInfoT
}

func newKitGoroutine(log *slog.Logger) *kitGoroutine {
	scanned, _ := lru.New[uint64, kitScan](kitScannedBinaries)
	return &kitGoroutine{log: log, scanned: scanned, keys: map[app.PID]ebpfcommon.BpfPidInfoT{}}
}

func (k *kitGoroutine) allow(m *ebpf.Map, pid app.PID, ns uint32, fi *exec.FileInfo) {
	if m == nil {
		return
	}
	offset, ok := k.offset(fi)
	if !ok {
		return
	}
	key, err := ebpfcommon.PIDKey(pid, ns)
	if err != nil {
		k.log.Debug("caller kit goroutine trace: reading the process key", "pid", pid, "error", err)
		return
	}
	if err := m.Put(key, offset); err != nil {
		k.log.Warn("caller kit goroutine trace: writing the process offset", "pid", pid, "error", err)
		return
	}
	k.mu.Lock()
	k.keys[pid] = key
	k.mu.Unlock()
	k.log.Info("caller kit goroutine trace on", "pid", pid, "cmd", fi.CmdExePath(), "offset", offset)
}

func (k *kitGoroutine) block(m *ebpf.Map, pid app.PID) {
	k.mu.Lock()
	key, ok := k.keys[pid]
	delete(k.keys, pid)
	k.mu.Unlock()
	if !ok || m == nil {
		return
	}
	if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		k.log.Debug("caller kit goroutine trace: removing the process offset", "pid", pid, "error", err)
	}
}

// offset reads the kit marker of the process's executable, once per binary.
func (k *kitGoroutine) offset(fi *exec.FileInfo) (uint32, bool) {
	ino := fi.Ino()
	if s, seen := k.scanned.Get(ino); seen && ino != 0 {
		return s.offset, s.ok
	}
	path := fi.ProExeLinkPath()
	if path == "" {
		path = fmt.Sprintf("/proc/%d/exe", fi.Pid())
	}
	f, err := elf.Open(path)
	if err != nil {
		// the process may be gone: not remembered, the next one retries
		return 0, false
	}
	defer f.Close()
	var s kitScan
	s.offset, s.ok = kitGoroutineOffset(f)
	if ino != 0 {
		k.scanned.Add(ino, s)
	}
	return s.offset, s.ok
}
