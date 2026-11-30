// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Meesho fork: context propagation restricted to some languages
// (ebpf.context_propagation_languages). The socket-level injector then enrolls
// only the sockets of processes of those languages.

package tpinjector // import "go.opentelemetry.io/obi/pkg/internal/ebpf/tpinjector"

import (
	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

func languageOf(fi *exec.FileInfo) string {
	if fi == nil {
		return ""
	}
	return fi.ServiceAttrs().SDKLanguage.String()
}

// admitLanguage records the process when its language may be propagated for.
func (p *Tracer) admitLanguage(pid app.PID, fi *exec.FileInfo) bool {
	if !p.cfg.EBPF.PropagatesForLanguage(languageOf(fi)) {
		p.log.Debug("context propagation skips the process: language not enabled",
			"pid", pid, "language", languageOf(fi))
		return false
	}

	p.pidsMu.Lock()
	defer p.pidsMu.Unlock()
	if p.languagePIDs == nil {
		p.languagePIDs = map[app.PID]struct{}{}
	}
	p.languagePIDs[pid] = struct{}{}
	return true
}

func (p *Tracer) forgetLanguagePID(pid app.PID) {
	p.pidsMu.Lock()
	defer p.pidsMu.Unlock()
	delete(p.languagePIDs, pid)
}

// enrollmentFilter is the process source of the kernel's instrumented_pids set:
// every instrumented process, or only those of the enabled languages. Callers
// hold pidsMu.
func (p *Tracer) enrollmentFilter() ebpfcommon.ServiceFilter {
	if !p.cfg.EBPF.PropagationLanguageFiltered() {
		return p.pidsFilter
	}
	allowed := make(map[app.PID]struct{}, len(p.languagePIDs))
	for pid := range p.languagePIDs {
		allowed[pid] = struct{}{}
	}
	return languageScopedFilter{ServiceFilter: p.pidsFilter, allowed: allowed}
}

// languageScopedFilter narrows a filter's processes to the admitted ones.
type languageScopedFilter struct {
	ebpfcommon.ServiceFilter
	allowed map[app.PID]struct{}
}

func (f languageScopedFilter) ProcPIDs(t ebpfcommon.PIDType) []app.PID {
	var pids []app.PID
	for _, pid := range f.ServiceFilter.ProcPIDs(t) {
		if _, ok := f.allowed[pid]; ok {
			pids = append(pids, pid)
		}
	}
	return pids
}
