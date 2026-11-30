// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package tpinjector

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/obi"
)

// procsOnly is a ServiceFilter whose instrumented processes are fixed.
type procsOnly struct {
	ebpfcommon.ServiceFilter
	pids []app.PID
}

func (f procsOnly) ProcPIDs(ebpfcommon.PIDType) []app.PID { return f.pids }

func fileOfLanguage(lang svc.InstrumentableType) *exec.FileInfo {
	fi := exec.New(exec.Init{})
	fi.SetSDKLanguage(lang)
	return fi
}

func injectorFor(languages ...string) *Tracer {
	cfg := &obi.Config{}
	cfg.EBPF.ContextPropagation = config.ContextPropagationHeaders
	cfg.EBPF.ContextPropagationLanguages = languages
	return New(cfg, procsOnly{pids: []app.PID{10, 20, 30}})
}

func TestLanguageRestrictedEnrollmentAdmitsOnlyListedLanguages(t *testing.T) {
	p := injectorFor("go")

	assert.True(t, p.admitLanguage(10, fileOfLanguage(svc.InstrumentableGolang)))
	assert.False(t, p.admitLanguage(20, fileOfLanguage(svc.InstrumentableJava)), "Java is never enrolled")
	assert.False(t, p.admitLanguage(30, nil), "a process of unknown language is never enrolled")

	assert.Equal(t, []app.PID{10}, p.enrollmentFilter().ProcPIDs(ebpfcommon.PIDTypeKProbes|ebpfcommon.PIDTypeGo))

	p.forgetLanguagePID(10)
	assert.Empty(t, p.enrollmentFilter().ProcPIDs(ebpfcommon.PIDTypeGo), "a blocked process leaves the set")
}

func TestUnrestrictedEnrollmentKeepsEveryProcess(t *testing.T) {
	p := injectorFor()
	assert.Equal(t, []app.PID{10, 20, 30}, p.enrollmentFilter().ProcPIDs(ebpfcommon.PIDTypeGo))
}
