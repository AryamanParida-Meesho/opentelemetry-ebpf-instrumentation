// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gotracer

import (
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

func TestSkipGoProbes(t *testing.T) {
	probes := func() map[string][]*ebpfcommon.ProbeDesc {
		return map[string][]*ebpfcommon.ProbeDesc{
			"runtime.newproc1":                  {{}},
			"net.(*netFD).Read":                 {{}},
			"net.(*netFD).Write":                {{}},
			"crypto/tls.(*Conn).Read":           {{}},
			"net/http.serverHandler.ServeHTTP":  {{}},
			"net/http.(*persistConn).roundTrip": {{}},
		}
	}
	names := func(m map[string][]*ebpfcommon.ProbeDesc) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}

	assert.Len(t, skipGoProbes(probes(), ""), 6, "an empty list keeps every probe")
	assert.Equal(t,
		[]string{"crypto/tls.(*Conn).Read", "net/http.(*persistConn).roundTrip", "net/http.serverHandler.ServeHTTP", "runtime.newproc1"},
		names(skipGoProbes(probes(), " net.(*netFD).* , ")), "a prefix ending in * removes every match")
	assert.Equal(t,
		[]string{"net.(*netFD).Read", "net.(*netFD).Write", "net/http.(*persistConn).roundTrip", "net/http.serverHandler.ServeHTTP"},
		names(skipGoProbes(probes(), "runtime.newproc1,crypto/tls.(*Conn).Read,not.there")), "exact names; unknown names are ignored")
}

func TestDropGoProbeEnds(t *testing.T) {
	start, end := &ebpf.Program{}, &ebpf.Program{}
	m := map[string][]*ebpfcommon.ProbeDesc{
		"a.Both":    {{Start: start, End: end}},
		"a.EndOnly": {{End: end}},
		"b.Both":    {{Start: start, End: end}},
	}
	m = dropGoProbeEnds(m, "a.*")
	assert.Len(t, m, 2, "an entry with only a return probe goes")
	assert.Nil(t, m["a.Both"][0].End, "a listed function keeps only its entry probe")
	assert.Same(t, end, m["b.Both"][0].End, "others keep both")
	assert.Len(t, dropGoProbeEnds(map[string][]*ebpfcommon.ProbeDesc{"c": {{Start: start, End: end}}}, ""), 1)

	// offset discovery lists the functions before any program is loaded
	unloaded := dropGoProbeEnds(map[string][]*ebpfcommon.ProbeDesc{"d.Both": {{}}}, "d.*")
	assert.Len(t, unloaded, 1, "a listed function stays listed while its programs are not loaded")
}
