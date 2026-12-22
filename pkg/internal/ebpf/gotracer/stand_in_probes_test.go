// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gotracer

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

func TestAddStandIns(t *testing.T) {
	assert.Empty(t, (&Tracer{}).addStandIns(map[string][]*ebpfcommon.ProbeDesc{}), "no stand-in for a skipped probe")

	const headers = "google.golang.org/grpc/internal/transport.(*http2Client).createHeaderFields"
	own := &ebpfcommon.ProbeDesc{}
	hooked := map[string][]*ebpfcommon.ProbeDesc{headers: {own}}
	for _, name := range []string{
		newproc1Symbol, grpcInvokeSymbol, grpcStreamSymbol, writeSubsetSymbol,
		"golang.org/x/net/http2.(*Framer).WriteHeaders",
		"net/http.(*http2Framer).WriteHeaders",
		"net/http/internal/http2.(*Framer).WriteHeaders",
	} {
		hooked[name] = []*ebpfcommon.ProbeDesc{{}}
	}
	got := map[string][]string{}
	m := (&Tracer{}).addStandIns(hooked)
	for symbol, descs := range m {
		for _, d := range descs {
			if d.StandIn != nil {
				got[symbol] = append(got[symbol], d.StandIn.For)
				for _, name := range slices.Concat(d.StandIn.OnlyForCalls, d.StandIn.Into) {
					if !strings.HasSuffix(name, "*") {
						assert.Contains(t, m, name, "looked up")
					}
				}
			}
		}
	}
	assert.Equal(t, map[string][]string{
		"runtime.runqput":      {newproc1Symbol},
		grpcClientStreamSymbol: {grpcInvokeSymbol},
		headers:                {grpcStreamSymbol},
		"golang.org/x/net/http2.(*Framer).endWrite": {
			"golang.org/x/net/http2.(*Framer).WriteHeaders", "golang.org/x/net/http2.(*Framer).WriteHeaders",
		},
		"net/http.(*http2Framer).endWrite":           {"net/http.(*http2Framer).WriteHeaders"},
		"net/http/internal/http2.(*Framer).endWrite": {"net/http/internal/http2.(*Framer).WriteHeaders"},
		requestWriteSymbol:                           {writeSubsetSymbol},
		"net/http.Header.sortedKeyValues":            {writeSubsetSymbol},
		"sync.(*Pool).Put":                           {writeSubsetSymbol},
	}, got)
	assert.Same(t, own, m[headers][0], "its own probe stays")
}
