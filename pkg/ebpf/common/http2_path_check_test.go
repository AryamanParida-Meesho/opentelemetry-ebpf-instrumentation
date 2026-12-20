// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"math/rand/v2"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// the byte checks accept exactly what these expressions accept
var (
	validPathRE        = regexp.MustCompile(`^/[A-Za-z0-9\-/._~]*$`)
	validContentTypeRE = regexp.MustCompile(`^[A-Za-z\-/\+]+$`)
	grpcMethodPathRE   = regexp.MustCompile(`^/[A-Za-z_][\w.]*/[A-Za-z_]\w*$`)
)

func TestHTTP2FieldChecksMatchTheirExpressions(t *testing.T) {
	fixed := []string{
		"", "/", "//", "/a", "/a/b", "/a?b", "/a b", "a/b", "/ä", "/a\n", "/a~._-/",
		"application/grpc", "application/grpc+proto", "text/html; charset=utf-8", "-", "+", "a1",
		"/pkg.Svc/Method", "/Svc/M", "/_s/_m", "/1s/m", "/s/1m", "/s/m/x", "/s./m", "/.s/m", "/s/m.", "/s//m",
		"/s/", "//m", "/pkg.Svc/Method?x", "/ab", "/a/b_9", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	}
	// random strings over an alphabet that hits every class boundary, including non-ASCII
	alphabet := []string{"/", "a", "Z", "0", "9", "_", ".", "-", "~", "+", "?", " ", ";", "=", "\n", "\x00", "\x7f", "ä", "é"}
	r := rand.New(rand.NewPCG(1, 2))
	for range 200_000 {
		n := r.IntN(9)
		s := ""
		for range n {
			s += alphabet[r.IntN(len(alphabet))]
		}
		if r.IntN(2) == 0 {
			s = "/" + s
		}
		fixed = append(fixed, s)
	}
	for _, s := range fixed {
		require.Equal(t, validPathRE.MatchString(s), validPath(s), "validPath %q", s)
		require.Equal(t, validContentTypeRE.MatchString(s), validContentType(s), "validContentType %q", s)
		require.Equal(t, grpcMethodPathRE.MatchString(s), grpcMethodPath(s), "grpcMethodPath %q", s)
	}
}
