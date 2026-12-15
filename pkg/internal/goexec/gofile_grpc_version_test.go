// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLeadingGRPCVersion(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		// Go stores literals back to back: the next one follows unseparated.
		{"1.83.2Server created", "v1.83.2"},
		{"1.71.0", "v1.71.0"},
		{"1.84.0-devServer created", "v1.84.0-dev"},
		{"1.9.10x", "v1.9.10"},
		{"issues/434", ""},
		{"1.83", ""},
		{"1.83.", ""},
		{"1..2", ""},
		// run on into a literal that starts with digits: rejected, not cut
		{"1.83.234", ""},
		{"12.1.0", ""},
		{"1.1234.0", ""},
	} {
		assert.Equal(t, tc.want, leadingGRPCVersion([]byte(tc.in)), tc.in)
	}
}

func TestGRPCVersionIn(t *testing.T) {
	for _, tc := range []struct {
		name, data, want string
	}{
		{"packed literals", "estedCountSubConn(id:%d)grpc-go/1.83.2Server createdprocessing", "v1.83.2"},
		{"the repo URL is no version", "https://github.com/grpc/grpc-go/issues/434Balancer", ""},
		{"URL and user agent", "github.com/grpc/grpc-go/issues/434 x grpc-go/1.79.3Server", "v1.79.3"},
		{"same version twice", "grpc-go/1.79.3a grpc-go/1.79.3b", "v1.79.3"},
		{"two versions name none", "grpc-go/1.79.3a grpc-go/1.71.0b", ""},
		{"no user agent", "nothing here", ""},
		{"prefix at the very end", "abc grpc-go/", ""},
		{"version at the very end", "abc grpc-go/1.83.2", "v1.83.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, grpcVersionIn(strings.NewReader(tc.data), rodataScanChunk))
		})
	}
}

// A match must be read whole wherever the chunk edges fall.
func TestGRPCVersionInAcrossChunks(t *testing.T) {
	data := strings.Repeat("x", 100) + "grpc-go/1.83.2Server created" + strings.Repeat("y", 100)
	for chunk := 1; chunk <= len(data)+1; chunk++ {
		assert.Equal(t, "v1.83.2", grpcVersionIn(strings.NewReader(data), chunk), "chunk %d", chunk)
	}
	two := "grpc-go/1.83.2a" + strings.Repeat("z", 70) + "grpc-go/1.83.1b"
	for chunk := 1; chunk <= len(two)+1; chunk++ {
		assert.Empty(t, grpcVersionIn(strings.NewReader(two), chunk), "chunk %d", chunk)
	}
}

func TestGRPCVersionInReadError(t *testing.T) {
	r := &failingReader{data: []byte("grpc-go/1.83.2Server" + strings.Repeat("x", 64))}
	assert.Empty(t, grpcVersionIn(r, 8))
}

type failingReader struct{ data []byte }

func (f *failingReader) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, os.ErrClosed
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

// A binary that names no dependency (Bazel's rules_go embeds no module list;
// a GOPATH build, used here, names none either) gets its grpc-go version from
// the user agent; one with a module list keeps the module's version.
func TestFindLibraryVersionsWithoutModuleList(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	require.NoError(t, os.WriteFile(src, []byte(`package main

import "os"

// grpc-go builds its user agent the same way: "grpc-go/" + Version.
const userAgent = "grpc-go/" + "1.83.2"

func main() { os.Stdout.WriteString(userAgent) }
`), 0o600))

	noModules, err := compileELFWithEnv(src, []string{"GO111MODULE=off", "GOPATH=" + dir, "GOFLAGS="})
	require.NoError(t, err)
	_, modules, err := getGoDetails(noModules)
	require.NoError(t, err)
	require.Empty(t, parseModules(modules).versions, "the test binary must name no dependency")

	versions, err := findLibraryVersions(noModules)
	require.NoError(t, err)
	assert.Equal(t, "v1.83.2", versions.versions[grpcModulePath])
	assert.NotEmpty(t, versions.versions["go"])

	// smallGRPCElf has a module list: its grpc-go version comes from there.
	_, list, err := getGoDetails(smallGRPCElf)
	require.NoError(t, err)
	require.Contains(t, list, grpcModulePath)
	withModules, err := findLibraryVersions(smallGRPCElf)
	require.NoError(t, err)
	got := withModules.versions[grpcModulePath]
	require.NotEmpty(t, got)
	assert.Contains(t, list, grpcModulePath+"\t"+got)
}
