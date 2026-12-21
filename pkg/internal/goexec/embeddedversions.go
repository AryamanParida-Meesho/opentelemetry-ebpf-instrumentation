// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"bytes"
	"debug/elf"
	"errors"
	"io"
	"regexp"
)

const grpcModule = "google.golang.org/grpc"

var (
	// grpc-go names itself in the user-agent it sends as "grpc-go/" + grpc.Version, a
	// constant the compiler folds into one string in every binary that links grpc-go.
	grpcUserAgentPrefix  = []byte("grpc-go/")
	grpcUserAgentVersion = regexp.MustCompile(`^grpc-go/([0-9]+\.[0-9]+\.[0-9]+)`)
)

const (
	embeddedTextChunk = 1 << 20
	embeddedTextTail  = 64 // longer than any "grpc-go/<version>" text
)

// embeddedGRPCVersion returns the grpc-go version an executable carries in its
// user-agent text, with a "v" prefix as module lists write it. It returns "" when
// the text is absent or names more than one version.
func embeddedGRPCVersion(ef *elf.File) string {
	sec := ef.Section(".rodata")
	if sec == nil || sec.Type == elf.SHT_NOBITS {
		return ""
	}
	return grpcVersionInText(sec.Open(), embeddedTextChunk)
}

// grpcVersionInText reads r in chunks of the given size and returns the one grpc-go
// version its user-agent texts name, or "".
func grpcVersionInText(r io.Reader, chunk int) string {
	versions := map[string]struct{}{}
	buf := make([]byte, chunk+embeddedTextTail)
	carried := 0
	for {
		n, err := io.ReadFull(r, buf[carried:])
		data := buf[:carried+n]
		last := err != nil
		// a text that starts in the tail is read whole in the next round
		limit := len(data)
		if !last {
			limit -= embeddedTextTail
		}
		for i := 0; i < limit; {
			j := bytes.Index(data[i:], grpcUserAgentPrefix)
			if j < 0 || i+j >= limit {
				break
			}
			at := i + j
			if m := grpcUserAgentVersion.FindSubmatch(data[at:min(len(data), at+embeddedTextTail)]); m != nil {
				versions[string(m[1])] = struct{}{}
			}
			i = at + 1
		}
		if last {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return ""
			}
			break
		}
		carried = copy(buf, data[limit:])
	}
	if len(versions) != 1 {
		return ""
	}
	for v := range versions {
		return "v" + v
	}
	return ""
}
