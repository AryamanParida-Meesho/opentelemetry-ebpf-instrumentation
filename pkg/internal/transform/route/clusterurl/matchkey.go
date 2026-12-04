// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package clusterurl // import "go.opentelemetry.io/obi/pkg/internal/transform/route/clusterurl"

import (
	"net/url"
	pathpkg "path"
	"regexp"
	"strings"
)

// versionSegment matches a path segment that names an API version: v2, v1.3,
// 1.0, 2.0.1. A bare number such as 7 is not one, because in a path it is far
// more often an id.
var versionSegment = regexp.MustCompile(`^(?:[vV]\d{1,2}(?:\.\d{1,2}){0,2}|\d{1,2}(?:\.\d{1,2}){1,2})$`)

// MatchKeyPathMaxLen is how many bytes of a path the Go probes capture
// (k_path_max_len in bpf/common/common.h). Keys use at most this many bytes of
// the decoded path, so a Go end and a kprobe end of one long request agree.
const MatchKeyPathMaxLen = 100

// MatchKey returns the shape of a request path, for matching the two ends of
// one request: the client's copy and the server's copy of the same path give
// the same key, whichever probe read each copy and whether or not a proxy
// normalized the path between them (see CanonicalPath). The shape is
// ClusterURL's, except that version segments stay as they are, so
// /api/1.0/orders and /api/2.0/orders keep different keys.
func (csf *ClusterURLClassifier) MatchKey(path string) string {
	path = CanonicalPath(path)
	shape := csf.ClusterURL(path)
	replaced := string(csf.cfg.ReplaceWith)
	if !strings.Contains(shape, replaced) {
		return shape
	}
	// ClusterURL keeps every separator and turns each segment either into
	// itself or into one ReplaceWith character, so segment i of the shape is
	// segment i of the path.
	sep := string(csf.cfg.Separator)
	in := strings.Split(path, sep)
	out := strings.Split(shape, sep)
	kept := false
	for i := range out {
		if i < len(in) && out[i] == replaced && versionSegment.MatchString(in[i]) {
			out[i] = in[i]
			kept = true
		}
	}
	if !kept {
		return shape
	}
	return strings.Join(out, sep)
}

// CanonicalPath returns the one form of a request path that every reader of
// the request agrees on. Go probes read URL.Path, which is decoded and cut at
// MatchKeyPathMaxLen bytes; kprobes read the request line as sent; a proxy
// that normalizes paths (RFC 3986, merged slashes) forwards a cleaned path.
// So:
//   - the query string and fragment are dropped, before and after decoding,
//     because an encoded "?" is part of the path in the raw form and a
//     literal "?" in Go's decoded form;
//   - percent-escapes are decoded (a path with a broken escape stays as it is);
//   - at most MatchKeyPathMaxLen bytes are kept;
//   - a backslash counts as a slash, repeated slashes count as one, and "."
//     and ".." segments are resolved; a trailing slash stays, as RFC 3986
//     keeps it ("/a/b/.." is "/a/").
func CanonicalPath(p string) string {
	p = cutQuery(p)
	if strings.IndexByte(p, '%') >= 0 {
		if d, err := url.PathUnescape(p); err == nil {
			p = cutQuery(d)
		}
	}
	if len(p) > MatchKeyPathMaxLen {
		p = p[:MatchKeyPathMaxLen]
	}
	p = strings.ReplaceAll(p, `\`, "/")
	if !strings.HasPrefix(p, "/") || !(strings.Contains(p, "//") || strings.Contains(p, "/.")) {
		return p
	}
	trailing := strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")
	p = pathpkg.Clean(p)
	if trailing && p != "/" {
		p += "/"
	}
	return p
}

func cutQuery(p string) string {
	if i := strings.IndexAny(p, "?&#"); i >= 0 {
		return p[:i]
	}
	return p
}
