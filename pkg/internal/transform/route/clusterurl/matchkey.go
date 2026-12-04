// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package clusterurl // import "go.opentelemetry.io/obi/pkg/internal/transform/route/clusterurl"

import (
	"regexp"
	"strings"
)

// versionSegment matches a path segment that names an API version: v2, v1.3,
// 1.0, 2.0.1. A bare number such as 7 is not one, because in a path it is far
// more often an id.
var versionSegment = regexp.MustCompile(`^(?:[vV]\d{1,2}(?:\.\d{1,2}){0,2}|\d{1,2}(?:\.\d{1,2}){1,2})$`)

// MatchKey returns the shape of a request path, for matching the two ends of
// one request: the client's copy and the server's copy of the same path give
// the same key. It is ClusterURL, except that version segments stay as they
// are, so /api/1.0/orders and /api/2.0/orders keep different keys. The query
// string and fragment are dropped.
func (csf *ClusterURLClassifier) MatchKey(path string) string {
	if i := strings.IndexAny(path, "?&#"); i >= 0 {
		path = path[:i]
	}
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
