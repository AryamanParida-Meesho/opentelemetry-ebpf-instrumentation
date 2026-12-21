// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Meesho fork: the match key of an api_dependency call.
//
// A caller's call (dst_key) and the callee's entry (entry_key) get the same
// key for the same request, whatever API names the two ends give it: one end
// may name it from a route list, the other from the path heuristic. The key
// depends only on the request and on fixed settings, never on a Beyla's route
// configuration, so a flow-builder can match (server_address, dst_key) to
// (entry_host, entry_key) and show the API name the callee gave.

package otel

import (
	"log/slog"
	"strings"
	"sync"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/internal/transform/route/clusterurl"
)

// grpcFullMethod matches a gRPC method path in either form a span carries:
// "/pkg.Service/Method" or "pkg.Service/Method". An HTTP/2 stream read as
// plain HTTP carries the same path as a gRPC span of the same call.
// grpcFullMethod returns the gRPC full method a path names, package.Service/Method
// with or without the leading slash, as the expression
// ^/?([A-Za-z_][\w.]*\.[A-Za-z_]\w*/[A-Za-z_]\w*)$ captures it, without running one.
// The service holds letters, digits, '_' and '.', starts with a letter or '_'
// and has a dot followed by a letter or '_'; the method is a letter or '_'
// followed by letters, digits or '_'.
func grpcFullMethod(path string) (string, bool) {
	s := strings.TrimPrefix(path, "/")
	slash := strings.IndexByte(s, '/')
	if slash < 0 {
		return "", false
	}
	service, method := s[:slash], s[slash+1:]
	if !isIdentStart(service) || !isIdentStart(method) {
		return "", false
	}
	for i := 1; i < len(method); i++ {
		if !isWordByte(method[i]) {
			return "", false
		}
	}
	for i := 1; i < len(service); i++ {
		if c := service[i]; c != '.' && !isWordByte(c) {
			return "", false
		}
	}
	dot := strings.LastIndexByte(service, '.')
	if dot < 1 || !isIdentStart(service[dot+1:]) {
		return "", false
	}
	return s, true
}

// isIdentStart says whether s starts with a letter or '_'.
func isIdentStart(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	return c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// isWordByte says whether c is in \w: a letter, a digit or '_'.
func isWordByte(c byte) bool {
	return c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
}

// apiDepKeyShape is the path classifier for keys, with the default settings
// on every Beyla. A nil classifier makes keys fall back to span names.
var apiDepKeyShape = sync.OnceValue(func() *clusterurl.ClusterURLClassifier {
	c, err := clusterurl.NewClusterURLClassifier(clusterurl.DefaultConfig())
	if err != nil {
		slog.Warn("api_dependency: match keys use span names", "error", err)
		return nil
	}
	return c
})

// apiDepKey returns the match key of a call or entry span:
//   - gRPC, in either form: the full method, pkg.Service/Method;
//   - HTTP: the method and the path's shape, ids as * and version segments
//     (1.0, v2) kept; a method outside the standard set becomes HTTP, as in
//     span names;
//   - anything else: the span name, which both ends already share.
func apiDepKey(span *request.Span) string {
	grpc := span.Type == request.EventTypeGRPC || span.Type == request.EventTypeGRPCClient
	if grpc || span.IsHTTPSpan() {
		if m, ok := grpcFullMethod(span.Path); ok {
			return m
		}
	}
	if !span.IsHTTPSpan() || span.Path == "" {
		return span.TraceName()
	}
	shape := apiDepKeyShape()
	if shape == nil {
		return span.TraceName()
	}
	method := span.Method
	if !request.IsKnownHTTPMethod(method) {
		method = "HTTP"
	}
	return method + " " + shape.MatchKey(span.Path)
}

// apiDepHost is the form of a host that both ends of a request agree on, for
// server_address and entry_host: host names are case-insensitive, and
// "name." (fully qualified) names the same host as "name".
func apiDepHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
