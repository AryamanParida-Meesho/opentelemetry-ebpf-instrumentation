// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package clusterurl

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatchKey_KeepsVersionSegments(t *testing.T) {
	csf, err := NewClusterURLClassifier(DefaultConfig())
	require.NoError(t, err)

	for _, tc := range []struct{ path, want string }{
		{"/api/1.0/orders", "/api/1.0/orders"},
		{"/api/2.0/orders", "/api/2.0/orders"},
		{"/api/2.0.1/orders", "/api/2.0.1/orders"},
		{"/api/v1.3/orders", "/api/v1.3/orders"},
		{"/api/1.0/orders/8237465", "/api/1.0/orders/*"},
		{"/api/1.0/orders/8237465?page=2&size=10", "/api/1.0/orders/*"},
		{"/api/1.0/orders#top", "/api/1.0/orders"},
		// a bare number is an id, not a version
		{"/items/7", "/items/*"},
		// numbers with long decimals are values, not versions
		{"/geo/12.9716/77.5946", "/geo/*/*"},
	} {
		assert.Equal(t, tc.want, csf.MatchKey(tc.path), tc.path)
	}
}

func TestMatchKey_SameAsClusterURLWithoutVersions(t *testing.T) {
	csf, err := NewClusterURLClassifier(DefaultConfig())
	require.NoError(t, err)

	for _, path := range []string{
		"",
		"/",
		"/orders",
		"/orders/8237465",
		"/users/3f2a9c1e-77b0-4a5e-9a1c-2d1b0c8e6f10/cart",
		"/a/b/123/",
		"/health",
		"/a/b/c/d/e/f/g/h/i/j/k/l/m",
	} {
		assert.Equal(t, csf.ClusterURL(path), csf.MatchKey(path), path)
	}
}

// One request, read in two places: a Go probe's copy (decoded, cut at 100
// bytes), a kprobe's copy (as sent), or the copy a normalizing proxy forwards.
// Each pair must give one key.
func TestMatchKey_SameKeyForEveryReaderOfOneRequest(t *testing.T) {
	csf, err := NewClusterURLClassifier(DefaultConfig())
	require.NoError(t, err)

	long := "/api/1.0/catalog/garden/spring-summer-autumn-winter/spring-summer-autumn-winter/spring-summer-autumn-winter/spring-summer-autumn-winter/7"
	require.Greater(t, len(long), MatchKeyPathMaxLen)

	for _, tc := range []struct{ name, one, other string }{
		{"repeated slashes, merged by the proxy", "/api/1.0/catalog/apple//7", "/api/1.0/catalog/apple/7"},
		{"a dot segment, resolved by the proxy", "/api/1.0/catalog/apple/./7", "/api/1.0/catalog/apple/7"},
		{"a dot-dot segment, resolved by the proxy", "/api/1.0/catalog/apple/skip/../7", "/api/1.0/catalog/apple/7"},
		{"a trailing dot-dot keeps the slash", "/api/1.0/catalog/apple/7/..", "/api/1.0/catalog/apple/"},
		{"a backslash", `/api/1.0/catalog\apple/7`, "/api/1.0/catalog/apple/7"},
		{"an encoded slash, decoded by Go", "/api/1.0/catalog/apple/a%2Fb/7", "/api/1.0/catalog/apple/a/b/7"},
		{"an encoded space, decoded by Go", "/api/1.0/catalog/apple/a%20b/7", "/api/1.0/catalog/apple/a b/7"},
		{"encoded UTF-8, decoded by Go", "/api/1.0/catalog/apple/caf%C3%A9/7", "/api/1.0/catalog/apple/café/7"},
		{"lower-case escapes", "/api/1.0/catalog/apple/caf%c3%a9/7", "/api/1.0/catalog/apple/café/7"},
		{"an encoded question mark", "/api/1.0/catalog/apple%3Fx/7?page=2", "/api/1.0/catalog/apple?x/7"},
		{"a path longer than Go captures", long, long[:MatchKeyPathMaxLen]},
		{"a long encoded path", strings.Replace(long, "garden", "gar%64en", 1), long[:MatchKeyPathMaxLen]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, csf.MatchKey(tc.other), csf.MatchKey(tc.one))
		})
	}
}

func TestCanonicalPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"/", "/"},
		{"//", "/"},
		{"/..", "/"},
		{"/a/b/", "/a/b/"},
		{"/a//b//", "/a/b/"},
		{"/a/./b/.", "/a/b/"},
		{"/.well-known/openid-configuration", "/.well-known/openid-configuration"},
		{"/a/100%zz/b", "/a/100%zz/b"}, // a broken escape stays as sent
		{"/a/b?x=1#top", "/a/b"},
		{"*", "*"},
	} {
		assert.Equal(t, tc.want, CanonicalPath(tc.in), tc.in)
	}
}

func TestMatchKey_SameKeyOnEveryCall(t *testing.T) {
	csf, err := NewClusterURLClassifier(DefaultConfig())
	require.NoError(t, err)

	// the word cache must not change the answer between calls
	first := csf.MatchKey("/api/1.0/catalog/summer-collection/42")
	for range 3 {
		assert.Equal(t, first, csf.MatchKey("/api/1.0/catalog/summer-collection/42"))
	}
}
