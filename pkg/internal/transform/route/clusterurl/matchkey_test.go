// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package clusterurl

import (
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
		"/a//b/123",
		"/health",
		"/a/b/c/d/e/f/g/h/i/j/k/l/m",
	} {
		assert.Equal(t, csf.ClusterURL(path), csf.MatchKey(path), path)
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
