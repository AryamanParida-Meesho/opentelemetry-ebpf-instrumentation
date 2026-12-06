// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sharedIP = "192.0.2.18"

// clock is a manual time source for the store.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newStore(t *testing.T, size int) (*InMemory, *clock) {
	t.Helper()
	im, err := NewInMemory(size)
	require.NoError(t, err)
	c := &clock{t: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
	im.now = c.now
	return im, c
}

func names(t *testing.T, im *InMemory, ip string) []string {
	t.Helper()
	n, err := im.GetHostnames(ip)
	require.NoError(t, err)
	return n
}

func TestSingleHostnameNamesIP(t *testing.T) {
	im, c := newStore(t, 10)
	im.StorePair(sharedIP, "storefront-web.stg.example.int")
	assert.Equal(t, []string{"storefront-web.stg.example.int"}, names(t, im, sharedIP))

	// the same name resolving again, in any DNS spelling, keeps it the only one
	c.advance(time.Minute)
	im.StorePair(sharedIP, "Storefront-Web.STG.Example.int.")
	assert.Equal(t, []string{"Storefront-Web.STG.Example.int."}, names(t, im, sharedIP))

	// a single name stays, however long ago it resolved
	c.advance(10 * AmbiguityWindow)
	assert.Len(t, names(t, im, sharedIP), 1)
}

func TestTwoHostnamesWithinWindowLeaveIPUnnamed(t *testing.T) {
	im, c := newStore(t, 10)
	im.StorePair(sharedIP, "storefront-web.stg.example.int")
	c.advance(5 * time.Second)
	im.StorePair(sharedIP, "search.stg.example.int")
	assert.Empty(t, names(t, im, sharedIP))

	// either name resolving again keeps the IP unnamed
	c.advance(5 * time.Second)
	im.StorePair(sharedIP, "storefront-web.stg.example.int")
	assert.Empty(t, names(t, im, sharedIP))

	// a third name too: what is held is constant, whatever the count
	c.advance(5 * time.Second)
	im.StorePair(sharedIP, "recs.stg.example.int")
	assert.Empty(t, names(t, im, sharedIP))
}

func TestOtherHostnameAgesOutOfWindow(t *testing.T) {
	im, c := newStore(t, 10)
	im.StorePair(sharedIP, "search.stg.example.int")
	c.advance(time.Minute)
	im.StorePair(sharedIP, "storefront-web.stg.example.int")

	// search was last seen at 0: storefront-web alone names the IP
	// only once a whole window has passed since then
	c.advance(AmbiguityWindow - time.Minute - time.Second)
	im.StorePair(sharedIP, "storefront-web.stg.example.int")
	assert.Empty(t, names(t, im, sharedIP))

	c.advance(2 * time.Second)
	assert.Equal(t, []string{"storefront-web.stg.example.int"}, names(t, im, sharedIP))

	// a hostname that last resolved longer than a window ago leaves no doubt
	c.advance(AmbiguityWindow + time.Second)
	im.StorePair(sharedIP, "wallet.stg.example.int")
	assert.Equal(t, []string{"wallet.stg.example.int"}, names(t, im, sharedIP))
}

func TestStoreNamesEachIPOfAnAnswer(t *testing.T) {
	im, c := newStore(t, 10)
	im.Store(&DNSEntry{HostName: "api.example.com", IPs: []string{"10.0.0.1", "10.0.0.2"}})
	assert.Equal(t, []string{"api.example.com"}, names(t, im, "10.0.0.1"))
	assert.Equal(t, []string{"api.example.com"}, names(t, im, "10.0.0.2"))

	c.advance(time.Second)
	im.Store(&DNSEntry{HostName: "cdn.example.com", IPs: []string{"10.0.0.2"}})
	assert.Equal(t, []string{"api.example.com"}, names(t, im, "10.0.0.1"))
	assert.Empty(t, names(t, im, "10.0.0.2"))
}

func TestEmptyHostnameIsIgnored(t *testing.T) {
	im, _ := newStore(t, 10)
	im.StorePair("10.0.0.1", "")
	assert.Empty(t, names(t, im, "10.0.0.1"))
	im.StorePair("10.0.0.1", "redis.example.internal")
	im.StorePair("10.0.0.1", "")
	assert.Equal(t, []string{"redis.example.internal"}, names(t, im, "10.0.0.1"))
}

func TestCapacityIsTheGivenSize(t *testing.T) {
	im, _ := newStore(t, 2)
	im.StorePair("10.0.0.1", "a.example")
	im.StorePair("10.0.0.2", "b.example")
	im.StorePair("10.0.0.3", "c.example")
	assert.Equal(t, 2, im.entries.Len())
	assert.Empty(t, names(t, im, "10.0.0.1"))
	assert.Equal(t, []string{"c.example"}, names(t, im, "10.0.0.3"))
}
