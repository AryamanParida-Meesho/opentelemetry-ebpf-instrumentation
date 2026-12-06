// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package store // import "go.opentelemetry.io/obi/pkg/internal/rdns/store"

import (
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// AmbiguityWindow is how long a hostname that resolved to an IP keeps any other
// hostname from naming that IP. An IP shared by several hostnames (a load
// balancer, an ingress, a CDN edge) has no single name while two of them have
// resolved to it within the window; once only one hostname has resolved to it
// for a whole window, that hostname names it again.
//
// An hour spans the re-resolution intervals of the clients seen in practice
// (proxies every few seconds, JVM caches of 30s, clients that resolve only
// when they open a connection), so an IP stays unnamed while any of its
// hostnames is still in use. The cost of a long window is bounded: when an IP
// moves to a new single owner, it is reported by its address, never by
// another hostname, until the window passes.
const AmbiguityWindow = time.Hour

type DNSEntry struct {
	HostName string
	IPs      []string
}

// ipName is what the store knows about one IP, in constant space.
type ipName struct {
	// name is the hostname that last resolved to the IP, and seen is when.
	name string
	seen time.Time
	// ambiguousUntil is when the latest sighting of another hostname for the
	// IP stops counting. Before it, the IP has no single name.
	ambiguousUntil time.Time
}

// InMemory maps an IP address to the one hostname that resolves to it. An IP
// that several hostnames resolved to within AmbiguityWindow has no name.
// Entries are held in an LRU of the size given to NewInMemory.
type InMemory struct {
	access  sync.Mutex
	entries *simplelru.LRU[string, ipName]
	window  time.Duration
	now     func() time.Time
}

func NewInMemory(cacheSize int) (*InMemory, error) {
	cache, err := simplelru.NewLRU[string, ipName](cacheSize, nil)
	if err != nil {
		return nil, err
	}
	return &InMemory{
		entries: cache,
		window:  AmbiguityWindow,
		now:     time.Now,
	}, nil
}

// Store records that entry.HostName resolved to each of entry.IPs.
func (im *InMemory) Store(entry *DNSEntry) {
	im.access.Lock()
	defer im.access.Unlock()
	now := im.now()
	for _, ip := range entry.IPs {
		// TODO: store IPv4 also with its IPv6 representation
		im.add(ip, entry.HostName, now)
	}
}

// StorePair records that name resolved to ip.
func (im *InMemory) StorePair(ip, name string) {
	im.access.Lock()
	defer im.access.Unlock()
	im.add(ip, name, im.now())
}

// GetHostnames returns the single hostname that names ip, or nothing when the
// IP is unknown or more than one hostname resolved to it within the window.
func (im *InMemory) GetHostnames(ip string) ([]string, error) {
	im.access.Lock()
	defer im.access.Unlock()
	e, ok := im.entries.Get(ip)
	if !ok || im.now().Before(e.ambiguousUntil) {
		return nil, nil
	}
	return []string{e.name}, nil
}

// add keeps the newest hostname of ip. When it differs from the one held, the
// IP stays unnamed until the held hostname's last sighting leaves the window.
func (im *InMemory) add(ip, name string, now time.Time) {
	if name == "" {
		return
	}
	e, ok := im.entries.Peek(ip)
	if ok && !sameHost(e.name, name) {
		if until := e.seen.Add(im.window); until.After(e.ambiguousUntil) {
			e.ambiguousUntil = until
		}
	}
	e.name, e.seen = name, now
	im.entries.Add(ip, e)
}

// sameHost compares DNS names as DNS does: case-insensitively, with or without
// the trailing root dot.
func sameHost(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}
