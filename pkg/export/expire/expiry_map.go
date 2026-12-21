// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package expire // import "go.opentelemetry.io/obi/pkg/export/expire"

import (
	"strconv"
	"sync"
	"time"
)

type Clock func() time.Time

// ExpiryMap stores elements in a synchronized map, and removes them if they haven't been
// accessed/updated for a given time period
// TODO: optimize to minimize memory generation
type ExpiryMap[T any] struct {
	clock   Clock
	mt      sync.RWMutex
	ttl     time.Duration
	entries map[string]*entry[T]
}

type entry[T any] struct {
	lastAccess  time.Time
	labelValues []string
	val         T
}

// NewExpiryMap creates an expiry map given a Clock implementation and a TTL.
// Its labeled instances are dropped if they haven't been updated during the
// last timeout period
func NewExpiryMap[T any](clock Clock, ttl time.Duration) *ExpiryMap[T] {
	em := &ExpiryMap[T]{
		ttl:     ttl,
		entries: map[string]*entry[T]{},
		clock:   clock,
	}
	return em
}

// GetOrCreate returns the stored object for the given slice of label
// values. If that combination of
// label values is accessed for the first time, a new instance is created.
// If not, a cached copy is returned and the "last access" cache time is updated.
func (ex *ExpiryMap[T]) GetOrCreate(lbls []string, instancer func() T) T {
	now := ex.clock()

	h := LabelsKey(lbls)
	ex.mt.RLock()
	e, ok := ex.entries[h]
	ex.mt.RUnlock()
	if ok {
		ex.mt.Lock()
		e.lastAccess = now
		ex.mt.Unlock()
		return e.val
	}
	ex.mt.Lock()
	instance := instancer()
	ex.entries[h] = &entry[T]{
		labelValues: lbls,
		lastAccess:  now,
		val:         instance,
	}
	ex.mt.Unlock()
	return instance
}

// GetOrCreateKey is GetOrCreate for a key already encoded with AppendLabelsKey.
// Finding an existing entry allocates nothing; the key is copied only when a new
// entry is stored. Keys built label by label equal LabelsKey of the same labels,
// so both methods (and Delete) see the same entries.
func (ex *ExpiryMap[T]) GetOrCreateKey(key []byte, instancer func() T) T {
	now := ex.clock()

	ex.mt.RLock()
	e, ok := ex.entries[string(key)]
	ex.mt.RUnlock()
	if ok {
		ex.mt.Lock()
		e.lastAccess = now
		ex.mt.Unlock()
		return e.val
	}
	ex.mt.Lock()
	instance := instancer()
	ex.entries[string(key)] = &entry[T]{
		lastAccess: now,
		val:        instance,
	}
	ex.mt.Unlock()
	return instance
}

// GetKey returns the entry stored for a key encoded as GetOrCreateKey takes it,
// updating its last access time as GetOrCreateKey does for an entry it finds.
// It stores nothing and allocates nothing.
func (ex *ExpiryMap[T]) GetKey(key []byte) (T, bool) {
	ex.mt.RLock()
	e, ok := ex.entries[string(key)]
	ex.mt.RUnlock()
	if !ok {
		var zero T
		return zero, false
	}
	now := ex.clock()
	ex.mt.Lock()
	e.lastAccess = now
	ex.mt.Unlock()
	return e.val, true
}

// Delete removes and returns the entry for the label values.
func (ex *ExpiryMap[T]) Delete(lbls []string) (T, bool) {
	ex.mt.Lock()
	defer ex.mt.Unlock()

	key := LabelsKey(lbls)
	entry, ok := ex.entries[key]
	if !ok {
		var zero T
		return zero, false
	}
	delete(ex.entries, key)
	return entry.val, true
}

// DeleteExpired entries and return their label set
func (ex *ExpiryMap[T]) DeleteExpired() []T {
	// If TTL is 0, disable expiration completely
	if ex.ttl == 0 {
		return nil
	}

	var delKeys []string
	var delEntries []T
	ex.mt.RLock()
	now := ex.clock()
	for k, e := range ex.entries {
		if now.Sub(e.lastAccess) > ex.ttl {
			delKeys = append(delKeys, k)
			delEntries = append(delEntries, e.val)
		}
	}
	ex.mt.RUnlock()
	ex.mt.Lock()
	for _, k := range delKeys {
		delete(ex.entries, k)
	}
	ex.mt.Unlock()
	return delEntries
}

// DeleteAll cleans the map and returns a slice with its deleted elements
func (ex *ExpiryMap[T]) DeleteAll() []T {
	ex.mt.Lock()
	defer ex.mt.Unlock()
	entries := make([]T, 0, len(ex.entries))
	for k, e := range ex.entries {
		entries = append(entries, e.val)
		delete(ex.entries, k)
	}
	return entries
}

// All returns an array with all the stored entries. It might contain expired entries
// if DeleteExpired is not invoked before it.
// TODO: use https://tip.golang.org/wiki/RangefuncExperiment when available
func (ex *ExpiryMap[T]) All() []T {
	ex.mt.RLock()
	items := make([]T, 0, len(ex.entries))
	for _, e := range ex.entries {
		items = append(items, e.val)
	}
	ex.mt.RUnlock()
	return items
}

// LabelsKey encodes label values without ambiguity between values.
func LabelsKey(labels []string) string {
	size := 0
	for _, label := range labels {
		size += len(label) + 2
		for length := len(label); length >= 10; length /= 10 {
			size++
		}
	}
	key := make([]byte, 0, size)
	for _, label := range labels {
		key = AppendLabelsKey(key, label)
	}
	return string(key)
}

// AppendLabelsKey appends one label value to dst in LabelsKey's encoding, so a
// key can be built in a reused buffer without collecting the labels first.
func AppendLabelsKey(dst []byte, label string) []byte {
	dst = strconv.AppendInt(dst, int64(len(label)), 10)
	dst = append(dst, ':')
	return append(dst, label...)
}
