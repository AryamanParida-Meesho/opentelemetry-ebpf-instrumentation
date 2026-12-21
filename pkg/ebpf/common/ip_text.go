// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"net"
	"sync/atomic"
)

// ipTextSlots is the number of addresses ipText remembers the text of: the
// events of a node name the same peers over and over, so a small table serves
// nearly every event.
const ipTextSlots = 1024

type ipTextEntry struct {
	addr [net.IPv6len]byte
	text string
}

// ipTexts is a set-size table of remembered address texts. An entry never
// changes once stored: a slot is replaced whole, so readers on any goroutine
// see either the old entry or the new one.
var ipTexts [ipTextSlots]atomic.Pointer[ipTextEntry]

// ipText returns the text of a 16-byte address as net.IP formats it, and ""
// for the unspecified address.
func ipText(addr *[net.IPv6len]byte) string {
	slot := &ipTexts[ipTextSlot(addr)]
	if e := slot.Load(); e != nil && e.addr == *addr {
		return e.text
	}
	text := formatIPText(addr)
	slot.Store(&ipTextEntry{addr: *addr, text: text})
	return text
}

func formatIPText(addr *[net.IPv6len]byte) string {
	ip := net.IP(addr[:])
	if ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// ipTextSlot is an FNV-1a hash of the address, folded to the table size.
func ipTextSlot(addr *[net.IPv6len]byte) uint32 {
	h := uint32(2166136261)
	for _, b := range addr {
		h ^= uint32(b)
		h *= 16777619
	}
	return h & (ipTextSlots - 1)
}
