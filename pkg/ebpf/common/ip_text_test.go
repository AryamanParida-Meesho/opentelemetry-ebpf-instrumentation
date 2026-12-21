// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

// netIPText is the text reqHostInfo gave each address before ipText.
func netIPText(addr [net.IPv6len]byte) string {
	ip := make(net.IP, net.IPv6len)
	copy(ip, addr[:])
	if ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func TestIPTextMatchesNetIP(t *testing.T) {
	addrs := [][net.IPv6len]byte{
		{},
		{10: 0xff, 11: 0xff},
		{10: 0xff, 11: 0xff, 12: 192, 13: 168, 14: 0, 15: 1},
		{10: 0xff, 11: 0xff, 12: 10, 13: 0, 14: 0, 15: 1},
		{0: 0x20, 1: 0x01, 2: 0x0d, 3: 0xb8, 15: 1},
		{15: 1},
		{0: 0xfe, 1: 0x80, 8: 1, 9: 2, 10: 3, 11: 4, 12: 5, 13: 6, 14: 7, 15: 8},
	}
	// many more addresses than slots, so slots are shared and replaced
	for i := 0; i < 3*ipTextSlots; i++ {
		addrs = append(addrs, [net.IPv6len]byte{10: 0xff, 11: 0xff, 12: 10, 13: byte(i >> 16), 14: byte(i >> 8), 15: byte(i)})
	}
	for round := 0; round < 3; round++ {
		for _, a := range addrs {
			assert.Equal(t, netIPText(a), ipText(&a), "address %v, round %d", a, round)
		}
	}
}

func TestReqHostInfoUsesBothAddresses(t *testing.T) {
	var info BPFConnInfo
	info.S_addr = [net.IPv6len]byte{10: 0xff, 11: 0xff, 12: 192, 13: 168, 14: 0, 15: 1}
	info.D_addr = [net.IPv6len]byte{10: 0xff, 11: 0xff, 12: 8, 13: 8, 14: 8, 15: 8}
	src, dst := info.reqHostInfo()
	assert.Equal(t, "192.168.0.1", src)
	assert.Equal(t, "8.8.8.8", dst)

	info.D_addr = [net.IPv6len]byte{}
	src, dst = info.reqHostInfo()
	assert.Equal(t, "192.168.0.1", src)
	assert.Empty(t, dst)
}

func BenchmarkReqHostInfo(b *testing.B) {
	var info BPFConnInfo
	info.S_addr = [net.IPv6len]byte{10: 0xff, 11: 0xff, 12: 192, 13: 168, 14: 0, 15: 1}
	info.D_addr = [net.IPv6len]byte{10: 0xff, 11: 0xff, 12: 10, 13: 20, 14: 30, 15: 40}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = info.reqHostInfo()
	}
}
