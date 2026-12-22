// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import "golang.org/x/sys/unix"

// linuxMinorDeviceBits is MINORBITS of include/linux/kdev_t.h
const linuxMinorDeviceBits = 20

// KernelDeviceNumber turns a device number of stat(2) into the kernel's own dev_t, which
// is what the BPF programs read from a super_block.
func KernelDeviceNumber(dev uint64) uint64 {
	return uint64(unix.Major(dev))<<linuxMinorDeviceBits | uint64(unix.Minor(dev))
}
