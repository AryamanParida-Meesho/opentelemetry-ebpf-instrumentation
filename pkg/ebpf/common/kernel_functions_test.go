// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReadKernelFunctions(t *testing.T) {
	const symbols = `ffffffff81000000 T _stext
ffffffff81a00010 T tcp_recvmsg
ffffffff81a00020 t tcp_sendmsg_locked
ffffffff81b00000 D tcp_sendmsg
ffffffffc0000000 T tcp_sendmsg	[some_module]
ffffffff81a00030 T tcp_sendmsg
`
	assert.Equal(t, map[string]uint64{
		"tcp_recvmsg": 0xffffffff81a00010,
		"tcp_sendmsg": 0xffffffff81a00030,
	}, readKernelFunctions(strings.NewReader(symbols), "tcp_recvmsg", "tcp_sendmsg", "absent"))
}

// Without the capability to see them, the kernel shows every address as 0.
func TestReadKernelFunctionsHidden(t *testing.T) {
	const symbols = "0000000000000000 T tcp_recvmsg\n0000000000000000 T tcp_sendmsg\n"
	assert.Empty(t, readKernelFunctions(strings.NewReader(symbols), "tcp_recvmsg", "tcp_sendmsg"))
}
