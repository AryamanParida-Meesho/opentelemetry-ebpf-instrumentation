// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFindEmulatedStartOffset(t *testing.T) {
	// cmp rsp, [r14+0x10]; jbe +0x2a; push rbp
	small := []byte{0x49, 0x3b, 0x66, 0x10, 0x76, 0x2a, 0x55}
	assert.Equal(t, uint64(0x1004), FindEmulatedStartOffset(0x1000, small))

	// lea r12, [rsp-0xa0]; cmp r12, [r14+0x10]; jbe rel32; push rbp
	large := []byte{0x4c, 0x8d, 0xa4, 0x24, 0x60, 0xff, 0xff, 0xff, 0x4d, 0x3b, 0x66, 0x10, 0x0f, 0x86, 0x10, 0x00, 0x00, 0x00, 0x55}
	assert.Equal(t, uint64(0x200c), FindEmulatedStartOffset(0x2000, large))

	// endbr64 before the stack check
	endbr := append([]byte{0xf3, 0x0f, 0x1e, 0xfa}, small...)
	assert.Equal(t, uint64(0x3008), FindEmulatedStartOffset(0x3000, endbr))

	// push rbp first (no stack check): keep the entry
	assert.Equal(t, uint64(0), FindEmulatedStartOffset(0x4000, []byte{0x55, 0x48, 0x89, 0xe5}))

	// mov rax, rbx before the jump writes an argument register: keep the entry
	assert.Equal(t, uint64(0), FindEmulatedStartOffset(0x5000, []byte{0x48, 0x89, 0xd8, 0x76, 0x2a}))

	// a jump as the first instruction is not a stack check
	assert.Equal(t, uint64(0), FindEmulatedStartOffset(0x6000, []byte{0x76, 0x2a, 0x55}))
}
