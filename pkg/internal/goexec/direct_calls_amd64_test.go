// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	codeBase = uint64(0x1000)
	runqput  = uint64(0x9000)
)

// callTo appends a CALL rel32 at the end of code, aimed at the function at file offset target.
func callTo(code []byte, target uint64) []byte {
	next := codeBase + uint64(len(code)) + 5
	return binary.LittleEndian.AppendUint32(append(code, 0xe8), uint32(int32(int64(target)-int64(next))))
}

func TestFindDirectCalls(t *testing.T) {
	code := callTo([]byte{0x90}, runqput)                                  // 0x1001
	code = append(code, 0x48, 0xb8, 0xe8, 0x01, 0x02, 0x03, 0x04, 0, 0, 0) // MOV RAX, imm64 holding an 0xe8 byte
	code = callTo(code, runqput+16)                                        // another function
	second := codeBase + uint64(len(code))
	code = append(callTo(code, runqput), 0x48, 0x89, 0xc2, 0xeb, 0x02) // MOV RDX, RAX; JMP
	third := codeBase + uint64(len(code))
	code = append(callTo(code, runqput), 0xc3)
	fourth := codeBase + uint64(len(code))
	code = callTo(code, runqput)
	for range 12 {
		code = append(code, 0x48, 0x89, 0xc2) // MOV RDX, RAX
	}
	code = append(code, 0xeb, 0x02) // JMP

	assert.Equal(t, []DirectCall{
		{Caller: "f", Offset: codeBase + 1, After: codeBase + 16}, // the next call, past the MOV
		{Caller: "f", Offset: second, After: second + 8},
		{Caller: "f", Offset: third, After: third + 5}, // a RET is not emulated: right after the call
		{Caller: "f", Offset: fourth, After: fourth + 5 + 12*3},
	}, FindDirectCalls("f", codeBase, code, runqput))
	assert.Empty(t, FindDirectCalls("f", codeBase, code, runqput+1))
}

func TestFindMCurgOffset(t *testing.T) {
	loadM := []byte{0x48, 0x8b, 0x58, 0x30}          // MOV RBX, [RAX+0x30]
	gsignal := []byte{0x48, 0x3b, 0x43, 0x48}        // CMP RAX, [RBX+0x48]
	g0 := []byte{0x48, 0x8b, 0x13, 0x48, 0x39, 0xd0} // MOV RDX, [RBX]; CMP RAX, RDX
	curg := []byte{0x48, 0x3b, 0x83, 0xb8, 0, 0, 0}  // CMP RAX, [RBX+0xb8]
	call := []byte{0xe8, 0, 0, 0, 0}
	for name, tc := range map[string]struct {
		code [][]byte
		want uint64
	}{
		"both comparisons":                 {[][]byte{loadM, gsignal, g0, curg, call}, 0xb8},
		"only fields read before the call": {[][]byte{loadM, gsignal, g0, call, curg}, 0},
		"m not loaded":                     {[][]byte{gsignal, g0, curg, call}, 0},
		"no such function":                 {nil, 0},
		"one comparison too many":          {[][]byte{loadM, gsignal, curg, curg, call}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, FindMCurgOffset(slices.Concat(tc.code...)))
		})
	}
}
