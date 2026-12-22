// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"
)

const endbrSize = 4

func isENDBRXX(data []uint8) bool {
	if len(data) < endbrSize {
		return false
	}

	return data[0] == 0xF3 &&
		data[1] == 0x0F &&
		data[2] == 0x1E &&
		(data[3] == 0xFA || data[3] == 0xFB)
}

func walkX86Instructions(data []byte, visit func(int, x86asm.Inst)) error {
	for index := 0; index < len(data); {
		// FIXME remove this once x86asm is able to recognize and decode
		// ENDBR64
		if isENDBRXX(data[index:]) {
			index += endbrSize
			continue
		}

		instruction, err := x86asm.Decode(data[index:], 64)
		if err != nil {
			return fmt.Errorf("failed to decode x64 instruction at offset %d: %w", index, err)
		}

		visit(index, instruction)
		index += instruction.Len
	}

	return nil
}

func FindReturnOffsets(baseOffset uint64, data []byte) ([]uint64, error) {
	var returnOffsets []uint64
	err := walkX86Instructions(data, func(index int, instruction x86asm.Inst) {
		if instruction.Op == x86asm.RET {
			returnOffsets = append(returnOffsets, baseOffset+uint64(index))
		}
	})
	return returnOffsets, err
}

func FindCallTargets(baseOffset uint64, data []byte) ([]uint64, error) {
	var targets []uint64
	err := walkX86Instructions(data, func(index int, instruction x86asm.Inst) {
		if instruction.Op == x86asm.CALL {
			if relative, ok := instruction.Args[0].(x86asm.Rel); ok {
				target := int64(baseOffset) + int64(index+instruction.Len) + int64(relative)
				if target >= 0 {
					targets = append(targets, uint64(target))
				}
			}
		}
	})
	return targets, err
}

// FindPadStartOffset locates the compiler sequence that loads a PadLength byte
// from the stack and branches when the value is zero.
func FindPadStartOffset(baseOffset uint64, data []byte) (uint64, uint64, error) {
	type decoded struct {
		index int
		inst  x86asm.Inst
	}
	instructions := make([]decoded, 0, len(data)/4)
	err := walkX86Instructions(data, func(index int, instruction x86asm.Inst) {
		instructions = append(instructions, decoded{index: index, inst: instruction})
	})
	if err != nil {
		return 0, 0, err
	}

	for index := 0; index+2 < len(instructions); index++ {
		load := instructions[index].inst
		if load.Op != x86asm.MOVZX || load.MemBytes != 1 {
			continue
		}
		destination, dstOK := load.Args[0].(x86asm.Reg)
		memory, memOK := load.Args[1].(x86asm.Mem)
		if !dstOK || !memOK || memory.Base != x86asm.RSP || memory.Disp <= 0 || memory.Disp >= 512 {
			continue
		}

		next := index + 1
		for next < len(instructions) && instructions[next].inst.Op == x86asm.NOP {
			next++
		}
		if next+1 >= len(instructions) || instructions[next].inst.Op != x86asm.TEST {
			continue
		}
		testA, aOK := instructions[next].inst.Args[0].(x86asm.Reg)
		testB, bOK := instructions[next].inst.Args[1].(x86asm.Reg)
		if aOK && bOK && testA == testB && sameX86Register(testA, destination) &&
			instructions[next+1].inst.Op == x86asm.JE {
			return baseOffset + uint64(instructions[index].index), uint64(memory.Disp), nil
		}
	}

	return 0, 0, nil
}

func sameX86Register(left, right x86asm.Reg) bool {
	leftNumber, leftOK := x86RegisterNumber(left)
	rightNumber, rightOK := x86RegisterNumber(right)
	return leftOK && rightOK && leftNumber == rightNumber
}

func x86RegisterNumber(register x86asm.Reg) (int, bool) {
	switch {
	case register >= x86asm.AL && register <= x86asm.BL:
		return int(register - x86asm.AL), true
	case register >= x86asm.SPB && register <= x86asm.R15B:
		return int(register-x86asm.SPB) + 4, true
	case register >= x86asm.AX && register <= x86asm.R15W:
		return int(register - x86asm.AX), true
	case register >= x86asm.EAX && register <= x86asm.R15L:
		return int(register - x86asm.EAX), true
	case register >= x86asm.RAX && register <= x86asm.R15:
		return int(register - x86asm.RAX), true
	default:
		return 0, false
	}
}

// FindEmulatedStartOffset returns the offset of the PUSH BP that follows a Go
// function's stack-bound check, or 0 when the function does not start that way.
// The check compares RSP, or RSP less the frame size in R12/R13, against
// g.stackguard0 and jumps to runtime.morestack, which runs the function again
// from its first instruction once the stack has grown or the goroutine has
// yielded. The PUSH is past that, so a probe there sees each call exactly once,
// with every register but the flags, R12 and R13 as at function entry. x86
// kernels emulate it for a uprobe instead of single-stepping a copy of it.
// Without that PUSH the offset is the one of the last jump of the check, which
// is emulated too.
func FindEmulatedStartOffset(baseOffset uint64, data []byte) uint64 {
	const maxCheckInstructions = 6

	index := 0
	if isENDBRXX(data) {
		index = endbrSize
	}
	jump, compared := uint64(0), false
	for steps := 0; steps < maxCheckInstructions && index < len(data); steps++ {
		instruction, err := x86asm.Decode(data[index:], 64)
		if err != nil {
			return jump
		}
		switch {
		case instruction.Op == x86asm.CMP && !compared:
			compared = true
		case isStackCheckArithmetic(instruction) && !compared:
		case isConditionalJump(instruction.Op) && steps > 0:
			if compared {
				jump = baseOffset + uint64(index)
			}
		case instruction.Op == x86asm.PUSH && instruction.Args[0] == x86asm.RBP && jump != 0:
			return baseOffset + uint64(index)
		default:
			return jump
		}
		index += instruction.Len
	}
	return jump
}

// isStackCheckArithmetic reports whether in computes RSP less the frame size
// into R12 or R13: one LEA, or a MOV and a SUB for the largest frames.
func isStackCheckArithmetic(in x86asm.Inst) bool {
	switch in.Op {
	case x86asm.LEA, x86asm.MOV, x86asm.SUB:
		return in.Args[0] == x86asm.R12 || in.Args[0] == x86asm.R13
	}
	return false
}

func isConditionalJump(op x86asm.Op) bool {
	switch op {
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE, x86asm.JE, x86asm.JNE, x86asm.JG, x86asm.JGE,
		x86asm.JL, x86asm.JLE, x86asm.JO, x86asm.JNO, x86asm.JP, x86asm.JNP, x86asm.JS, x86asm.JNS:
		return true
	}
	return false
}

// FindCallSiteReturns returns, for every direct CALL to callee in a function (data, at file offset
// baseOffset), the first following instruction that the kernel emulates for a uprobe (conditional jump,
// relative JMP or CALL), so a return probe placed there costs one trap and no single-step. Between the call
// and that instruction only memory stores, compares, tests, no-ops and register moves may run; SP, BP and
// R14 (the goroutine) must keep their values. Reg says which register then holds the callee's first result.
// Call sites followed by anything else (an epilogue, a register-clobbering sequence) are left out.
func FindCallSiteReturns(baseOffset uint64, data []byte, callee uint64) []CallSite {
	type decoded struct {
		index int
		inst  x86asm.Inst
	}
	var insts []decoded
	if err := walkX86Instructions(data, func(index int, instruction x86asm.Inst) {
		insts = append(insts, decoded{index: index, inst: instruction})
	}); err != nil {
		return nil
	}
	var sites []CallSite
	for i, d := range insts {
		if d.inst.Op != x86asm.CALL {
			continue
		}
		rel, ok := d.inst.Args[0].(x86asm.Rel)
		if !ok || int64(baseOffset)+int64(d.index+d.inst.Len)+int64(rel) != int64(callee) {
			continue
		}
		holders := map[x86asm.Reg]bool{x86asm.RAX: true}
		pristine := true
		for j := i + 1; j < len(insts) && j <= i+8; j++ {
			in := insts[j].inst
			if callSiteEmulated(in) {
				reg := ""
				if holders[x86asm.RAX] {
					reg = "AX"
				} else if holders[x86asm.RBX] {
					reg = "BX"
				}
				sites = append(sites, CallSite{Offset: baseOffset + uint64(insts[j].index), Reg: reg, Pristine: pristine})
				break
			}
			if !callSiteTransparent(in, holders) {
				break
			}
			if dst, ok := in.Args[0].(x86asm.Reg); ok && in.Op != x86asm.TEST && in.Op != x86asm.CMP && in.Op != x86asm.NOP {
				if _, gpr := gpr64(dst); gpr {
					pristine = false
				}
			}
		}
	}
	return sites
}

func callSiteEmulated(in x86asm.Inst) bool {
	if isConditionalJump(in.Op) {
		return true
	}
	if in.Op == x86asm.JMP || in.Op == x86asm.CALL {
		_, rel := in.Args[0].(x86asm.Rel)
		return rel
	}
	return false
}

// callSiteTransparent reports whether in leaves SP, BP and R14 alone and only writes memory, flags or
// general registers it can track; it updates holders, the registers holding the callee's first result.
func callSiteTransparent(in x86asm.Inst, holders map[x86asm.Reg]bool) bool {
	switch in.Op {
	case x86asm.NOP, x86asm.TEST, x86asm.CMP:
		return true
	case x86asm.MOV, x86asm.MOVUPS, x86asm.MOVAPS, x86asm.MOVSD_XMM, x86asm.MOVSS, x86asm.MOVZX, x86asm.MOVSX,
		x86asm.MOVSXD, x86asm.LEA, x86asm.XOR, x86asm.XORPS:
	default:
		return false
	}
	switch dst := in.Args[0].(type) {
	case x86asm.Mem:
		return true
	case x86asm.Reg:
		if dst >= x86asm.X0 && dst <= x86asm.X15 {
			return dst != x86asm.X15 // X15 is Go's zero register
		}
		full, ok := gpr64(dst)
		if !ok || full == x86asm.RSP || full == x86asm.RBP || full == x86asm.R14 {
			return false
		}
		src, isReg := in.Args[1].(x86asm.Reg)
		copied := in.Op == x86asm.MOV && isReg && dst == full && holders[src]
		delete(holders, full)
		if copied {
			holders[full] = true
		}
		return true
	}
	return false
}

// gpr64 maps a general register of any width to its 64-bit name.
func gpr64(r x86asm.Reg) (x86asm.Reg, bool) {
	switch {
	case r >= x86asm.RAX && r <= x86asm.R15:
		return r, true
	case r >= x86asm.EAX && r <= x86asm.R15L:
		return x86asm.RAX + (r - x86asm.EAX), true
	case r >= x86asm.AX && r <= x86asm.R15W:
		return x86asm.RAX + (r - x86asm.AX), true
	case r >= x86asm.AL && r <= x86asm.R15B:
		// AL..BL, then AH..BH (no 64-bit pair), then SPB..R15B
		switch {
		case r <= x86asm.BL:
			return x86asm.RAX + (r - x86asm.AL), true
		case r >= x86asm.SPB:
			return x86asm.RSP + (r - x86asm.SPB), true
		}
	}
	return 0, false
}
