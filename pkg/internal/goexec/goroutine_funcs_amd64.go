// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"cmp"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"maps"
	"slices"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// callKind says what a CALL can do for a goroutine that waits for work.
type callKind uint8

const (
	callOwn      callKind = 1 << iota // a function of the program or its libraries
	callReceive                       // waits for a value or a signal of another goroutine
	callLock                          // takes a lock
	callFunc                          // calls a func value
	callMethod                        // calls a method of an interface value
	callGiven                         // calls a func value the function's closure holds
	callMakeChan                      // makes a channel
)

// waitFuncs are the runtime and sync functions that tell a goroutine waiting for its next job from others.
var waitFuncs = map[string]callKind{
	"runtime.chanrecv1":                     callReceive,
	"runtime.chanrecv2":                     callReceive,
	"runtime.selectgo":                      callReceive,
	"runtime.selectnbrecv":                  callReceive,
	"runtime.makechan":                      callMakeChan,
	"sync.(*Cond).Wait":                     callReceive,
	"sync.runtime_notifyListWait":           callReceive,
	"sync.runtime_Semacquire":               callReceive,
	"sync.runtime_SemacquireMutex":          callLock,
	"sync.(*Mutex).Lock":                    callLock,
	"sync.(*Mutex).lockSlow":                callLock,
	"internal/sync.(*Mutex).Lock":           callLock,
	"internal/sync.(*Mutex).lockSlow":       callLock,
	"internal/sync.runtime_SemacquireMutex": callLock,
}

const newprocFunc = "runtime.newproc"

// jobLoopDepth bounds the calls followed from a goroutine's start function to the function that holds its loop.
const jobLoopDepth = 4

// maxGivenSlots is how many words of a closure can be named in a GoroutineFunc.
const maxGivenSlots = 12

type funcCall struct {
	index  int
	kind   callKind
	callee int // index in callScan.funcs, for callOwn
	slot   int // the word of the closure holding the func value, for callGiven
	// args are the words of the closure passed on to callee
	args map[x86asm.Reg]given
}

type funcShape struct {
	calls []funcCall
	loops [][]funcCall // the calls made in each loop
	// opaque is set when the code cannot be followed: undecodable, or it jumps through a register to unknown code
	opaque bool
}

func (s *funcShape) does(kind callKind) bool {
	return slices.ContainsFunc(s.calls, func(c funcCall) bool { return c.kind&kind != 0 })
}

// goroutineScan tells what the goroutines of an executable are started for. What a goroutine started for one piece of
// work does belongs to the request that started it, for as long as it runs. A goroutine that loops over jobs works
// for whoever hands them over. A function whose code does not show which of the two it is counts as the second.
type goroutineScan struct {
	*callScan
	elf    *elf.File
	waits  map[uint64]callKind
	shapes map[int]*funcShape
}

// goroutineFuncs returns the functions that go statements start, and those they are given to run.
func (s *callScan) goroutineFuncs(ef *elf.File) []GoroutineFunc {
	if ef.Type != elf.ET_EXEC {
		return nil // loaded at an address of its own in every process
	}
	g := &goroutineScan{callScan: s, elf: ef, waits: map[uint64]callKind{}, shapes: map[int]*funcShape{}}
	started := map[int]bool{}
	starters := map[uint64]bool{}
	starts := callVisitor(func(f *gosym.Func, _ uint64, code []byte) {
		if g.addStarted(started, f.Entry, code) {
			starters[f.Entry] = true
		}
	})
	newprocs := map[uint64][]callVisitor{} // the function and its wrapper for assembly code share the name
	for i := range s.funcs {
		f := &s.funcs[i]
		if kind, ok := waitFuncs[f.Name]; ok {
			g.waits[f.Entry] = kind
		} else if f.Name == newprocFunc {
			newprocs[g.offset(f.Entry)] = []callVisitor{starts}
		}
	}
	s.callers(newprocs)

	// A function such as errgroup's Go starts a goroutine for a func value of its caller: the caller's code names it.
	callers := map[uint64][]callVisitor{}
	for entry := range starters {
		callers[g.offset(entry)] = []callVisitor{func(f *gosym.Func, _ uint64, code []byte) {
			g.addStarted(started, f.Entry, code)
		}}
	}
	s.callers(callers)

	found := make([]GoroutineFunc, 0, len(started))
	for fi := range started {
		found = append(found, g.goroutineFunc(fi))
	}
	slices.SortFunc(found, func(a, b GoroutineFunc) int { return cmp.Compare(a.Entry, b.Entry) })
	return found
}

func (g *goroutineScan) offset(va uint64) uint64 { return va - g.prog.Vaddr + g.prog.Off }

// addStarted adds the functions whose address the code of a function with a go statement takes: directly for a
// closure it fills in, through the read-only func value for one that captures nothing. It reports whether one of
// them runs a func value it is given.
func (g *goroutineScan) addStarted(started map[int]bool, entry uint64, code []byte) (runsGiven bool) {
	add := func(fi int) {
		started[fi] = true
		runsGiven = runsGiven || g.shape(fi).does(callGiven)
	}
	_ = walkX86Instructions(code, func(index int, in x86asm.Inst) {
		if in.Op != x86asm.LEA {
			return
		}
		mem, ok := in.Args[1].(x86asm.Mem)
		if !ok || mem.Base != x86asm.RIP {
			return
		}
		target := uint64(int64(entry) + int64(index+in.Len) + mem.Disp)
		if fi := g.funcAt(target); fi >= 0 {
			add(fi)
			return
		}
		if data, err := readVirtualMemoryWithPermissions(g.elf, target, 8, elf.PF_R, elf.PF_W); err == nil && len(data) == 8 {
			if fi := g.funcAt(binary.LittleEndian.Uint64(data)); fi >= 0 {
				add(fi)
			}
		}
	})
	return runsGiven
}

// funcAt returns the index of the function that starts at va, -1 when none does.
func (g *goroutineScan) funcAt(va uint64) int {
	if va < g.prog.Vaddr || va-g.prog.Vaddr >= uint64(len(g.text)) {
		return -1
	}
	fi, ok := slices.BinarySearchFunc(g.funcs, va, func(f gosym.Func, v uint64) int {
		switch {
		case f.Entry < v:
			return -1
		case f.Entry > v:
			return 1
		}
		return 0
	})
	if !ok {
		return -1
	}
	return fi
}

func (g *goroutineScan) goroutineFunc(fi int) GoroutineFunc {
	f := GoroutineFunc{Entry: g.funcs[fi].Entry}
	shape := g.shape(fi)
	f.TakesJobs = shape.opaque || g.takesJobs(fi, jobLoopDepth)
	run := func(calls []funcCall) {
		for _, c := range calls {
			switch {
			case c.kind&callGiven == 0:
			case c.slot > maxGivenSlots:
				f.TakesJobs = true
			default:
				f.Given |= 1 << (c.slot - 1)
			}
		}
	}
	run(shape.calls)
	for _, c := range shape.calls {
		if len(c.args) > 0 { // a func value may be passed on to the function that calls it
			run(g.readShape(&g.funcs[c.callee], c.args).calls)
		}
	}
	return f
}

// takesJobs reports whether the function loops over work handed to it, or calls one of its package that does.
// A function that calls one other and nothing else stands for that one.
func (g *goroutineScan) takesJobs(fi, depth int) bool {
	shape := g.shape(fi)
	if g.hasJobLoop(shape) {
		return true
	}
	if only := g.onlyCall(fi); only >= 0 && depth > 0 {
		return g.takesJobs(only, depth-1)
	}
	return slices.ContainsFunc(shape.calls, func(c funcCall) bool {
		if c.kind != callOwn || !samePackage(g.funcs[fi].Name, g.funcs[c.callee].Name) {
			return false
		}
		// one that makes the channel it reads collects what its own goroutines send
		callee := g.shape(c.callee)
		return !callee.does(callMakeChan) && g.hasJobLoop(callee)
	})
}

func (g *goroutineScan) hasJobLoop(shape *funcShape) bool {
	return slices.ContainsFunc(shape.loops, g.loopTakesJobs)
}

// loopTakesJobs recognizes a loop that waits for another goroutine and then calls something, and one that takes a
// lock and then calls a func or interface value. What the functions called in the loop do themselves counts too.
func (g *goroutineScan) loopTakesJobs(loop []funcCall) bool {
	var does callKind
	for _, c := range loop {
		does |= c.kind
		if c.kind == callOwn {
			for _, inner := range g.shape(c.callee).calls {
				does |= inner.kind &^ callOwn
			}
		}
	}
	return does&callReceive != 0 && does&(callOwn|callFunc|callMethod) != 0 ||
		does&callLock != 0 && does&(callFunc|callMethod) != 0
}

// onlyCall returns the function of the program that fi calls when it calls nothing else, otherwise -1. The closures
// of fi itself and package sync are left out: they are what it defers.
func (g *goroutineScan) onlyCall(fi int) int {
	only := -1
	own := g.funcs[fi].Name + "."
	for _, c := range g.shape(fi).calls {
		if c.kind != callOwn {
			if c.kind&(callFunc|callMethod) != 0 {
				return -1
			}
			continue
		}
		if name := g.funcs[c.callee].Name; strings.HasPrefix(name, "sync.") || strings.HasPrefix(name, own) {
			continue
		}
		if only >= 0 && only != c.callee {
			return -1
		}
		only = c.callee
	}
	return only
}

func samePackage(a, b string) bool { return packageOf(a) == packageOf(b) }

// packageOf is the package path of a function's name: what comes before the first dot after the last slash that is
// outside the brackets of a generic function.
func packageOf(name string) string {
	base := name
	if i := strings.IndexByte(base, '['); i >= 0 {
		base = base[:i]
	}
	start := strings.LastIndexByte(base, '/') + 1
	if dot := strings.IndexByte(base[start:], '.'); dot >= 0 {
		return base[:start+dot]
	}
	return base
}

func (g *goroutineScan) shape(fi int) *funcShape {
	if s, ok := g.shapes[fi]; ok {
		return s
	}
	s := g.readShape(&g.funcs[fi], map[x86asm.Reg]given{x86asm.RDX: 0})
	g.shapes[fi] = s
	return s
}

// readShape reads the code of f, which starts with the given values in registers.
func (g *goroutineScan) readShape(f *gosym.Func, entry map[x86asm.Reg]given) *funcShape {
	if f.Entry < g.prog.Vaddr || f.End < f.Entry || f.End-g.prog.Vaddr > uint64(len(g.text)) {
		return &funcShape{opaque: true}
	}
	shape := &funcShape{}
	values := givenValues{regs: maps.Clone(entry), slots: map[int64]given{}}
	size := int64(f.End - f.Entry)
	var flow codeFlow
	var tables jumpTables
	err := walkX86Instructions(g.text[f.Entry-g.prog.Vaddr:f.End-g.prog.Vaddr], func(index int, in x86asm.Inst) {
		next := index + in.Len
		rel, direct := in.Args[0].(x86asm.Rel)
		target := int64(next) + int64(rel)
		switch {
		case in.Op == x86asm.CALL && direct:
			va := uint64(int64(f.Entry) + target)
			shape.addDirectCall(g, index, va, &values)
			if g.neverReturns(va) {
				flow.add(next, false)
			}
		case in.Op == x86asm.CALL:
			kind, slot := values.call(in)
			shape.calls = append(shape.calls, funcCall{index: index, kind: kind, slot: slot})
		case direct && (target < 0 || target >= size):
			shape.addDirectCall(g, index, uint64(int64(f.Entry)+target), &values) // it ends with a call of another
			flow.add(next, in.Op != x86asm.JMP)
		case direct && target == 0:
			// a jump to the very start repeats the function after growing its stack
			flow.add(next, in.Op != x86asm.JMP)
		case direct:
			flow.add(next, in.Op != x86asm.JMP, int(target))
		case in.Op == x86asm.JMP:
			targets := tables.targets(g, f, in)
			shape.opaque = shape.opaque || len(targets) == 0
			flow.add(next, false, targets...)
		case in.Op == x86asm.RET || in.Op == x86asm.UD2:
			flow.add(next, false)
		}
		tables.step(f, index, in)
		values.step(in)
	})
	if err != nil {
		shape.opaque = true
	}
	loopAt := flow.loops()
	inLoop := map[int][]funcCall{}
	for _, c := range shape.calls {
		if loop := loopAt(c.index); loop >= 0 {
			inLoop[loop] = append(inLoop[loop], c)
		}
	}
	shape.loops = slices.Collect(maps.Values(inLoop))
	return shape
}

// neverReturns reports whether va is one of the runtime's functions that end the goroutine or the program: the
// compiler puts unrelated code after a call of one.
func (g *goroutineScan) neverReturns(va uint64) bool {
	fi := g.funcAt(va)
	if fi < 0 {
		return false
	}
	name, ok := strings.CutPrefix(g.funcs[fi].Name, "runtime.")
	return ok && (strings.HasPrefix(name, "panic") || strings.HasPrefix(name, "goPanic") ||
		name == "gopanic" || name == "throw" || name == "fatal" || name == "block" || name == "Goexit")
}

// jumpTables follows the address of the table a switch statement jumps through: it is loaded right before.
type jumpTables struct {
	reg  x86asm.Reg
	addr uint64
}

func (t *jumpTables) step(f *gosym.Func, index int, in x86asm.Inst) {
	dst, ok := in.Args[0].(x86asm.Reg)
	if !ok {
		return
	}
	if mem, isMem := in.Args[1].(x86asm.Mem); in.Op == x86asm.LEA && isMem && mem.Base == x86asm.RIP {
		t.reg, t.addr = dst, uint64(int64(f.Entry)+int64(index+in.Len)+mem.Disp)
	} else if dst == t.reg && in.Op != x86asm.CMP && in.Op != x86asm.TEST {
		t.reg = 0
	}
}

// maxJumpTable is more entries than any switch statement's table has.
const maxJumpTable = 4096

// targets returns the offsets in f that in may jump to, none when its table is not known. A table may be followed by
// the next one of the same function: the entries of both are taken.
func (t *jumpTables) targets(g *goroutineScan, f *gosym.Func, in x86asm.Inst) []int {
	mem, ok := in.Args[0].(x86asm.Mem)
	if !ok || t.reg == 0 || mem.Base != t.reg || mem.Index == 0 || mem.Scale != 8 || mem.Disp != 0 {
		return nil
	}
	var targets []int
	for i := range uint64(maxJumpTable) {
		data, err := readVirtualMemoryWithPermissions(g.elf, t.addr+8*i, 8, elf.PF_R, elf.PF_W)
		if err != nil || len(data) != 8 {
			break
		}
		va := binary.LittleEndian.Uint64(data)
		if va < f.Entry || va >= f.End {
			break
		}
		targets = append(targets, int(va-f.Entry))
	}
	return targets
}

func (s *funcShape) addDirectCall(g *goroutineScan, index int, va uint64, values *givenValues) {
	if kind, ok := g.waits[va]; ok {
		s.calls = append(s.calls, funcCall{index: index, kind: kind})
		return
	}
	if fi := g.funcAt(va); fi >= 0 && !strings.HasPrefix(g.funcs[fi].Name, "runtime.") {
		s.calls = append(s.calls, funcCall{index: index, kind: callOwn, callee: fi, args: values.args()})
	}
}

// givenValues follows, through registers and stack slots, the words a function reads from its closure (DX on entry)
// and what they point to.
type givenValues struct {
	regs  map[x86asm.Reg]given
	slots map[int64]given
	// code is the register last loaded with the first word of what holder points to: the code address, for a func
	// value. A call of one has the func value in DX.
	code, holder x86asm.Reg
	// inDX is the register last copied to DX
	inDX x86asm.Reg
}

// given is where a value comes from: a word of the closure, counted from its code address, 0 for the closure itself
// and -1 for what one of its words points to.
type given int

// argRegs are the registers Go passes integer and pointer arguments in.
var argRegs = []x86asm.Reg{
	x86asm.RAX, x86asm.RBX, x86asm.RCX, x86asm.RDI, x86asm.RSI, x86asm.R8, x86asm.R9, x86asm.R10, x86asm.R11,
}

// args returns the words of the closure a call passes on, nil when there are none.
func (v *givenValues) args() map[x86asm.Reg]given {
	var args map[x86asm.Reg]given
	for _, reg := range argRegs {
		if from, ok := v.regs[reg]; ok && from > 0 {
			if args == nil {
				args = map[x86asm.Reg]given{}
			}
			args[reg] = from
		}
	}
	return args
}

func (v *givenValues) call(in x86asm.Inst) (kind callKind, slot int) {
	switch target := in.Args[0].(type) {
	case x86asm.Reg:
		if target != v.code || v.holder != x86asm.RDX && v.holder != v.inDX {
			return callMethod, 0
		}
	case x86asm.Mem:
		if target.Base != x86asm.RDX || target.Disp != 0 || target.Index != 0 {
			return callMethod, 0
		}
	}
	// one found further away, through a pointer, is a callback of the value that holds it
	if from, ok := v.regs[x86asm.RDX]; ok && from > 0 {
		return callFunc | callGiven, int(from)
	}
	return callFunc, 0
}

func (v *givenValues) step(in x86asm.Inst) {
	if in.Op == x86asm.CALL {
		clear(v.regs)
		v.code, v.holder, v.inDX = 0, 0, 0
		return
	}
	switch dst := in.Args[0].(type) {
	case x86asm.Reg:
		if in.Op == x86asm.CMP || in.Op == x86asm.TEST {
			return
		}
		from, ok := given(0), false
		source, load := x86asm.Reg(0), x86asm.Reg(0)
		if in.Op == x86asm.MOV {
			switch src := in.Args[1].(type) {
			case x86asm.Reg:
				from, ok = v.regs[src]
				source = src
			case x86asm.Mem:
				from, ok = v.load(src)
				if src.Disp == 0 && src.Index == 0 && src.Base != x86asm.RSP {
					load = src.Base
				}
			}
		}
		if dst == v.code || dst == v.holder && v.inDX != dst {
			v.code = 0
		}
		if dst == x86asm.RDX {
			v.inDX = source
		} else if dst == v.inDX && dst != v.holder {
			v.inDX = 0
		}
		if load != 0 && load != dst {
			v.code, v.holder = dst, load
			if load == v.inDX {
				v.holder = x86asm.RDX
			}
		}
		if ok {
			v.regs[dst] = from
		} else {
			delete(v.regs, dst)
		}
	case x86asm.Mem:
		if in.Op != x86asm.MOV || dst.Base != x86asm.RSP || dst.Index != 0 {
			return
		}
		src, _ := in.Args[1].(x86asm.Reg)
		if from, ok := v.regs[src]; ok {
			v.slots[dst.Disp] = from
		} else {
			delete(v.slots, dst.Disp)
		}
	}
}

// load returns where the value read from mem comes from.
func (v *givenValues) load(mem x86asm.Mem) (given, bool) {
	if mem.Base == x86asm.RSP && mem.Index == 0 {
		from, ok := v.slots[mem.Disp]
		return from, ok
	}
	from, ok := v.regs[mem.Base]
	if !ok {
		return 0, false
	}
	if from == 0 && mem.Index == 0 && mem.Disp > 0 && mem.Disp%8 == 0 {
		return given(mem.Disp / 8), true
	}
	return -1, true
}
