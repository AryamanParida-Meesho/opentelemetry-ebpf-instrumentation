// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"debug/elf"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// goroutineFuncsSource starts goroutines the ways services and their libraries do.
const goroutineFuncsSource = `package main

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"
)

type job struct{ run func() }

//go:noinline
func call(i int) error { fmt.Fprintln(os.Stderr, i); return nil }

//go:noinline
func count(what string) { fmt.Fprintln(os.Stderr, what) }

// work done after the answer, with its own helpers and a deferred cancel
func background(id int) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				count("panic")
			}
		}()
		if err := fanOut(ctx, id); err != nil {
			count("failed")
			return
		}
		count("done")
	}()
}

//go:noinline
func fanOut(ctx context.Context, n int) error {
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) { errs <- call(i + n) }(i)
	}
	for i := 0; i < n; i++ {
		select {
		case err := <-errs:
			if err != nil {
				count("one failed")
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// work that waits for one result: rarely run code before the wait is placed after it and jumps back over it
func generate(id int, results map[string]chan error) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				count("panic")
			}
		}()
		if id > 1000 {
			count(kind(id))
			panic("too many")
		}
		if err := call(id); err != nil {
			count("first failed")
			if id == 7 {
				return
			}
		}
		count(kind(id))
		if done, ok := results["feed"]; ok {
			if err := <-done; err != nil {
				count("feed failed")
			} else {
				count("feed")
			}
		}
	}()
}

// a switch over many values jumps through a table
func kind(id int) string {
	switch id {
	case 0:
		return "zero"
	case 1:
		return "one"
	case 2:
		return "two"
	case 3:
		return "three"
	case 4:
		return "four"
	case 5:
		return "five"
	case 6:
		return "six"
	case 7:
		return "seven"
	case 8:
		return "eight"
	case 9:
		return "nine"
	}
	return "many"
}

// a method started directly, and one that loops over what it already has
type sender struct{ items []int }

//go:noinline
func (s *sender) send(prefix string) {
	for _, i := range s.items {
		count(prefix)
		_ = call(i)
	}
}

func sendAll(s *sender) { go s.send("x") }

// a func value started through a helper, as errgroup does
type group struct{ wg sync.WaitGroup }

//go:noinline
func (g *group) Go(f func() error) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		if err := f(); err != nil {
			count("group")
		}
	}()
}

//go:noinline
func grouped(g *group, n int) { g.Go(func() error { return call(n) }) }

//go:noinline
func safely(f func()) {
	defer func() { _ = recover() }()
	f()
}

//go:noinline
func startSafely(n int) { go safely(func() { _ = call(n) }) }

// a func value among many captured ones
//go:noinline
func runAll(ctx context.Context, items []int, run func(context.Context, int) error) []error {
	errs, names := make([]error, len(items)), make([]string, len(items))
	var wg sync.WaitGroup
	for i, item := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					errs[i] = fmt.Errorf("%v", r)
				}
			}()
			errs[i], names[i] = run(ctx, item), kind(item)
		}()
	}
	wg.Wait()
	count(names[0])
	return errs
}

// fixed workers of a channel
//go:noinline
func startWorkers(jobs chan job) {
	for i := 0; i < 2; i++ {
		go func() {
			for j := range jobs {
				j.run()
			}
		}()
	}
}

// a pool that starts workers on demand: the first job comes with the worker, the next over its channel
type pool struct {
	idle chan chan job
	mu   sync.Mutex
	list []job
	stop chan struct{}
}

//go:noinline
func (p *pool) submit(j job) {
	select {
	case w := <-p.idle:
		w <- j
	default:
		go p.work(j)
	}
}

func (p *pool) work(j job) {
	in := make(chan job, 1)
	for {
		j.run()
		select {
		case p.idle <- in:
		default:
			return
		}
		j = <-in
	}
}

// a pool whose workers take jobs from a list under a lock
//go:noinline
func (p *pool) submitListed(j job) {
	p.mu.Lock()
	p.list = append(p.list, j)
	p.mu.Unlock()
	go func() {
		for {
			p.mu.Lock()
			if len(p.list) == 0 {
				p.mu.Unlock()
				return
			}
			j := p.list[0]
			p.list = p.list[1:]
			p.mu.Unlock()
			j.run()
		}
	}()
}

// a worker started by a goroutine that says so first
//go:noinline
func (p *pool) startLogged(jobs chan job) {
	go func() {
		count("started")
		p.loop(jobs)
		count("stopped")
	}()
}

//go:noinline
func (p *pool) loop(jobs chan job) {
	for {
		select {
		case j := <-jobs:
			j.run()
		case <-p.stop:
			return
		}
	}
}

// a worker started through a helper
//go:noinline
func (p *pool) startGrouped(g *group, jobs chan job) {
	g.Go(func() error {
		for j := range jobs {
			j.run()
		}
		return nil
	})
}

func main() {
	jobs := make(chan job, len(os.Args))
	p := &pool{idle: make(chan chan job, 1), stop: make(chan struct{})}
	g := &group{}
	background(len(os.Args))
	generate(len(os.Args), map[string]chan error{"feed": make(chan error, 1)})
	sendAll(&sender{items: make([]int, len(os.Args))})
	grouped(g, len(os.Args))
	startSafely(len(os.Args))
	runAll(context.Background(), make([]int, len(os.Args)), func(_ context.Context, i int) error { return call(i) })
	startWorkers(jobs)
	p.submit(job{func() { count("a") }})
	p.submitListed(job{func() { count("b") }})
	p.startLogged(jobs)
	p.startGrouped(g, jobs)
	g.wg.Wait()
}
`

func TestGoroutineFuncs(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "main.go")
	require.NoError(t, os.WriteFile(source, []byte(goroutineFuncsSource), 0o600))

	for _, build := range []struct{ name, flags string }{
		{"default", ""},
		{"stripped", "-ldflags=-s -w"},
		{"aggressive inlining", "-gcflags=-l=4"},
	} {
		t.Run(build.name, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "fixture")
			args := []string{"build", "-o", binary}
			if build.flags != "" {
				args = append(args, build.flags)
			}
			command := exec.Command("go", append(args, source)...)
			command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
			output, err := command.CombinedOutput()
			require.NoError(t, err, "%s", output)

			file, err := elf.Open(binary)
			require.NoError(t, err)
			defer file.Close()
			table, err := findGoSymbolTable(file)
			require.NoError(t, err)
			scan := newCallScan(file, table, slog.Default())
			require.NotNil(t, scan)

			got := map[string]GoroutineFunc{}
			for _, f := range scan.goroutineFuncs(file) {
				if fn := table.PCToFunc(f.Entry); fn != nil && strings.HasPrefix(fn.Name, "main.") {
					got[fn.Name] = f
				}
			}

			// name of the function, whether it takes jobs, and the word of its closure that holds what it runs
			for _, want := range []struct {
				name      string
				takesJobs bool
				given     uint16
			}{
				{"main.background.func1", false, 0},
				{"main.generate.func1", false, 0},
				{"main.sendAll.gowrap1", false, 0},
				{"main.(*group).Go.func1", false, 0b10},
				{"main.grouped.func1", false, 0},
				{"main.startSafely.gowrap1", false, 0b1},
				{"main.startSafely.func1", false, 0},
				{"main.runAll.func1", false, 1 << 8},
				{"main.startWorkers.func1", true, 0},
				{"main.(*pool).submit.gowrap1", true, 0},
				{"main.(*pool).submitListed.func1", true, 0},
				{"main.(*pool).startLogged.func1", true, 0},
				{"main.(*pool).startGrouped.func1", true, 0},
			} {
				f, ok := got[want.name]
				if !assert.True(t, ok, "%s is not among %v", want.name, got) {
					continue
				}
				assert.Equal(t, want.takesJobs, f.TakesJobs, want.name)
				if !want.takesJobs {
					assert.Equal(t, want.given, f.Given, want.name)
				}
			}
		})
	}
}

func TestCyclicComponents(t *testing.T) {
	// 0 -> 1 -> 2 -> 3, 2 -> 1 is a loop, 4 is placed last and jumps back to 3, 5 repeats itself, 6 and 7 nest in 8
	next := [][]int{{1, 4}, {2}, {1, 3}, {}, {3}, {5}, {7}, {6, 8}, {6}}
	got := cyclicComponents(next)
	assert.Equal(t, got[1], got[2])
	assert.Equal(t, got[6], got[7])
	assert.Equal(t, got[7], got[8])
	assert.NotEqual(t, got[1], got[6])
	assert.GreaterOrEqual(t, got[5], 0)
	for _, once := range []int{0, 3, 4} {
		assert.Equal(t, -1, got[once])
	}
}
