// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"slices"
)

// codeFlow records where the code of a function can go next, for the instructions after which that is not just the
// following one. Offsets count from the function's start.
type codeFlow struct {
	turns []flowTurn
}

type flowTurn struct {
	next    int   // offset of the following instruction
	targets []int // where it may jump to
	falls   bool  // whether it may continue with the following instruction
}

func (c *codeFlow) add(next int, falls bool, targets ...int) {
	c.turns = append(c.turns, flowTurn{next: next, targets: targets, falls: falls})
}

// loops returns a function that tells which loop an offset is in, -1 for none. Offsets in nested loops are in the
// outermost one. Compilers move rarely run code to the end of a function, from where it jumps back: the code such a
// jump leads to runs once all the same, so a loop is code that can reach itself again.
func (c *codeFlow) loops() func(offset int) int {
	starts := []int{0}
	for _, t := range c.turns {
		starts = append(starts, t.next)
		starts = append(starts, t.targets...)
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)
	blockAt := func(offset int) int {
		i, ok := slices.BinarySearch(starts, offset)
		if !ok {
			i--
		}
		return i
	}

	next := make([][]int, len(starts))
	turned := make([]bool, len(starts))
	for _, t := range c.turns {
		b := blockAt(t.next - 1)
		turned[b] = true
		for _, target := range t.targets {
			next[b] = append(next[b], blockAt(target))
		}
		if b+1 < len(starts) && t.falls {
			next[b] = append(next[b], b+1)
		}
	}
	for b := range next {
		if !turned[b] && b+1 < len(starts) {
			next[b] = append(next[b], b+1)
		}
	}

	loopOf := cyclicComponents(next)
	return func(offset int) int { return loopOf[blockAt(offset)] }
}

// cyclicComponents returns, for every node of a graph, the number of the strongly connected component it is in, -1
// for a node that cannot reach itself (Tarjan's algorithm, without recursion).
func cyclicComponents(next [][]int) []int {
	const unseen = -1
	n := len(next)
	component, order, low := make([]int, n), make([]int, n), make([]int, n)
	open, edge := make([]bool, n), make([]int, n)
	for i := range n {
		component[i], order[i] = -1, unseen
	}
	var stack, path []int
	seen, components := 0, 0
	for root := range n {
		if order[root] != unseen {
			continue
		}
		path = append(path[:0], root)
		for len(path) > 0 {
			v := path[len(path)-1]
			if order[v] == unseen {
				order[v], low[v] = seen, seen
				seen++
				stack, open[v] = append(stack, v), true
			}
			if edge[v] < len(next[v]) {
				w := next[v][edge[v]]
				edge[v]++
				if order[w] == unseen {
					path = append(path, w)
				} else if open[w] {
					low[v] = min(low[v], order[w])
				}
				continue
			}
			path = path[:len(path)-1]
			if len(path) > 0 {
				parent := path[len(path)-1]
				low[parent] = min(low[parent], low[v])
			}
			if low[v] != order[v] {
				continue
			}
			first := slices.Index(stack, v)
			members := stack[first:]
			cyclic := len(members) > 1 || slices.Contains(next[v], v)
			for _, w := range members {
				open[w] = false
				if cyclic {
					component[w] = components
				}
			}
			if cyclic {
				components++
			}
			stack = stack[:first]
		}
	}
	return component
}
