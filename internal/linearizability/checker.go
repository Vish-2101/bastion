// Package linearizability checks concurrent histories against a sequential
// model, using the Wing & Gong search with Lowe's memoization (the approach
// popularized by the Porcupine checker).
//
// A history is linearizable if every operation can be assigned a single
// point between its call and its return such that the operations, applied in
// that order, are legal for the sequential model.
package linearizability

import (
	"math/bits"
	"slices"
	"time"
)

// Operation is one completed operation in a concurrent history.
type Operation struct {
	ClientID int
	Input    any
	Output   any
	// Call and Return are logical timestamps. Return must be >= Call.
	Call, Return int64
}

// Model is a sequential specification.
type Model struct {
	// Partition optionally splits a history into independent sub-histories
	// (for a key-value store, one per key). Each is checked separately.
	Partition func([]Operation) [][]Operation
	// Init returns the initial state.
	Init func() any
	// Step reports whether output is legal for input in state, and the next
	// state.
	Step func(state, input, output any) (bool, any)
	// Equal compares two states (used for memoization).
	Equal func(a, b any) bool
}

// Result is the outcome of a check.
type Result int

// Check outcomes.
const (
	Ok Result = iota
	Illegal
	Unknown // the time budget ran out
)

func (r Result) String() string {
	switch r {
	case Ok:
		return "ok"
	case Illegal:
		return "illegal"
	}
	return "unknown"
}

// Check checks a history. A zero timeout means no limit.
func Check(m Model, history []Operation, timeout time.Duration) Result {
	parts := [][]Operation{history}
	if m.Partition != nil {
		parts = m.Partition(history)
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	for _, p := range parts {
		switch checkSingle(m, p, deadline) {
		case Illegal:
			return Illegal
		case Unknown:
			return Unknown
		}
	}
	return Ok
}

type node struct {
	value any
	match *node // for a call: its return node
	id    int
	next  *node
	prev  *node
}

type event struct {
	isCall bool
	value  any
	id     int
	time   int64
}

func makeEvents(history []Operation) []event {
	evs := make([]event, 0, 2*len(history))
	for i, op := range history {
		evs = append(evs, event{isCall: true, value: op.Input, id: i, time: op.Call})
		evs = append(evs, event{isCall: false, value: op.Output, id: i, time: op.Return})
	}
	slices.SortStableFunc(evs, func(a, b event) int {
		switch {
		case a.time < b.time:
			return -1
		case a.time > b.time:
			return 1
		case a.isCall && !b.isCall:
			// A call at the same instant as a return is treated as
			// concurrent with it, which is the conservative choice.
			return -1
		case !a.isCall && b.isCall:
			return 1
		}
		return 0
	})
	return evs
}

func insertBefore(n, mark *node) *node {
	if mark != nil {
		before := mark.prev
		mark.prev = n
		n.next = mark
		if before != nil {
			n.prev = before
			before.next = n
		}
	}
	return n
}

func makeList(evs []event) *node {
	var root *node
	returns := make(map[int]*node, len(evs)/2)
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		n := &node{value: ev.value, id: ev.id}
		if ev.isCall {
			n.match = returns[ev.id]
		} else {
			returns[ev.id] = n
		}
		insertBefore(n, root)
		root = n
	}
	return root
}

// lift removes a call node and its return node from the list.
func lift(n *node) {
	n.prev.next = n.next
	n.next.prev = n.prev
	m := n.match
	m.prev.next = m.next
	if m.next != nil {
		m.next.prev = m.prev
	}
}

// unlift reinserts a call node and its return node.
func unlift(n *node) {
	m := n.match
	m.prev.next = m
	if m.next != nil {
		m.next.prev = m
	}
	n.prev.next = n
	n.next.prev = n
}

type bitset []uint64

func newBitset(n int) bitset { return make(bitset, (n+63)/64) }

func (b bitset) set(i int)   { b[i/64] |= 1 << (uint(i) % 64) }
func (b bitset) clear(i int) { b[i/64] &^= 1 << (uint(i) % 64) }
func (b bitset) clone() bitset {
	return slices.Clone(b)
}
func (b bitset) equal(o bitset) bool { return slices.Equal(b, o) }
func (b bitset) hash() uint64 {
	h := uint64(len(b))
	for _, w := range b {
		h = bits.RotateLeft64(h, 13) ^ w
		h *= 0x9E3779B97F4A7C15
	}
	return h
}

type cacheEntry struct {
	linearized bitset
	state      any
}

type frame struct {
	n     *node
	state any
}

func checkSingle(m Model, history []Operation, deadline time.Time) Result {
	if len(history) == 0 {
		return Ok
	}
	list := makeList(makeEvents(history))
	linearized := newBitset(len(history))
	cache := make(map[uint64][]cacheEntry)
	var stack []frame
	state := m.Init()
	head := insertBefore(&node{id: -1}, list)
	cur := head.next
	steps := 0
	for head.next != nil {
		steps++
		if !deadline.IsZero() && steps%4096 == 0 && time.Now().After(deadline) {
			return Unknown
		}
		if cur.match != nil {
			// cur is a call: try to linearize it here.
			ok, next := m.Step(state, cur.value, cur.match.value)
			if ok {
				nl := linearized.clone()
				nl.set(cur.id)
				h := nl.hash()
				seen := false
				for _, ce := range cache[h] {
					if ce.linearized.equal(nl) && m.Equal(ce.state, next) {
						seen = true
						break
					}
				}
				if !seen {
					cache[h] = append(cache[h], cacheEntry{linearized: nl, state: next})
					stack = append(stack, frame{n: cur, state: state})
					state = next
					linearized.set(cur.id)
					lift(cur)
					cur = head.next
					continue
				}
			}
			cur = cur.next
			continue
		}
		// cur is a return whose call was not linearized: backtrack.
		if len(stack) == 0 {
			return Illegal
		}
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		state = top.state
		linearized.clear(top.n.id)
		unlift(top.n)
		cur = top.n.next
	}
	return Ok
}
