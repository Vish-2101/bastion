package linearizability

import (
	"testing"
	"time"
)

func op(client int, call, ret int64, in KVInput, out KVOutput) Operation {
	return Operation{ClientID: client, Call: call, Return: ret, Input: in, Output: out}
}

func put(key, val string, version uint64) (KVInput, KVOutput) {
	return KVInput{Op: "put", Key: key, Value: val}, KVOutput{Version: version}
}

func get(key, val string, version uint64, found bool) (KVInput, KVOutput) {
	return KVInput{Op: "get", Key: key}, KVOutput{Found: found, Value: val, Version: version}
}

func check(t *testing.T, want Result, h ...Operation) {
	t.Helper()
	if got := Check(KVModel, h, 5*time.Second); got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestConcurrentReadMaySeeEitherState(t *testing.T) {
	pi, po := put("x", "1", 1)
	// The read overlaps the write, so it may linearize before or after it.
	gi, gNew := get("x", "1", 1, true)
	_, gOld := get("x", "", 0, false)
	check(t, Ok, op(1, 0, 10, pi, po), op(2, 5, 15, gi, gNew))
	check(t, Ok, op(1, 0, 10, pi, po), op(2, 5, 15, gi, gOld))
}

func TestStaleReadIsIllegal(t *testing.T) {
	pi, po := put("x", "1", 1)
	gi, gOld := get("x", "", 0, false)
	// The read starts after the write was acknowledged but misses it: the
	// classic stale read from a deposed leader.
	check(t, Illegal, op(1, 0, 5, pi, po), op(2, 10, 12, gi, gOld))
}

func TestLostUpdateIsIllegal(t *testing.T) {
	ai, ao := put("x", "a", 1)
	bi, bo := put("x", "b", 2)
	gi, ga := get("x", "a", 1, true)
	check(t, Illegal, op(1, 0, 5, ai, ao), op(2, 6, 10, bi, bo), op(3, 11, 12, gi, ga))
}

func TestConcurrentWritesOrderedByVersion(t *testing.T) {
	ai, ao := put("x", "a", 1)
	bi, bo := put("x", "b", 2)
	gi, gb := get("x", "b", 2, true)
	_, ga := get("x", "a", 1, true)
	check(t, Ok, op(1, 0, 10, ai, ao), op(2, 0, 10, bi, bo), op(3, 11, 12, gi, gb))
	check(t, Illegal, op(1, 0, 10, ai, ao), op(2, 0, 10, bi, bo), op(3, 11, 12, gi, ga))
}

func TestCompareAndSwap(t *testing.T) {
	pi, po := put("x", "a", 1)
	casOK := op(2, 6, 8, KVInput{Op: "cas", Key: "x", Value: "b", Expect: 1}, KVOutput{OK: true, Version: 2})
	casStale := op(3, 9, 10, KVInput{Op: "cas", Key: "x", Value: "c", Expect: 1}, KVOutput{OK: true, Version: 3})
	check(t, Ok, op(1, 0, 5, pi, po), casOK)
	// Two sequential CAS operations expecting the same version cannot both
	// succeed.
	check(t, Illegal, op(1, 0, 5, pi, po), casOK, casStale)
}

func TestKeysAreCheckedIndependently(t *testing.T) {
	xi, xo := put("x", "1", 1)
	yi, yo := put("y", "1", 2)
	gi, gy := get("y", "1", 2, true)
	check(t, Ok, op(1, 0, 5, xi, xo), op(2, 0, 5, yi, yo), op(3, 6, 7, gi, gy))
	_, gx := get("x", "", 0, false)
	check(t, Illegal, op(1, 0, 5, xi, xo), op(3, 6, 7, KVInput{Op: "get", Key: "x"}, gx))
}
