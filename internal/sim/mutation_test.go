package sim

import (
	"testing"

	"github.com/Vish-2101/bastion/internal/linearizability"
)

// These tests inject known bugs and require the simulator to catch them.
// A checker that never fails proves nothing; these show it has teeth.

func caught(t *testing.T, mutate func(*Options)) {
	t.Helper()
	for seed := uint64(1); seed <= 40; seed++ {
		opts := DefaultOptions(seed)
		mutate(&opts)
		if rep := Run(opts); rep.Linearizable == linearizability.Illegal {
			t.Logf("bug caught at seed %d after %d operations", seed, rep.Ops)
			return
		}
	}
	t.Fatal("injected bug was not detected in 40 seeds")
}

func TestCatchesStaleFollowerReads(t *testing.T) {
	caught(t, func(o *Options) {
		o.UnsafeStaleReads = true
		o.Nodes = 3
	})
}

func TestCatchesDuplicateWrites(t *testing.T) {
	caught(t, func(o *Options) {
		o.UnsafeNoDedup = true
		o.DropRate = 0.15
	})
}
