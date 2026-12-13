package sim

import (
	"fmt"
	"os"
	"strconv"
	"testing"
)

// seedCount returns how many seeds to run: BASTION_SIM_SEEDS overrides the
// default (60, or 12 with -short).
func seedCount(t *testing.T) int {
	if s := os.Getenv("BASTION_SIM_SEEDS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("bad BASTION_SIM_SEEDS: %v", err)
		}
		return n
	}
	if testing.Short() {
		return 12
	}
	return 60
}

func firstSeed() uint64 {
	if s := os.Getenv("BASTION_SIM_FIRST_SEED"); s != "" {
		if n, err := strconv.ParseUint(s, 10, 64); err == nil {
			return n
		}
	}
	return 1
}

func runSeeds(t *testing.T, name string, mutate func(*Options)) {
	n := seedCount(t)
	first := firstSeed()
	for i := range n {
		seed := first + uint64(i)
		t.Run(fmt.Sprintf("%s/seed=%d", name, seed), func(t *testing.T) {
			t.Parallel()
			opts := DefaultOptions(seed)
			mutate(&opts)
			rep := Run(opts)
			if len(rep.Violations) > 0 {
				t.Fatalf("seed %d (replay with BASTION_SIM_FIRST_SEED=%d BASTION_SIM_SEEDS=1):\n%v\nreport: %+v",
					seed, seed, rep.Violations, rep)
			}
			if rep.Ops < 20 {
				t.Fatalf("seed %d: only %d operations completed: %+v", seed, rep.Ops, rep)
			}
			t.Logf("ops=%d elections=%d crashes=%d partitions=%d snapshots=%d installed=%d",
				rep.Ops, rep.Elections, rep.Crashes, rep.Partitions, rep.Snapshots, rep.SnapshotsSent)
		})
	}
}

// TestChaos runs a 5-node cluster with crashes, partitions, message loss,
// duplication, reordering and frequent snapshots, then checks safety and
// linearizability.
func TestChaos(t *testing.T) {
	runSeeds(t, "5-nodes", func(*Options) {})
}

// TestChaosThreeNodes uses a 3-node cluster, where a single fault removes
// all slack from the quorum.
func TestChaosThreeNodes(t *testing.T) {
	runSeeds(t, "3-nodes", func(o *Options) { o.Nodes = 3 })
}

// TestChaosLossy raises loss and duplication.
func TestChaosLossy(t *testing.T) {
	runSeeds(t, "lossy", func(o *Options) {
		o.DropRate = 0.2
		o.DupRate = 0.1
		o.MaxDelayMS = 30
	})
}

// TestDeterminism checks that a seed fully determines a run.
func TestDeterminism(t *testing.T) {
	a := Run(DefaultOptions(42))
	b := Run(DefaultOptions(42))
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("same seed produced different runs:\n%+v\n%+v", a, b)
	}
}
