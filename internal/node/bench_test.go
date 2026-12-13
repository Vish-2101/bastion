package node_test

import (
	"bytes"
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vish-2101/bastion/internal/kv"
	"github.com/Vish-2101/bastion/internal/node"
	"github.com/Vish-2101/bastion/internal/testutil"
)

// These benchmarks run a real 3-node cluster in one process: mutual TLS
// between nodes, encrypted WAL with fsync, and group commit. They measure
// the replication path without HTTP. Use -cpu and -benchtime to vary load.

func benchCluster(b *testing.B) *testutil.Cluster {
	return testutil.StartCluster(b, 3, func(c *node.Config) {
		c.SnapshotEntries = 50_000
		c.TickInterval = 20 * time.Millisecond
	})
}

func BenchmarkReplicatedWrite(b *testing.B) {
	c := benchCluster(b)
	kvs := c.Nodes[c.WaitLeader(5*time.Second)].KV
	value := bytes.Repeat([]byte("x"), 128)
	var n atomic.Uint64
	b.SetParallelism(32) // many concurrent writers exercise group commit
	b.SetBytes(int64(len(value)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := n.Add(1)
			res, err := kvs.Propose(context.Background(), &kv.Command{
				Op: kv.OpPut, Principal: "bench", Tenant: "bench", Key: fmt.Sprintf("k%d", i%10_000), Value: value,
			})
			if err != nil || res.Code != kv.CodeOK {
				b.Errorf("write: %v %v", res.Code, err)
				return
			}
		}
	})
}

func BenchmarkLinearizableRead(b *testing.B) {
	c := benchCluster(b)
	lead := c.WaitLeader(5 * time.Second)
	follower := c.Nodes[(lead+1)%3].KV // reads served by a follower via ReadIndex
	if _, err := c.Nodes[lead].KV.Propose(context.Background(), &kv.Command{
		Op: kv.OpPut, Principal: "bench", Tenant: "bench", Key: "k", Value: []byte("v"),
	}); err != nil {
		b.Fatal(err)
	}
	b.SetParallelism(32)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			fsm, err := follower.Linearize(context.Background())
			if err != nil {
				b.Errorf("read: %v", err)
				return
			}
			if _, ok := fsm.Get("bench", "k"); !ok {
				b.Error("missing key")
				return
			}
		}
	})
}
