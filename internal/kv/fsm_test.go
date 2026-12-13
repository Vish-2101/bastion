package kv

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/Vish-2101/bastion/internal/raft"
)

type applier struct {
	f   *FSM
	idx uint64
}

func newApplier() *applier { return &applier{f: NewFSM()} }

func (a *applier) do(cmd *Command) Result {
	a.idx++
	if cmd.TimeMS == 0 {
		cmd.TimeMS = 1_000 + int64(a.idx)
	}
	_, res := a.f.Apply(raft.Entry{Index: a.idx, Term: 1, Data: cmd.Encode()})
	return res
}

func put(tenant, key, value string) *Command {
	return &Command{Op: OpPut, Principal: "alice", Tenant: tenant, Key: key, Value: []byte(value)}
}

func del(tenant, key string) *Command {
	return &Command{Op: OpDelete, Principal: "alice", Tenant: tenant, Key: key}
}

func mustGet(t *testing.T, f *FSM, tenant, key, want string) Item {
	t.Helper()
	it, ok := f.Get(tenant, key)
	if !ok || string(it.Value) != want {
		t.Fatalf("Get(%s, %s) = %q, %v; want %q", tenant, key, it.Value, ok, want)
	}
	return it
}

func TestPutGetDeleteVersions(t *testing.T) {
	a := newApplier()
	r := a.do(put("acme", "k", "v1"))
	if r.Code != CodeOK || r.Version != 1 || r.Index != 1 {
		t.Fatalf("put: %+v", r)
	}
	r = a.do(put("acme", "k", "v2"))
	if r.Version != 2 {
		t.Fatalf("version should be the log index: %+v", r)
	}
	it := mustGet(t, a.f, "acme", "k", "v2")
	if it.Created != 1 {
		t.Fatalf("created = %d, want 1", it.Created)
	}
	if r := a.do(del("acme", "k")); r.Code != CodeOK {
		t.Fatalf("delete: %+v", r)
	}
	if _, ok := a.f.Get("acme", "k"); ok {
		t.Fatal("key still present after delete")
	}
	if r := a.do(del("acme", "k")); r.Code != CodeNotFound {
		t.Fatalf("second delete: %+v", r)
	}
	if keys, bytes := a.f.TenantUsage("acme"); keys != 0 || bytes != 0 {
		t.Fatalf("usage after delete: %d keys, %d bytes", keys, bytes)
	}
}

func TestTenantIsolation(t *testing.T) {
	a := newApplier()
	a.do(put("acme", "k", "acme-value"))
	a.do(put("globex", "k", "globex-value"))
	mustGet(t, a.f, "acme", "k", "acme-value")
	mustGet(t, a.f, "globex", "k", "globex-value")
	if keys, more := a.f.List("acme", "", "", 10); len(keys) != 1 || more {
		t.Fatalf("list leaked across tenants: %v", keys)
	}
}

func TestCompareAndSwap(t *testing.T) {
	a := newApplier()
	a.do(put("t", "k", "v1")) // version 1

	c := put("t", "k", "x")
	c.Cond = Cond{Kind: CondVersion, Version: 7}
	if r := a.do(c); r.Code != CodePreconditionFailed || r.Version != 1 {
		t.Fatalf("stale CAS: %+v", r)
	}
	c = put("t", "k", "v2")
	c.Cond = Cond{Kind: CondVersion, Version: 1}
	if r := a.do(c); r.Code != CodeOK {
		t.Fatalf("CAS: %+v", r)
	}
	c = put("t", "k", "x")
	c.Cond = Cond{Kind: CondNotExists}
	if r := a.do(c); r.Code != CodePreconditionFailed {
		t.Fatalf("create-only on existing key: %+v", r)
	}
	c = put("t", "new", "x")
	c.Cond = Cond{Kind: CondExists}
	if r := a.do(c); r.Code != CodePreconditionFailed {
		t.Fatalf("update-only on missing key: %+v", r)
	}
	d := del("t", "k")
	d.Cond = Cond{Kind: CondVersion, Version: 1}
	if r := a.do(d); r.Code != CodePreconditionFailed {
		t.Fatalf("delete with stale version: %+v", r)
	}
	mustGet(t, a.f, "t", "k", "v2")
}

func TestTxnIsAtomic(t *testing.T) {
	a := newApplier()
	a.do(put("bank", "a", "100"))
	a.do(put("bank", "b", "0"))
	transfer := func(va, vb uint64) *Command {
		return &Command{Op: OpTxn, Principal: "p", Tenant: "bank", Txn: &Txn{
			Conds: []TxnCond{{Key: "a", Cond: Cond{Kind: CondVersion, Version: va}}, {Key: "b", Cond: Cond{Kind: CondVersion, Version: vb}}},
			Ops:   []TxnOp{{Op: OpPut, Key: "a", Value: []byte("60")}, {Op: OpPut, Key: "b", Value: []byte("40")}},
		}}
	}
	if r := a.do(transfer(1, 99)); r.Succeeded || r.Code != CodePreconditionFailed {
		t.Fatalf("txn with a failing condition: %+v", r)
	}
	mustGet(t, a.f, "bank", "a", "100") // nothing applied
	mustGet(t, a.f, "bank", "b", "0")
	r := a.do(transfer(1, 2))
	if !r.Succeeded {
		t.Fatalf("txn: %+v", r)
	}
	ia, ib := mustGet(t, a.f, "bank", "a", "60"), mustGet(t, a.f, "bank", "b", "40")
	if ia.Version != r.Index || ib.Version != r.Index {
		t.Fatal("every key written by a transaction gets the transaction's index as version")
	}
}

func TestQuotas(t *testing.T) {
	a := newApplier()
	lim := Limits{MaxKeys: 2, MaxBytes: 64, MaxValue: 16}
	cmd := func(k, v string) *Command { c := put("q", k, v); c.Limits = lim; return c }
	if r := a.do(cmd("a", "1")); r.Code != CodeOK {
		t.Fatal(r)
	}
	if r := a.do(cmd("b", "2")); r.Code != CodeOK {
		t.Fatal(r)
	}
	if r := a.do(cmd("c", "3")); r.Code != CodeQuotaExceeded {
		t.Fatalf("third key: %+v", r)
	}
	if r := a.do(cmd("a", "this value is far too long")); r.Code != CodeQuotaExceeded {
		t.Fatalf("oversized value: %+v", r)
	}
	if r := a.do(cmd("a", "overwrite ok")); r.Code != CodeOK {
		t.Fatalf("overwriting within quota: %+v", r)
	}
	txn := &Command{Op: OpTxn, Principal: "p", Tenant: "q", Limits: lim, Txn: &Txn{Ops: []TxnOp{
		{Op: OpPut, Key: "x", Value: []byte("1")}, {Op: OpPut, Key: "y", Value: []byte("1")},
	}}}
	if r := a.do(txn); r.Code != CodeQuotaExceeded {
		t.Fatalf("txn over quota: %+v", r)
	}
	if _, ok := a.f.Get("q", "x"); ok {
		t.Fatal("rejected transaction applied partially")
	}
}

func TestSessionsGiveExactlyOnce(t *testing.T) {
	a := newApplier()
	create := func(seq uint64) *Command {
		c := put("t", "k", fmt.Sprint("seq", seq))
		c.Cond = Cond{Kind: CondNotExists}
		c.ClientID, c.Seq = "client-1", seq
		return c
	}
	first := a.do(create(1))
	if first.Code != CodeOK {
		t.Fatal(first)
	}
	// The client did not see the answer and retries: without sessions the
	// retry would fail its precondition; with them it gets the original
	// result and nothing is applied again.
	retry := a.do(create(1))
	if retry != first {
		t.Fatalf("retry returned %+v, want the original %+v", retry, first)
	}
	if r := a.do(create(0 + 1)); r != first {
		t.Fatal("second retry")
	}
	if it := mustGet(t, a.f, "t", "k", "seq1"); it.Version != first.Version {
		t.Fatal("retry was applied again")
	}
	next := put("t", "k", "seq3")
	next.ClientID, next.Seq = "client-1", 3
	if r := a.do(next); r.Code != CodeOK {
		t.Fatal(r)
	}
	old := put("t", "k", "late")
	old.ClientID, old.Seq = "client-1", 2
	if r := a.do(old); r.Code != CodeStaleSequence {
		t.Fatalf("out-of-date request: %+v", r)
	}
	other := create(1)
	other.Principal = "mallory" // same client ID, different principal
	if r := a.do(other); r.Code != CodePreconditionFailed {
		t.Fatalf("sessions must be scoped to the principal: %+v", r)
	}
}

func TestSessionEviction(t *testing.T) {
	a := newApplier()
	for i := range 3 {
		c := put("t", fmt.Sprint("k", i), "v")
		c.ClientID, c.Seq, c.Limits = fmt.Sprint("c", i), 1, Limits{MaxSessions: 2}
		a.do(c)
	}
	if n := a.f.Summary().Sessions; n != 2 {
		t.Fatalf("%d sessions, want 2", n)
	}
}

func TestEphemeralTenants(t *testing.T) {
	a := newApplier()
	play := func(tenant string, at int64) *Command {
		c := put(tenant, "k", "v")
		c.Ephemeral, c.TimeMS, c.Limits = true, at, Limits{MaxEphemeralTenant: 2}
		return c
	}
	a.do(play("play-1", 1000))
	a.do(play("play-2", 2000))
	a.do(put("durable", "k", "v"))
	a.do(play("play-3", 3000)) // evicts play-1, the least recently written
	if _, ok := a.f.Get("play-1", "k"); ok {
		t.Fatal("LRU eviction did not happen")
	}
	a.do(&Command{Op: OpExpireTenants, Principal: "system", CutoffMS: 2500, TimeMS: 4000})
	if _, ok := a.f.Get("play-2", "k"); ok {
		t.Fatal("idle playground tenant did not expire")
	}
	mustGet(t, a.f, "play-3", "k", "v")
	mustGet(t, a.f, "durable", "k", "v")
}

func TestChaosGuardrails(t *testing.T) {
	a := newApplier()
	chaos := func(at int64) *Command {
		return &Command{Op: OpChaos, Principal: "demo:x", TimeMS: at,
			Chaos: &Chaos{Action: ChaosCrash, Target: "node1", DurationMS: 10_000, CooldownMS: 5_000}}
	}
	if r := a.do(chaos(1_000)); r.Code != CodeOK {
		t.Fatal(r)
	}
	if r := a.do(chaos(5_000)); r.Code != CodeRejected {
		t.Fatal("second fault while one is active")
	}
	if r := a.do(chaos(13_000)); r.Code != CodeRejected {
		t.Fatal("fault during the cooldown")
	}
	if r := a.do(chaos(16_001)); r.Code != CodeOK {
		t.Fatal("fault after the cooldown")
	}
}

func TestUndecodableEntriesAreRejectedIdentically(t *testing.T) {
	f1, f2 := NewFSM(), NewFSM()
	ent := raft.Entry{Index: 1, Term: 1, Data: []byte{0xde, 0xad}}
	_, r1 := f1.Apply(ent)
	_, r2 := f2.Apply(ent)
	if r1.Code != CodeInvalid || r1 != r2 {
		t.Fatalf("got %+v and %+v", r1, r2)
	}
	_, d1 := f1.Digest()
	_, d2 := f2.Digest()
	if d1 != d2 {
		t.Fatal("digests diverged")
	}
}

// randomWorkload produces a deterministic mix of every operation.
func randomWorkload(seed uint64, n int) []*Command {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	tenants := []string{"acme", "globex", "play-1", "play-2"}
	var out []*Command
	for i := range n {
		tn := tenants[rng.IntN(len(tenants))]
		key := fmt.Sprintf("k/%d", rng.IntN(20))
		var c *Command
		switch rng.IntN(5) {
		case 0, 1:
			c = put(tn, key, fmt.Sprint("v", i))
		case 2:
			c = del(tn, key)
		case 3:
			c = &Command{Op: OpTxn, Principal: "p", Tenant: tn, Txn: &Txn{
				Conds: []TxnCond{{Key: key, Cond: Cond{Kind: CondExists}}},
				Ops:   []TxnOp{{Op: OpPut, Key: key + "/x", Value: []byte("t")}, {Op: OpDelete, Key: key}},
			}}
		case 4:
			c = put(tn, key, "cas")
			c.Cond = Cond{Kind: CondVersion, Version: uint64(rng.IntN(i + 1))}
		}
		c.Ephemeral = tn[:4] == "play"
		c.Limits = Limits{MaxKeys: 15, MaxEphemeralTenant: 1, MaxSessions: 3}
		if rng.IntN(3) == 0 {
			c.ClientID, c.Seq = fmt.Sprint("c", rng.IntN(5)), uint64(i+1)
		}
		out = append(out, c)
	}
	return out
}

func sameState(t *testing.T, a, b *FSM) {
	t.Helper()
	ia, da := a.Digest()
	ib, db := b.Digest()
	if ia != ib || da != db {
		t.Fatalf("digest mismatch: %d/%x vs %d/%x", ia, da[:6], ib, db[:6])
	}
	sa, sb := a.Summary(), b.Summary()
	if fmt.Sprint(sa) != fmt.Sprint(sb) {
		t.Fatalf("summaries differ:\n%+v\n%+v", sa, sb)
	}
	if !bytes.Equal(a.Capture().Encode(), b.Capture().Encode()) {
		t.Fatal("snapshots of identical states differ")
	}
}

// TestSnapshotRestoreIsExact applies a random workload, snapshots midway,
// restores the snapshot into a fresh state machine, applies the rest to
// both, and requires identical states (digest, counters and bytes).
func TestSnapshotRestoreIsExact(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		cmds := randomWorkload(seed, 400)
		a := newApplier()
		for _, c := range cmds[:200] {
			a.do(c)
		}
		snap := a.f.Capture().Encode()
		if !bytes.Equal(snap, a.f.Capture().Encode()) {
			t.Fatal("snapshot encoding is not deterministic")
		}
		b := &applier{f: NewFSM(), idx: a.idx}
		if err := b.f.Restore(snap); err != nil {
			t.Fatalf("seed %d: restore: %v", seed, err)
		}
		sameState(t, a.f, b.f)
		for _, c := range cmds[200:] {
			ra, rb := a.do(c), b.do(c)
			if ra != rb {
				t.Fatalf("seed %d: results diverged: %+v vs %+v", seed, ra, rb)
			}
		}
		sameState(t, a.f, b.f)
	}
}

func TestValidateKey(t *testing.T) {
	good := []string{"a", "a/b", "user:42/profile", "日本/東京", "with space", "x.y"}
	bad := []string{"", "/a", "a/", "a//b", "a/./b", "a/../b", "..", ".", "a\x00b", "a\nb", "a\\b", "\x7f", "\u0085", string([]byte{0xff})}
	for _, k := range good {
		if err := ValidateKey(k); err != nil {
			t.Errorf("ValidateKey(%q) = %v", k, err)
		}
	}
	for _, k := range bad {
		if err := ValidateKey(k); err == nil {
			t.Errorf("ValidateKey(%q) accepted", k)
		}
	}
	if ValidateKey(string(bytes.Repeat([]byte("a"), MaxKeyLen+1))) == nil {
		t.Error("over-long key accepted")
	}
	for _, tn := range []string{"", "a/b", "a b", "ä", string(bytes.Repeat([]byte("a"), MaxTenantLen+1))} {
		if ValidateTenant(tn) == nil {
			t.Errorf("ValidateTenant(%q) accepted", tn)
		}
	}
}

func FuzzDecodeCommand(f *testing.F) {
	for _, c := range randomWorkload(7, 20) {
		c.TimeMS = 1
		f.Add(c.Encode())
	}
	f.Add((&Command{Op: OpChaos, Chaos: &Chaos{Action: ChaosIsolate, Target: "n1", DurationMS: 5}}).Encode())
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := DecodeCommand(data)
		if err != nil {
			return
		}
		again, err := DecodeCommand(c.Encode())
		if err != nil {
			t.Fatalf("re-decoding a valid command failed: %v", err)
		}
		if !bytes.Equal(again.Encode(), c.Encode()) {
			t.Fatal("encoding is not stable")
		}
	})
}

func FuzzRestore(f *testing.F) {
	a := newApplier()
	for _, c := range randomWorkload(3, 50) {
		a.do(c)
	}
	f.Add(a.f.Capture().Encode())
	f.Add(NewFSM().Capture().Encode())
	f.Fuzz(func(t *testing.T, data []byte) {
		fsm := NewFSM()
		if err := fsm.Restore(data); err != nil {
			return
		}
		// Whatever was accepted must round-trip.
		again := NewFSM()
		if err := again.Restore(fsm.Capture().Encode()); err != nil {
			t.Fatalf("restoring a re-encoded snapshot failed: %v", err)
		}
	})
}
