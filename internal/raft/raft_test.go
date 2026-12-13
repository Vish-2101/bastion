package raft

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
)

// testNet drives Raft cores over a deterministic in-memory network. Ready
// is processed in the order a real node uses: persist (a no-op here), then
// send, then apply.
type testNet struct {
	t       *testing.T
	ids     []string
	nodes   map[string]*Raft
	cut     map[string]bool // isolated nodes: their traffic is dropped
	applied map[string][]string
	reads   map[string][]ReadState
}

func newTestNet(t *testing.T, n int, preVote bool) *testNet {
	t.Helper()
	tn := &testNet{t: t, nodes: map[string]*Raft{}, cut: map[string]bool{},
		applied: map[string][]string{}, reads: map[string][]ReadState{}}
	for i := range n {
		tn.ids = append(tn.ids, fmt.Sprintf("n%d", i+1))
	}
	for i, id := range tn.ids {
		r, err := New(Config{ID: id, Peers: tn.ids, ElectionTick: 10, HeartbeatTick: 1,
			PreVote: preVote, CheckQuorum: true, Seed: uint64(i + 1)})
		if err != nil {
			t.Fatal(err)
		}
		tn.nodes[id] = r
	}
	return tn
}

func (tn *testNet) settle() {
	for range 10_000 {
		progress := false
		for _, id := range tn.ids {
			r := tn.nodes[id]
			if !r.HasReady() {
				continue
			}
			progress = true
			rd := r.Ready()
			msgs := rd.Messages
			for _, e := range rd.CommittedEntries {
				if e.Data != nil {
					tn.applied[id] = append(tn.applied[id], string(e.Data))
				}
			}
			tn.reads[id] = append(tn.reads[id], rd.ReadStates...)
			r.Advance(rd)
			for _, m := range msgs {
				if tn.cut[m.From] || tn.cut[m.To] {
					continue
				}
				_ = tn.nodes[m.To].Step(m)
			}
		}
		if !progress {
			return
		}
	}
	tn.t.Fatal("network did not settle")
}

func (tn *testNet) tick(n int) {
	for range n {
		for _, id := range tn.ids {
			tn.nodes[id].Tick()
		}
		tn.settle()
	}
}

func (tn *testNet) leaders() []string {
	var out []string
	for _, id := range tn.ids {
		if tn.nodes[id].State() == StateLeader {
			out = append(out, id)
		}
	}
	return out
}

// elect makes id campaign and requires it to win.
func (tn *testNet) elect(id string) {
	tn.t.Helper()
	if err := tn.nodes[id].Step(Message{Type: MsgHup}); err != nil {
		tn.t.Fatal(err)
	}
	tn.settle()
	if tn.nodes[id].State() != StateLeader {
		tn.t.Fatalf("%s did not become leader (state %s)", id, tn.nodes[id].State())
	}
}

func (tn *testNet) propose(id string, data ...string) {
	tn.t.Helper()
	for _, d := range data {
		if _, _, err := tn.nodes[id].Propose([]byte(d)); err != nil {
			tn.t.Fatalf("propose on %s: %v", id, err)
		}
	}
	tn.settle()
}

func TestElectionPicksExactlyOneLeader(t *testing.T) {
	for _, preVote := range []bool{false, true} {
		tn := newTestNet(t, 5, preVote)
		tn.tick(60)
		ls := tn.leaders()
		if len(ls) != 1 {
			t.Fatalf("preVote=%v: leaders %v", preVote, ls)
		}
		for _, id := range tn.ids {
			if tn.nodes[id].Lead() != ls[0] || tn.nodes[id].Term() != tn.nodes[ls[0]].Term() {
				t.Fatalf("%s follows %q in term %d", id, tn.nodes[id].Lead(), tn.nodes[id].Term())
			}
		}
	}
}

func TestReplicationAppliesInOrderEverywhere(t *testing.T) {
	tn := newTestNet(t, 3, true)
	tn.elect("n1")
	tn.propose("n1", "a", "b", "c")
	for _, id := range tn.ids {
		if got := tn.applied[id]; !slices.Equal(got, []string{"a", "b", "c"}) {
			t.Fatalf("%s applied %v", id, got)
		}
	}
	if _, _, err := tn.nodes["n2"].Propose([]byte("x")); err != ErrProposalDropped {
		t.Fatalf("a follower must refuse proposals (the server forwards them), got %v", err)
	}
}

func TestMinorityCannotCommit(t *testing.T) {
	tn := newTestNet(t, 3, true)
	tn.elect("n1")
	tn.cut["n2"], tn.cut["n3"] = true, true
	tn.propose("n1", "lonely")
	for _, id := range tn.ids {
		if len(tn.applied[id]) != 0 {
			t.Fatalf("%s applied %v without a quorum", id, tn.applied[id])
		}
	}
}

// A partitioned leader's uncommitted entries are discarded when it rejoins,
// and committed entries are never lost.
func TestRejoiningLeaderDiscardsUncommittedSuffix(t *testing.T) {
	tn := newTestNet(t, 3, true)
	tn.elect("n1")
	tn.propose("n1", "committed-1")
	tn.cut["n1"] = true
	tn.propose("n1", "doomed-1", "doomed-2") // cannot commit
	tn.tick(50)                              // n2 or n3 takes over
	var newLeader string
	for _, id := range []string{"n2", "n3"} {
		if tn.nodes[id].State() == StateLeader {
			newLeader = id
		}
	}
	if newLeader == "" {
		t.Fatal("the majority did not elect a new leader")
	}
	if tn.nodes["n1"].State() == StateLeader {
		t.Fatal("CheckQuorum should have made the isolated leader step down")
	}
	tn.propose(newLeader, "committed-2")
	delete(tn.cut, "n1")
	tn.tick(20)
	want := []string{"committed-1", "committed-2"}
	for _, id := range tn.ids {
		if got := tn.applied[id]; !slices.Equal(got, want) {
			t.Fatalf("%s applied %v, want %v", id, got, want)
		}
	}
}

// With PreVote, a partitioned node does not inflate its term, so when it
// returns it cannot depose a healthy leader.
func TestPreVotePreventsDisruptionByRejoiningNode(t *testing.T) {
	tn := newTestNet(t, 3, true)
	tn.elect("n1")
	tn.propose("n1", "x")
	term := tn.nodes["n1"].Term()
	tn.cut["n3"] = true
	tn.tick(100)
	if got := tn.nodes["n3"].Term(); got != term {
		t.Fatalf("isolated node's term went from %d to %d", term, got)
	}
	delete(tn.cut, "n3")
	tn.tick(20)
	if tn.nodes["n1"].State() != StateLeader || tn.nodes["n1"].Term() != term {
		t.Fatalf("leader was disrupted: state %s term %d", tn.nodes["n1"].State(), tn.nodes["n1"].Term())
	}
	if tn.nodes["n3"].Lead() != "n1" {
		t.Fatalf("n3 did not rejoin under n1 (lead %q)", tn.nodes["n3"].Lead())
	}
}

// Without PreVote the same partition inflates the isolated node's term;
// this is the failure mode PreVote exists to prevent.
func TestWithoutPreVoteTermsInflate(t *testing.T) {
	tn := newTestNet(t, 3, false)
	tn.elect("n1")
	term := tn.nodes["n1"].Term()
	tn.cut["n3"] = true
	tn.tick(100)
	if tn.nodes["n3"].Term() <= term+1 {
		t.Fatalf("expected the isolated node to campaign repeatedly, term %d", tn.nodes["n3"].Term())
	}
}

func TestReadIndex(t *testing.T) {
	tn := newTestNet(t, 3, true)
	tn.elect("n1")
	tn.propose("n1", "a", "b")
	commit := tn.nodes["n1"].log.committed

	if err := tn.nodes["n1"].ReadIndex([]byte("leader-read")); err != nil {
		t.Fatal(err)
	}
	tn.settle()
	if rs := tn.reads["n1"]; len(rs) != 1 || string(rs[0].RequestCtx) != "leader-read" || rs[0].Index != commit {
		t.Fatalf("leader read states %+v (commit %d)", rs, commit)
	}

	// A follower's read is confirmed by the leader.
	if err := tn.nodes["n2"].ReadIndex([]byte("follower-read")); err != nil {
		t.Fatal(err)
	}
	tn.settle()
	if rs := tn.reads["n2"]; len(rs) != 1 || rs[0].Index != commit {
		t.Fatalf("follower read states %+v", rs)
	}

	// A leader cut off from the quorum must not answer reads: another
	// leader may already be accepting writes.
	tn.cut["n1"] = true
	_ = tn.nodes["n1"].ReadIndex([]byte("stale-read"))
	tn.tick(30)
	for _, rs := range tn.reads["n1"] {
		if bytes.Equal(rs.RequestCtx, []byte("stale-read")) {
			t.Fatal("isolated leader served a read")
		}
	}
}

func TestProposalsBeyondUncommittedLimitAreDropped(t *testing.T) {
	ids := []string{"n1", "n2", "n3"}
	r, err := New(Config{ID: "n1", Peers: ids, ElectionTick: 10, HeartbeatTick: 1, MaxUncommittedBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	r.becomeCandidate()
	r.becomeLeader()
	var dropped bool
	for range 10 {
		if _, _, err := r.Propose(bytes.Repeat([]byte("x"), 30)); err == ErrProposalDropped {
			dropped = true
		}
	}
	if !dropped {
		t.Fatal("a leader without a quorum must stop buffering proposals")
	}
}

func TestMessagesFromUnknownPeersAreIgnored(t *testing.T) {
	tn := newTestNet(t, 3, true)
	tn.elect("n1")
	term := tn.nodes["n2"].Term()
	// A forged vote request from a node outside the cluster, with a huge term.
	_ = tn.nodes["n2"].Step(Message{Type: MsgVote, From: "intruder", To: "n2", Term: term + 100, Index: 1 << 40, LogTerm: term + 100})
	tn.settle()
	if tn.nodes["n2"].Term() != term {
		t.Fatalf("a message from an unknown node changed the term to %d", tn.nodes["n2"].Term())
	}
}

func TestCodecRoundTrip(t *testing.T) {
	msgs := []Message{
		{Type: MsgApp, From: "n1", To: "n2", Term: 3, LogTerm: 2, Index: 41, Commit: 40,
			Entries: []Entry{{Term: 3, Index: 42, Data: []byte("x")}, {Term: 3, Index: 43}}},
		{Type: MsgAppResp, From: "n2", To: "n1", Term: 3, Index: 43, Reject: true, RejectHint: 39},
		{Type: MsgHeartbeat, From: "n1", To: "n3", Term: 3, Commit: 43, Context: []byte("read-1")},
		{Type: MsgSnap, From: "n1", To: "n3", Term: 3, Snapshot: &Snapshot{Meta: SnapshotMeta{Index: 40, Term: 2}, Data: []byte("state")}},
	}
	got, err := DecodeBatch(EncodeBatch(msgs))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != fmt.Sprint(msgs) {
		t.Fatalf("round trip changed messages:\n%v\n%v", got, msgs)
	}
	// A no-op entry (nil data) stays distinguishable from an empty one.
	if got[0].Entries[1].Data != nil {
		t.Fatal("no-op entry lost its nil data")
	}
}

func FuzzDecodeBatch(f *testing.F) {
	f.Add(EncodeBatch([]Message{{Type: MsgVote, From: "n1", To: "n2", Term: 1}}))
	f.Add(EncodeBatch([]Message{{Type: MsgApp, From: "n1", To: "n2", Entries: []Entry{{Index: 1, Term: 1, Data: []byte("d")}}}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		msgs, err := DecodeBatch(data)
		if err != nil {
			return
		}
		again, err := DecodeBatch(EncodeBatch(msgs))
		if err != nil || fmt.Sprint(again) != fmt.Sprint(msgs) {
			t.Fatalf("accepted batch does not round-trip: %v", err)
		}
	})
}
