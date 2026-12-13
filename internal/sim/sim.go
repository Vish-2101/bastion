// Package sim is a deterministic simulator for a Bastion cluster.
//
// It runs N Raft cores, their key-value state machines and a set of clients
// in a single goroutine against a simulated clock and network. Every source
// of nondeterminism (message delays, drops, duplicates, partitions, crashes,
// election timeouts, client choices) comes from one seeded PRNG, so any
// failure can be replayed exactly from its seed.
//
// While it runs, the simulator checks Raft's safety properties: at most one
// leader per term, and every replica applies the same entry at each index.
// At the end it checks that the clients' history is linearizable.
package sim

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"github.com/Vish-2101/bastion/internal/kv"
	"github.com/Vish-2101/bastion/internal/linearizability"
	"github.com/Vish-2101/bastion/internal/raft"
	"github.com/Vish-2101/bastion/internal/wire"
)

// Options configures a run.
type Options struct {
	Seed          uint64
	Nodes         int
	Clients       int
	Keys          int
	DurationMS    int64 // simulated time with faults
	DropRate      float64
	DupRate       float64
	MaxDelayMS    int64
	Faults        bool
	SnapshotEvery uint64 // compact after this many applied entries (0: never)
	// CheckCodec round-trips every message through the wire codec.
	CheckCodec bool
	// UnsafeStaleReads serves reads from local state without ReadIndex.
	// It is a deliberately injected bug, used to prove the checker catches
	// stale reads.
	UnsafeStaleReads bool
	// UnsafeNoDedup gives every retry a fresh session sequence, so retried
	// writes may apply twice. Also a deliberately injected bug.
	UnsafeNoDedup bool
}

// DefaultOptions returns a demanding but fast configuration.
func DefaultOptions(seed uint64) Options {
	return Options{
		Seed:          seed,
		Nodes:         5,
		Clients:       6,
		Keys:          3,
		DurationMS:    8000,
		DropRate:      0.05,
		DupRate:       0.02,
		MaxDelayMS:    12,
		Faults:        true,
		SnapshotEvery: 40,
		CheckCodec:    true,
	}
}

// Report summarizes a run.
type Report struct {
	Seed          uint64
	Ops           int
	Elections     int
	Crashes       int
	Partitions    int
	Snapshots     int
	SnapshotsSent int
	Linearizable  linearizability.Result
	Violations    []string
	Pending       int
}

const tickMS = 10

type envelope struct {
	at  int64
	seq uint64
	msg raft.Message
	// client traffic
	toClient int // >0: response to client toClient-1
	toNode   string
	req      *request
	resp     *response
}

type request struct {
	client  int
	attempt uint64
	op      linearizability.KVInput
	seq     uint64 // session sequence for writes
}

type response struct {
	attempt uint64
	ok      bool // false: retry elsewhere
	leader  string
	out     linearizability.KVOutput
}

type disk struct {
	hs      raft.HardState
	snap    raft.Snapshot
	entries []raft.Entry
}

func (d *disk) Snapshot() (raft.Snapshot, error) {
	if d.snap.IsEmpty() {
		return raft.Snapshot{}, raft.ErrSnapshotTemporarilyUnavailable
	}
	return d.snap, nil
}

type pendingRead struct {
	req   *request
	index uint64
	ready bool
}

type node struct {
	id        string
	alive     bool
	group     int // partition group
	r         *raft.Raft
	fsm       *kv.FSM
	disk      *disk
	writes    map[uint64]*request // by command ID
	writeIdx  map[uint64]uint64   // command ID -> proposed index
	reads     map[string]*pendingRead
	readOrder []string
	nextRead  uint64
}

type client struct {
	id       int
	busy     bool
	req      *request
	callTime int64
	sentAt   int64
	target   string
	seq      uint64
	opCount  int
}

// Sim is one simulation run.
type Sim struct {
	opts    Options
	rng     *rand.Rand
	now     int64
	clock   int64 // logical clock for history timestamps
	ids     []string
	nodes   map[string]*node
	clients []*client
	net     []envelope
	seq     uint64
	attempt uint64
	history []linearizability.Operation
	report  Report
	leaders map[uint64]string
	applied map[uint64][32]byte
	stopOps bool
}

// Run executes a simulation and returns its report.
func Run(opts Options) Report {
	s := &Sim{
		opts: opts,
		// #nosec G404 -- the simulator must be deterministic for a given seed
		rng:     rand.New(rand.NewPCG(opts.Seed, opts.Seed^0x5eed)),
		nodes:   make(map[string]*node),
		leaders: make(map[uint64]string),
		applied: make(map[uint64][32]byte),
	}
	s.report.Seed = opts.Seed
	for i := 1; i <= opts.Nodes; i++ {
		id := "n" + strconv.Itoa(i)
		s.ids = append(s.ids, id)
		s.nodes[id] = &node{id: id, disk: &disk{}}
	}
	for _, id := range s.ids {
		s.start(s.nodes[id])
	}
	for i := range opts.Clients {
		s.clients = append(s.clients, &client{id: i})
	}

	end := opts.DurationMS
	for s.now = 0; s.now < end; s.now++ {
		s.step(true)
	}
	// Heal everything, restart crashed nodes, and let pending operations
	// finish without starting new ones.
	s.stopOps = true
	for _, id := range s.ids {
		n := s.nodes[id]
		n.group = 0
		if !n.alive {
			s.start(n)
		}
	}
	drainEnd := s.now + 20000
	for ; s.now < drainEnd && s.busyClients() > 0; s.now++ {
		s.step(false)
	}
	s.report.Pending = s.busyClients()
	s.report.Ops = len(s.history)
	if s.report.Pending > 0 {
		s.violation("%d client operations never completed after healing", s.report.Pending)
	}
	s.report.Linearizable = linearizability.Check(linearizability.KVModel, s.history, 30*time.Second)
	if s.report.Linearizable != linearizability.Ok {
		s.violation("history is not linearizable (%s)", s.report.Linearizable)
	}
	return s.report
}

func (s *Sim) violation(format string, args ...any) {
	s.report.Violations = append(s.report.Violations, fmt.Sprintf("t=%dms: ", s.now)+fmt.Sprintf(format, args...))
}

func (s *Sim) busyClients() int {
	n := 0
	for _, c := range s.clients {
		if c.busy {
			n++
		}
	}
	return n
}

func (s *Sim) start(n *node) {
	d := n.disk
	cfg := raft.Config{
		ID:            n.id,
		Peers:         s.ids,
		ElectionTick:  10,
		HeartbeatTick: 1,
		MaxSizePerMsg: 4096,
		CheckQuorum:   true,
		PreVote:       true,
		Seed:          s.rng.Uint64(),
		HardState:     d.hs,
		SnapshotMeta:  d.snap.Meta,
		Entries:       slices.Clone(d.entries),
		Applied:       d.snap.Meta.Index,
		Snapshots:     d,
	}
	r, err := raft.New(cfg)
	if err != nil {
		s.violation("node %s failed to restart: %v", n.id, err)
		return
	}
	n.r = r
	n.fsm = kv.NewFSM()
	if !d.snap.IsEmpty() {
		if err := n.fsm.Restore(d.snap.Data); err != nil {
			s.violation("node %s failed to restore snapshot: %v", n.id, err)
		}
	}
	n.alive = true
	n.writes = make(map[uint64]*request)
	n.writeIdx = make(map[uint64]uint64)
	n.reads = make(map[string]*pendingRead)
	n.readOrder = nil
}

func (s *Sim) crash(n *node) {
	n.alive = false
	n.r = nil
	n.fsm = nil
	n.writes = nil
	n.writeIdx = nil
	n.reads = nil
	n.readOrder = nil
	s.report.Crashes++
}

func (s *Sim) tick() int64 {
	s.clock++
	return s.clock
}

func (s *Sim) step(faults bool) {
	if faults && s.opts.Faults {
		s.maybeInjectFault()
	}
	s.deliver()
	if s.now%tickMS == 0 {
		for _, id := range s.ids {
			if n := s.nodes[id]; n.alive {
				n.r.Tick()
			}
		}
	}
	s.runClients()
	for _, id := range s.ids {
		if n := s.nodes[id]; n.alive {
			s.processReady(n)
		}
	}
}

func (s *Sim) maybeInjectFault() {
	if s.now%200 != 0 || s.rng.Float64() > 0.35 {
		return
	}
	alive := 0
	for _, id := range s.ids {
		if s.nodes[id].alive {
			alive++
		}
	}
	maxDown := (len(s.ids) - 1) / 2
	switch s.rng.IntN(5) {
	case 0: // crash a node, keeping a quorum alive most of the time
		if len(s.ids)-alive < maxDown || s.rng.IntN(10) == 0 {
			n := s.nodes[s.ids[s.rng.IntN(len(s.ids))]]
			if n.alive {
				s.crash(n)
			}
		}
	case 1: // restart a crashed node
		for _, id := range s.ids {
			if n := s.nodes[id]; !n.alive {
				s.start(n)
				break
			}
		}
	case 2: // random partition into two groups
		for _, id := range s.ids {
			s.nodes[id].group = s.rng.IntN(2)
		}
		s.report.Partitions++
	case 3: // isolate the current leader
		for _, id := range s.ids {
			n := s.nodes[id]
			n.group = 0
			if n.alive && n.r.State() == raft.StateLeader {
				n.group = 1
			}
		}
		s.report.Partitions++
	case 4: // heal
		for _, id := range s.ids {
			s.nodes[id].group = 0
		}
	}
}

func (s *Sim) enqueue(env envelope, maxDelay int64) {
	s.seq++
	env.seq = s.seq
	env.at = s.now + 1 + s.rng.Int64N(max(maxDelay, 1))
	s.net = append(s.net, env)
}

func (s *Sim) connected(a, b string) bool {
	na, nb := s.nodes[a], s.nodes[b]
	return na.alive && nb.alive && na.group == nb.group
}

func (s *Sim) sendRaft(m raft.Message) {
	if s.opts.CheckCodec {
		m = roundTrip(m)
	}
	if !s.connected(m.From, m.To) || s.rng.Float64() < s.opts.DropRate {
		s.reportSnapshot(m, false)
		return
	}
	s.enqueue(envelope{msg: m}, s.opts.MaxDelayMS)
	if m.Type != raft.MsgSnap && s.rng.Float64() < s.opts.DupRate {
		s.enqueue(envelope{msg: m}, s.opts.MaxDelayMS*3)
	}
}

func (s *Sim) reportSnapshot(m raft.Message, ok bool) {
	if m.Type != raft.MsgSnap {
		return
	}
	if from := s.nodes[m.From]; from.alive {
		from.r.ReportSnapshot(m.To, ok)
	}
}

func roundTrip(m raft.Message) raft.Message {
	b := raft.EncodeBatch([]raft.Message{m})
	out, err := raft.DecodeBatch(b)
	if err != nil || len(out) != 1 {
		panic(fmt.Sprintf("codec round trip failed: %v", err))
	}
	return out[0]
}

func (s *Sim) deliver() {
	due := s.net[:0:0]
	rest := s.net[:0:0]
	for _, env := range s.net {
		if env.at <= s.now {
			due = append(due, env)
		} else {
			rest = append(rest, env)
		}
	}
	s.net = rest
	slices.SortFunc(due, func(a, b envelope) int {
		if c := cmp.Compare(a.at, b.at); c != 0 {
			return c
		}
		return cmp.Compare(a.seq, b.seq)
	})
	for _, env := range due {
		switch {
		case env.req != nil:
			s.handleRequest(env.toNode, env.req)
		case env.resp != nil:
			s.handleResponse(s.clients[env.toClient-1], env.resp)
		default:
			m := env.msg
			if !s.connected(m.From, m.To) {
				s.reportSnapshot(m, false)
				continue
			}
			_ = s.nodes[m.To].r.Step(m)
			s.reportSnapshot(m, true)
		}
	}
}

func (s *Sim) processReady(n *node) {
	for n.alive && n.r.HasReady() {
		rd := n.r.Ready()
		if rd.SoftState != nil && rd.SoftState.State == raft.StateLeader {
			term := n.r.Term()
			if other, ok := s.leaders[term]; ok && other != n.id {
				s.violation("election safety: %s and %s both leaders in term %d", other, n.id, term)
			}
			s.leaders[term] = n.id
			s.report.Elections++
		}
		if rd.SoftState != nil && rd.SoftState.State != raft.StateLeader {
			s.failWrites(n)
		}
		// 1. Persist.
		d := n.disk
		if rd.Snapshot != nil {
			d.snap = raft.Snapshot{Meta: rd.Snapshot.Meta, Data: rd.Snapshot.Data}
			d.entries = nil
		}
		if !rd.HardState.IsEmpty() {
			d.hs = rd.HardState
		}
		if len(rd.Entries) > 0 {
			first := rd.Entries[0].Index
			keep := 0
			for keep < len(d.entries) && d.entries[keep].Index < first {
				keep++
			}
			d.entries = append(slices.Clone(d.entries[:keep]), rd.Entries...)
		}
		// 2. Send.
		for _, m := range rd.Messages {
			s.sendRaft(m)
		}
		// 3. Apply.
		if rd.Snapshot != nil {
			if err := n.fsm.Restore(rd.Snapshot.Data); err != nil {
				s.violation("node %s: restore failed: %v", n.id, err)
			}
			s.report.SnapshotsSent++
		}
		for _, ent := range rd.CommittedEntries {
			s.applyEntry(n, ent)
		}
		for _, rs := range rd.ReadStates {
			if pr, ok := n.reads[string(rs.RequestCtx)]; ok {
				pr.index = rs.Index
				pr.ready = true
			}
		}
		n.r.Advance(rd)
	}
	if !n.alive {
		return
	}
	s.serveReads(n)
	s.maybeSnapshot(n)
}

func (s *Sim) applyEntry(n *node, ent raft.Entry) {
	h := sha256.New()
	var hdr [8]byte
	binary.LittleEndian.PutUint64(hdr[:], ent.Term)
	h.Write(hdr[:])
	h.Write(ent.Data)
	var sum [32]byte
	h.Sum(sum[:0])
	if prev, ok := s.applied[ent.Index]; ok && prev != sum {
		s.violation("state machine safety: node %s applied a different entry at index %d", n.id, ent.Index)
	}
	s.applied[ent.Index] = sum

	cmd, res := n.fsm.Apply(ent)
	if cmd == nil {
		return
	}
	req, ok := n.writes[cmd.ID]
	if !ok {
		return
	}
	delete(n.writes, cmd.ID)
	delete(n.writeIdx, cmd.ID)
	out := linearizability.KVOutput{OK: res.Code == kv.CodeOK, Version: res.Version}
	s.respond(req, &response{attempt: req.attempt, ok: true, out: out})
}

// failWrites fails pending writes when the node loses leadership. The
// outcome is unknown, so clients retry with the same session sequence and
// rely on deduplication for exactly-once semantics.
func (s *Sim) failWrites(n *node) {
	ids := make([]uint64, 0, len(n.writes))
	for id := range n.writes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		req := n.writes[id]
		s.respond(req, &response{attempt: req.attempt, ok: false})
	}
	clear(n.writes)
	clear(n.writeIdx)
}

func (s *Sim) serveReads(n *node) {
	applied, _ := n.fsm.Applied()
	kept := n.readOrder[:0]
	for _, ctx := range n.readOrder {
		pr := n.reads[ctx]
		if pr == nil {
			continue
		}
		if !pr.ready || pr.index > applied {
			kept = append(kept, ctx)
			continue
		}
		delete(n.reads, ctx)
		it, found := n.fsm.Get("sim", pr.req.op.Key)
		out := linearizability.KVOutput{Found: found}
		if found {
			out.Value = string(it.Value)
			out.Version = it.Version
		}
		s.respond(pr.req, &response{attempt: pr.req.attempt, ok: true, out: out})
	}
	n.readOrder = kept
}

func (s *Sim) maybeSnapshot(n *node) {
	if s.opts.SnapshotEvery == 0 {
		return
	}
	applied, _ := n.fsm.Applied()
	if applied < n.disk.snap.Meta.Index+s.opts.SnapshotEvery {
		return
	}
	img := n.fsm.Capture()
	meta := raft.SnapshotMeta{Index: img.AppliedIndex, Term: img.AppliedTerm}
	n.disk.snap = raft.Snapshot{Meta: meta, Data: img.Encode()}
	keep := 0
	for keep < len(n.disk.entries) && n.disk.entries[keep].Index <= meta.Index {
		keep++
	}
	n.disk.entries = slices.Clone(n.disk.entries[keep:])
	if err := n.r.Compact(meta.Index); err != nil {
		s.violation("node %s: compact failed: %v", n.id, err)
	}
	s.report.Snapshots++
}

func (s *Sim) respond(req *request, resp *response) {
	s.enqueue(envelope{toClient: req.client + 1, resp: resp}, s.opts.MaxDelayMS)
}

func (s *Sim) handleRequest(nodeID string, req *request) {
	n := s.nodes[nodeID]
	if !n.alive {
		return // the client times out and retries
	}
	if req.op.Op == "get" {
		if s.opts.UnsafeStaleReads {
			it, found := n.fsm.Get("sim", req.op.Key)
			out := linearizability.KVOutput{Found: found}
			if found {
				out.Value, out.Version = string(it.Value), it.Version
			}
			s.respond(req, &response{attempt: req.attempt, ok: true, out: out})
			return
		}
		s.nextReadCtx(n, req)
		return
	}
	if n.r.State() != raft.StateLeader {
		s.respond(req, &response{attempt: req.attempt, ok: false, leader: n.r.Lead()})
		return
	}
	cmd := &kv.Command{
		ID:        s.rng.Uint64(),
		TimeMS:    s.now,
		Principal: "sim",
		Tenant:    "sim",
		ClientID:  "c" + strconv.Itoa(req.client),
		Seq:       req.seq,
		Key:       req.op.Key,
		Limits:    kv.Limits{MaxSessions: 1000},
	}
	switch req.op.Op {
	case "put":
		cmd.Op = kv.OpPut
		cmd.Value = []byte(req.op.Value)
	case "delete":
		cmd.Op = kv.OpDelete
	case "cas":
		cmd.Op = kv.OpPut
		cmd.Value = []byte(req.op.Value)
		if req.op.Expect == 0 {
			cmd.Cond = kv.Cond{Kind: kv.CondNotExists}
		} else {
			cmd.Cond = kv.Cond{Kind: kv.CondVersion, Version: req.op.Expect}
		}
	}
	index, _, err := n.r.Propose(cmd.Encode())
	if err != nil {
		s.respond(req, &response{attempt: req.attempt, ok: false, leader: n.r.Lead()})
		return
	}
	n.writes[cmd.ID] = req
	n.writeIdx[cmd.ID] = index
}

func (s *Sim) nextReadCtx(n *node, req *request) {
	n.nextRead++
	e := wire.NewEncoder(16)
	e.String(n.id)
	e.Uvarint(n.nextRead)
	ctx := e.Bytes()
	if err := n.r.ReadIndex(ctx); err != nil {
		s.respond(req, &response{attempt: req.attempt, ok: false, leader: n.r.Lead()})
		return
	}
	n.reads[string(ctx)] = &pendingRead{req: req}
	n.readOrder = append(n.readOrder, string(ctx))
}

func (s *Sim) runClients() {
	const timeoutMS = 400
	for _, c := range s.clients {
		switch {
		case !c.busy && !s.stopOps:
			if s.rng.IntN(20) != 0 {
				continue
			}
			s.newOp(c)
		case c.busy && s.now-c.sentAt > timeoutMS:
			c.target = s.ids[s.rng.IntN(len(s.ids))]
			s.send(c)
		}
	}
}

func (s *Sim) newOp(c *client) {
	key := "k" + strconv.Itoa(s.rng.IntN(s.opts.Keys))
	var op linearizability.KVInput
	switch r := s.rng.IntN(10); {
	case r < 4:
		op = linearizability.KVInput{Op: "get", Key: key}
	case r < 7:
		op = linearizability.KVInput{Op: "put", Key: key}
	case r < 8:
		op = linearizability.KVInput{Op: "delete", Key: key}
	default:
		op = linearizability.KVInput{Op: "cas", Key: key, Expect: s.lastSeenVersion(key)}
	}
	c.opCount++
	if op.Op == "put" || op.Op == "cas" {
		op.Value = fmt.Sprintf("c%d-%d", c.id, c.opCount)
	}
	c.req = &request{client: c.id, op: op}
	if op.Op != "get" {
		c.seq++
		c.req.seq = c.seq
	}
	c.busy = true
	c.callTime = s.tick()
	if c.target == "" {
		c.target = s.ids[s.rng.IntN(len(s.ids))]
	}
	s.send(c)
}

// lastSeenVersion picks a plausible expected version for CAS: usually the
// latest version some replica holds, sometimes a stale one.
func (s *Sim) lastSeenVersion(key string) uint64 {
	for _, id := range s.ids {
		n := s.nodes[id]
		if !n.alive {
			continue
		}
		if it, ok := n.fsm.Get("sim", key); ok {
			if s.rng.IntN(4) == 0 {
				return it.Version - 1
			}
			return it.Version
		}
	}
	return 0
}

func (s *Sim) send(c *client) {
	s.attempt++
	c.req.attempt = s.attempt
	if s.opts.UnsafeNoDedup && c.req.op.Op != "get" {
		c.seq++
		c.req.seq = c.seq
	}
	c.sentAt = s.now
	if s.rng.Float64() < s.opts.DropRate {
		return // lost on the way; the client retries after its timeout
	}
	s.enqueue(envelope{toNode: c.target, req: c.req}, s.opts.MaxDelayMS)
}

func (s *Sim) handleResponse(c *client, resp *response) {
	if !c.busy || resp.attempt != c.req.attempt {
		return // stale response to an earlier attempt
	}
	if !resp.ok {
		if resp.leader != "" {
			c.target = resp.leader
		} else {
			c.target = s.ids[s.rng.IntN(len(s.ids))]
		}
		s.send(c)
		return
	}
	s.history = append(s.history, linearizability.Operation{
		ClientID: c.id,
		Input:    c.req.op,
		Output:   resp.out,
		Call:     c.callTime,
		Return:   s.tick(),
	})
	c.busy = false
	c.req = nil
}
