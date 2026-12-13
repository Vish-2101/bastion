package kv

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vish-2101/bastion/internal/raft"
	"github.com/Vish-2101/bastion/internal/storage"
	"github.com/Vish-2101/bastion/internal/transport"
	"github.com/Vish-2101/bastion/internal/wire"
)

// Errors returned by the server.
var (
	// ErrUnavailable: this node cannot serve right now (crashed, stopping).
	ErrUnavailable = errors.New("node unavailable")
	// ErrNoLeader: no leader could be found before the deadline.
	ErrNoLeader = errors.New("no leader available")
	// ErrUnknownOutcome: the write may or may not have been applied. Retrying
	// with the same client ID and sequence number is safe.
	ErrUnknownOutcome = errors.New("outcome unknown")
	// ErrProposalLost: a new leader replaced the entry; it was not applied
	// and retrying is safe.
	ErrProposalLost = errors.New("proposal lost to a leader change")
	// ErrTimeout: the deadline passed before a linearizable read completed.
	ErrTimeout = errors.New("timed out")
)

var errNotLeaderLocal = errors.New("not leader")

// ServerConfig configures a Server.
type ServerConfig struct {
	ID      string
	Peers   []string
	DataDir string
	// DataKey enables encryption at rest (32 bytes). Nil disables it.
	DataKey         []byte
	NoSync          bool
	TickInterval    time.Duration
	ElectionTicks   int
	HeartbeatTicks  int
	SnapshotEntries uint64
	// EphemeralTTL expires playground tenants idle for longer (0 = never).
	EphemeralTTL time.Duration
	Transport    *transport.Transport
	Logger       *slog.Logger
}

func (c *ServerConfig) defaults() {
	if c.TickInterval == 0 {
		c.TickInterval = 20 * time.Millisecond
	}
	if c.ElectionTicks == 0 {
		c.ElectionTicks = 15
	}
	if c.HeartbeatTicks == 0 {
		c.HeartbeatTicks = 3
	}
	if c.SnapshotEntries == 0 {
		c.SnapshotEntries = 10_000
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
}

type leadInfo struct {
	Lead  string
	Term  uint64
	State raft.StateType
}

// Server is one Bastion node: a Raft node, its WAL and the state machine.
type Server struct {
	cfg    ServerConfig
	logger *slog.Logger
	tr     *transport.Transport

	mu  sync.RWMutex
	rep *replica

	lead            atomic.Pointer[leadInfo]
	downUntilMS     atomic.Int64
	isolatedUntilMS atomic.Int64
	events          *eventLog
	closed          atomic.Bool
	stopc           chan struct{}
	bg              sync.WaitGroup
	recoveries      atomic.Uint64
}

// NewServer opens storage, recovers state and starts Raft.
func NewServer(cfg ServerConfig) (*Server, error) {
	cfg.defaults()
	if cfg.Transport == nil {
		return nil, errors.New("kv: transport is required")
	}
	s := &Server{
		cfg:    cfg,
		logger: cfg.Logger,
		tr:     cfg.Transport,
		events: newEventLog(64),
		stopc:  make(chan struct{}),
	}
	s.lead.Store(&leadInfo{})
	rep, err := s.startReplica()
	if err != nil {
		return nil, err
	}
	s.rep = rep
	cfg.Transport.SetHandler(s)
	if cfg.EphemeralTTL > 0 {
		s.bg.Add(1)
		go s.reaper()
	}
	return s, nil
}

// ID returns the node ID.
func (s *Server) ID() string { return s.cfg.ID }

// Peers returns the member IDs.
func (s *Server) Peers() []string { return slices.Clone(s.cfg.Peers) }

// Close stops the node.
func (s *Server) Close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	close(s.stopc)
	s.bg.Wait()
	s.mu.Lock()
	rep := s.rep
	s.rep = nil
	s.mu.Unlock()
	if rep != nil {
		rep.stop()
	}
}

func (s *Server) replica() *replica {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rep
}

func (s *Server) leader() leadInfo { return *s.lead.Load() }

// Leader returns the current leader ID ("" if unknown) and term.
func (s *Server) Leader() (string, uint64) {
	li := s.leader()
	return li.Lead, li.Term
}

// IsLeader reports whether this node is the leader.
func (s *Server) IsLeader() bool {
	li := s.leader()
	return li.State == raft.StateLeader && li.Lead == s.cfg.ID
}

// Running reports whether Raft is running here (not crashed by chaos).
func (s *Server) Running() bool { return s.replica() != nil }

// Isolated reports whether the node is isolated by chaos.
func (s *Server) Isolated() bool { return s.tr.Isolated() }

func (s *Server) startReplica() (*replica, error) {
	start := time.Now()
	wal, rec, err := storage.Open(storage.Options{
		Dir:    s.cfg.DataDir,
		Key:    s.cfg.DataKey,
		NoSync: s.cfg.NoSync,
		Logger: s.logger,
	})
	if err != nil {
		return nil, fmt.Errorf("opening storage: %w", err)
	}
	fsm := NewFSM()
	if !rec.Snapshot.IsEmpty() {
		if err := fsm.Restore(rec.Snapshot.Data); err != nil {
			_ = wal.Close() // the error being returned matters more
			return nil, fmt.Errorf("restoring snapshot: %w", err)
		}
		if idx, _ := fsm.Applied(); idx != rec.Snapshot.Meta.Index {
			_ = wal.Close() // the error being returned matters more
			return nil, fmt.Errorf("snapshot index %d does not match its metadata %d", idx, rec.Snapshot.Meta.Index)
		}
	}
	rep := &replica{
		s:       s,
		wal:     wal,
		fsm:     fsm,
		started: make(chan struct{}),
		stopc:   make(chan struct{}),
		waiters: make(map[uint64]*waiter),
		byIndex: make(map[uint64]uint64),
		reads:   make(map[string]chan uint64),
	}
	rep.applied.init(rec.Snapshot.Meta.Index)
	rep.lastSnap.Store(rec.Snapshot.Meta.Index)
	rep.restoredThrough = rec.Snapshot.Meta.Index
	node, err := raft.StartNode(raft.NodeConfig{
		Config: raft.Config{
			ID:            s.cfg.ID,
			Peers:         s.cfg.Peers,
			ElectionTick:  s.cfg.ElectionTicks,
			HeartbeatTick: s.cfg.HeartbeatTicks,
			CheckQuorum:   true,
			PreVote:       true,
			Logger:        s.logger,
			HardState:     rec.HardState,
			SnapshotMeta:  rec.Snapshot.Meta,
			Entries:       rec.Entries,
			Applied:       rec.Snapshot.Meta.Index,
			Seed:          randUint64(),
		},
		TickInterval: s.cfg.TickInterval,
		Storage:      wal,
		Transport:    s.tr,
		App:          rep,
	})
	if err != nil {
		_ = wal.Close() // the error being returned matters more
		return nil, err
	}
	rep.node = node
	close(rep.started)
	s.logger.Info("raft started",
		"term", rec.HardState.Term, "commit", rec.HardState.Commit,
		"snapshot", rec.Snapshot.Meta.Index, "entries", len(rec.Entries),
		"torn_bytes", rec.TornBytes, "encrypted", s.cfg.DataKey != nil,
		"recovery_ms", time.Since(start).Milliseconds())
	if s.recoveries.Add(1) > 1 {
		s.events.add(s.cfg.ID, "recovered", fmt.Sprintf("recovered from disk in %d ms: snapshot @%d + %d log entries",
			time.Since(start).Milliseconds(), rec.Snapshot.Meta.Index, len(rec.Entries)), 0)
	}
	return rep, nil
}

func randUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

func randomID() uint64 {
	for {
		if id := randUint64(); id != 0 {
			return id
		}
	}
}

// Propose replicates a write and waits for its result. Followers forward the
// command to the leader over the peer transport.
func (s *Server) Propose(ctx context.Context, cmd *Command) (Result, error) {
	if cmd.TimeMS == 0 {
		cmd.TimeMS = time.Now().UnixMilli()
	}
	if err := cmd.Validate(); err != nil {
		return Result{}, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, ErrNoLeader
		}
		cmd.ID = randomID()
		li := s.leader()
		switch {
		case !s.Running():
			return Result{}, ErrUnavailable
		case li.State == raft.StateLeader && li.Lead == s.cfg.ID:
			res, err := s.proposeLocal(ctx, cmd)
			if errors.Is(err, errNotLeaderLocal) {
				sleepCtx(ctx, 10*time.Millisecond)
				continue
			}
			return res, err
		case li.Lead != "":
			data, err := s.tr.Forward(ctx, li.Lead, cmd.Encode())
			switch {
			case err == nil:
				return decodeOutcome(data)
			case errors.Is(err, transport.ErrNotLeader), errors.Is(err, transport.ErrNotSent):
				// Not proposed: retrying cannot apply the command twice.
				sleepCtx(ctx, 15*time.Millisecond)
				continue
			case errors.Is(err, transport.ErrUnavailable) && ctx.Err() == nil && cmd.ClientID != "":
				// Ambiguous, but the client session makes a retry safe.
				sleepCtx(ctx, 25*time.Millisecond)
				continue
			case ctx.Err() != nil:
				return Result{}, ErrUnknownOutcome
			default:
				var fe *transport.ForwardError
				if errors.As(err, &fe) {
					return Result{}, fmt.Errorf("leader rejected the request: %s", fe.Message)
				}
				return Result{}, ErrUnknownOutcome
			}
		default:
			sleepCtx(ctx, 20*time.Millisecond)
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (s *Server) proposeLocal(ctx context.Context, cmd *Command) (Result, error) {
	rep := s.replica()
	if rep == nil {
		return Result{}, ErrUnavailable
	}
	if cmd.ID == 0 {
		cmd.ID = randomID()
	}
	w := rep.register(cmd.ID)
	index, _, err := rep.node.Propose(ctx, cmd.Encode())
	if err != nil {
		rep.unregister(cmd.ID)
		switch {
		case errors.Is(err, raft.ErrProposalDropped):
			return Result{}, errNotLeaderLocal
		case errors.Is(err, raft.ErrStopped):
			// The node stopped, possibly after appending the entry.
			return Result{}, ErrUnknownOutcome
		}
		return Result{}, ErrNoLeader
	}
	rep.setIndex(cmd.ID, index)
	select {
	case o := <-w.ch:
		return o.res, o.err
	case <-ctx.Done():
		rep.unregister(cmd.ID)
		return Result{}, ErrUnknownOutcome
	case <-rep.stopc:
		return Result{}, ErrUnknownOutcome
	}
}

// Forward implements transport.Handler: it runs a proposal forwarded by a
// follower. Commands from peers are re-validated before they are proposed.
func (s *Server) Forward(ctx context.Context, data []byte) ([]byte, error) {
	cmd, err := DecodeCommand(data)
	if err != nil {
		return nil, err
	}
	if !s.IsLeader() {
		return nil, transport.ErrNotLeader
	}
	res, err := s.proposeLocal(ctx, cmd)
	switch {
	case errors.Is(err, errNotLeaderLocal):
		return nil, transport.ErrNotLeader
	case errors.Is(err, ErrUnavailable):
		return nil, transport.ErrUnavailable
	}
	return encodeOutcome(res, err), nil
}

// Outcome encoding for forwarded proposals.
var outcomeErrors = []error{nil, ErrUnknownOutcome, ErrProposalLost, ErrNoLeader, ErrUnavailable}

func encodeOutcome(res Result, err error) []byte {
	code := uint8(1) // unknown outcome for unexpected errors
	for i, e := range outcomeErrors {
		if errors.Is(err, e) || (e == nil && err == nil) {
			code = uint8(i)
			break
		}
	}
	e := wire.NewEncoder(24)
	e.Uint8(code)
	e.Uint8(uint8(res.Code))
	e.Uvarint(res.Version)
	e.Uvarint(res.Index)
	e.Bool(res.Succeeded)
	return e.Bytes()
}

func decodeOutcome(b []byte) (Result, error) {
	d := wire.NewDecoder(b)
	code := d.Uint8()
	var res Result
	res.Code = Code(d.Uint8())
	res.Version = d.Uvarint()
	res.Index = d.Uvarint()
	res.Succeeded = d.Bool()
	if err := d.Finish(); err != nil || int(code) >= len(outcomeErrors) {
		return Result{}, ErrUnknownOutcome
	}
	return res, outcomeErrors[code]
}

// Linearize blocks until a linearizable read may be served from the local
// state machine, using Raft's ReadIndex protocol (followers ask the leader
// for its commit index, the leader confirms its leadership with a heartbeat
// round, then the reader waits until it has applied that index). It returns
// the state machine to read from.
func (s *Server) Linearize(ctx context.Context) (*FSM, error) {
	for {
		rep := s.replica()
		if rep == nil {
			return nil, ErrUnavailable
		}
		rctx := make([]byte, 16)
		_, _ = rand.Read(rctx)
		ch := rep.registerRead(rctx)
		if err := rep.node.ReadIndex(ctx, rctx); err != nil {
			rep.unregisterRead(rctx)
			if errors.Is(err, raft.ErrProposalDropped) {
				if ctx.Err() != nil {
					return nil, ErrNoLeader
				}
				sleepCtx(ctx, 15*time.Millisecond)
				continue
			}
			if ctx.Err() != nil {
				return nil, ErrTimeout
			}
			return nil, ErrUnavailable
		}
		retry := time.NewTimer(500 * time.Millisecond)
		select {
		case idx := <-ch:
			retry.Stop()
			if err := rep.applied.wait(ctx, idx); err != nil {
				return nil, ErrTimeout
			}
			return rep.fsm, nil
		case <-retry.C:
			// The request or its answer was lost (for example the leader
			// changed): ask again.
			rep.unregisterRead(rctx)
		case <-ctx.Done():
			retry.Stop()
			rep.unregisterRead(rctx)
			return nil, ErrTimeout
		case <-rep.stopc:
			retry.Stop()
			return nil, ErrUnavailable
		}
	}
}

// Local returns the local state machine for stale (non-linearizable) reads.
func (s *Server) Local() (*FSM, error) {
	rep := s.replica()
	if rep == nil {
		return nil, ErrUnavailable
	}
	return rep.fsm, nil
}

// Step implements transport.Handler.
func (s *Server) Step(m raft.Message) bool {
	rep := s.replica()
	if rep == nil {
		return false
	}
	return rep.node.Step(m)
}

// ReportUnreachable implements transport.Handler.
func (s *Server) ReportUnreachable(id string) {
	if rep := s.replica(); rep != nil {
		rep.node.ReportUnreachable(id)
	}
}

// ReportSnapshot implements transport.Handler.
func (s *Server) ReportSnapshot(id string, ok bool) {
	if rep := s.replica(); rep != nil {
		rep.node.ReportSnapshot(id, ok)
	}
}

func (s *Server) reaper() {
	defer s.bg.Done()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stopc:
			return
		case <-t.C:
		}
		if !s.IsLeader() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cutoff := time.Now().Add(-s.cfg.EphemeralTTL).UnixMilli()
		_, err := s.Propose(ctx, &Command{Op: OpExpireTenants, CutoffMS: cutoff, Principal: "system"})
		cancel()
		if err != nil {
			s.logger.Debug("expiring playground tenants failed", "err", err)
		}
	}
}

// onChaos runs on the Raft goroutine when a chaos command is applied.
func (s *Server) onChaos(cmd *Command) {
	until := cmd.TimeMS + cmd.Chaos.DurationMS
	s.events.add(cmd.Chaos.Target, "chaos", fmt.Sprintf("%s injected on %s for %ds",
		cmd.Chaos.Action, cmd.Chaos.Target, cmd.Chaos.DurationMS/1000), cmd.TimeMS)
	if cmd.Chaos.Target != s.cfg.ID || time.Now().UnixMilli() >= until {
		return // not for us, or replayed after the fault already ended
	}
	// Never block the Raft goroutine: the crash path stops this very node.
	go s.injectFault(cmd.Chaos.Action, until)
}

func (s *Server) injectFault(action ChaosAction, untilMS int64) {
	d := time.Until(time.UnixMilli(untilMS))
	if d <= 0 || s.closed.Load() {
		return
	}
	switch action {
	case ChaosCrash:
		s.mu.Lock()
		rep := s.rep
		s.rep = nil
		s.mu.Unlock()
		if rep == nil {
			return
		}
		s.downUntilMS.Store(untilMS)
		s.lead.Store(&leadInfo{})
		s.logger.Warn("chaos: simulating a crash", "for", d)
		rep.stop()
		time.AfterFunc(d, s.restart)
	case ChaosIsolate:
		s.isolatedUntilMS.Store(untilMS)
		s.tr.SetIsolated(true)
		s.logger.Warn("chaos: isolating node from its peers", "for", d)
		time.AfterFunc(d, func() {
			s.tr.SetIsolated(false)
			s.isolatedUntilMS.Store(0)
			s.events.add(s.cfg.ID, "healed", "network partition healed", 0)
		})
	}
}

func (s *Server) restart() {
	if s.closed.Load() {
		return
	}
	rep, err := s.startReplica()
	if err != nil {
		s.logger.Error("restart after simulated crash failed; retrying", "err", err)
		time.AfterFunc(time.Second, s.restart)
		return
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		rep.stop()
		return
	}
	s.rep = rep
	s.mu.Unlock()
	s.downUntilMS.Store(0)
}

// replica is one incarnation of the node's Raft state. A simulated crash
// discards it and recovery builds a new one from disk.
type replica struct {
	s       *Server
	wal     *storage.WAL
	fsm     *FSM
	node    *raft.Node
	started chan struct{}
	stopc   chan struct{}
	once    sync.Once

	mu              sync.Mutex
	waiters         map[uint64]*waiter // by command ID
	byIndex         map[uint64]uint64  // log index -> command ID
	reads           map[string]chan uint64
	restoredThrough uint64

	applied      indexNotifier
	snapshotting atomic.Bool
	snapWG       sync.WaitGroup
	lastSnap     atomic.Uint64
}

type waiter struct {
	id, index uint64
	ch        chan outcome
}

type outcome struct {
	res Result
	err error
}

func (r *replica) register(id uint64) *waiter {
	w := &waiter{id: id, ch: make(chan outcome, 1)}
	r.mu.Lock()
	r.waiters[id] = w
	r.mu.Unlock()
	return w
}

func (r *replica) unregister(id uint64) {
	r.mu.Lock()
	if w := r.waiters[id]; w != nil {
		delete(r.byIndex, w.index)
		delete(r.waiters, id)
	}
	r.mu.Unlock()
}

// setIndex records where a proposal landed. If that index was applied in
// the meantime and the waiter is still pending, the entry there was not ours.
func (r *replica) setIndex(id, index uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w := r.waiters[id]
	if w == nil {
		return // already completed
	}
	w.index = index
	if applied := r.applied.get(); applied >= index {
		delete(r.waiters, id)
		if index <= r.restoredThrough {
			w.ch <- outcome{err: ErrUnknownOutcome}
		} else {
			w.ch <- outcome{err: ErrProposalLost}
		}
		return
	}
	r.byIndex[index] = id
}

func (r *replica) registerRead(ctx []byte) chan uint64 {
	ch := make(chan uint64, 1)
	r.mu.Lock()
	r.reads[string(ctx)] = ch
	r.mu.Unlock()
	return ch
}

func (r *replica) unregisterRead(ctx []byte) {
	r.mu.Lock()
	delete(r.reads, string(ctx))
	r.mu.Unlock()
}

func (r *replica) stop() {
	r.once.Do(func() {
		r.node.Stop()
		close(r.stopc)
		r.snapWG.Wait() // a background snapshot must not outlive the WAL
		_ = r.wal.Close()
		r.mu.Lock()
		for id, w := range r.waiters {
			w.ch <- outcome{err: ErrUnknownOutcome}
			delete(r.waiters, id)
		}
		clear(r.byIndex)
		r.mu.Unlock()
	})
}

// Apply implements raft.Application.
func (r *replica) Apply(ents []raft.Entry) {
	for _, ent := range ents {
		cmd, res := r.fsm.Apply(ent)
		r.complete(ent.Index, cmd, res)
		if cmd != nil && cmd.Op == OpChaos && res.Code == CodeOK {
			r.s.onChaos(cmd)
		}
	}
	last := ents[len(ents)-1].Index
	r.applied.set(last)
	r.maybeSnapshot(last)
}

func (r *replica) complete(index uint64, cmd *Command, res Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cmd != nil {
		if w := r.waiters[cmd.ID]; w != nil {
			w.ch <- outcome{res: res}
			delete(r.waiters, cmd.ID)
			if w.index != 0 {
				delete(r.byIndex, w.index)
			}
		}
	}
	if id, ok := r.byIndex[index]; ok {
		delete(r.byIndex, index)
		if w := r.waiters[id]; w != nil {
			w.ch <- outcome{err: ErrProposalLost}
			delete(r.waiters, id)
		}
	}
}

// Restore implements raft.Application.
func (r *replica) Restore(snap raft.Snapshot) error {
	if err := r.fsm.Restore(snap.Data); err != nil {
		return err
	}
	if idx, _ := r.fsm.Applied(); idx != snap.Meta.Index {
		return fmt.Errorf("kv: snapshot data is at index %d, metadata says %d", idx, snap.Meta.Index)
	}
	r.mu.Lock()
	r.restoredThrough = snap.Meta.Index
	for id, w := range r.waiters {
		if w.index != 0 && w.index <= snap.Meta.Index {
			w.ch <- outcome{err: ErrUnknownOutcome}
			delete(r.waiters, id)
			delete(r.byIndex, w.index)
		}
	}
	r.mu.Unlock()
	r.applied.set(snap.Meta.Index)
	r.lastSnap.Store(snap.Meta.Index)
	r.s.events.add(r.s.cfg.ID, "snapshot", fmt.Sprintf("installed snapshot @%d from leader", snap.Meta.Index), 0)
	return nil
}

// ReadStates implements raft.Application.
func (r *replica) ReadStates(rs []raft.ReadState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, st := range rs {
		if ch, ok := r.reads[string(st.RequestCtx)]; ok {
			ch <- st.Index
			delete(r.reads, string(st.RequestCtx))
		}
	}
}

// SoftStateChanged implements raft.Application.
func (r *replica) SoftStateChanged(ss raft.SoftState, term uint64) {
	prev := r.s.leader()
	r.s.lead.Store(&leadInfo{Lead: ss.Lead, Term: term, State: ss.State})
	switch {
	case ss.State == raft.StateLeader:
		r.s.events.add(r.s.cfg.ID, "leader", fmt.Sprintf("elected leader for term %d", term), 0)
	case prev.State == raft.StateLeader:
		r.s.events.add(r.s.cfg.ID, "stepdown", fmt.Sprintf("stepped down in term %d", term), 0)
	}
}

func (r *replica) maybeSnapshot(applied uint64) {
	if applied < r.lastSnap.Load()+r.s.cfg.SnapshotEntries || !r.snapshotting.CompareAndSwap(false, true) {
		return
	}
	img := r.fsm.Capture() // consistent: we are on the Raft goroutine
	r.snapWG.Add(1)
	go func() {
		defer r.snapWG.Done()
		defer r.snapshotting.Store(false)
		<-r.started
		start := time.Now()
		snap := raft.Snapshot{Meta: raft.SnapshotMeta{Index: img.AppliedIndex, Term: img.AppliedTerm}, Data: img.Encode()}
		if err := r.wal.WriteSnapshotFile(snap); err != nil {
			r.s.logger.Error("writing snapshot failed", "err", err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := r.node.Compact(ctx, snap.Meta); err != nil {
			if !errors.Is(err, raft.ErrStopped) {
				r.s.logger.Error("compacting log failed", "err", err)
			}
			return
		}
		r.lastSnap.Store(snap.Meta.Index)
		r.s.logger.Info("snapshot taken", "index", snap.Meta.Index, "bytes", len(snap.Data), "ms", time.Since(start).Milliseconds())
	}()
}

// indexNotifier lets goroutines wait until an index has been applied.
type indexNotifier struct {
	mu      sync.Mutex
	applied uint64
	ch      chan struct{}
}

func (n *indexNotifier) init(i uint64) {
	n.mu.Lock()
	n.applied = i
	n.ch = make(chan struct{})
	n.mu.Unlock()
}

func (n *indexNotifier) get() uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.applied
}

func (n *indexNotifier) set(i uint64) {
	n.mu.Lock()
	if i > n.applied {
		n.applied = i
		close(n.ch)
		n.ch = make(chan struct{})
	}
	n.mu.Unlock()
}

func (n *indexNotifier) wait(ctx context.Context, i uint64) error {
	for {
		n.mu.Lock()
		if n.applied >= i {
			n.mu.Unlock()
			return nil
		}
		ch := n.ch
		n.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Event is a notable cluster event, shown on the dashboard.
type Event struct {
	TimeMS int64  `json:"time_ms"`
	Node   string `json:"node"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

type eventLog struct {
	mu   sync.Mutex
	max  int
	evts []Event
}

func newEventLog(n int) *eventLog { return &eventLog{max: n} }

func (l *eventLog) add(node, kind, detail string, atMS int64) {
	if atMS == 0 {
		atMS = time.Now().UnixMilli()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evts = append(l.evts, Event{TimeMS: atMS, Node: node, Kind: kind, Detail: detail})
	if len(l.evts) > l.max {
		l.evts = slices.Clone(l.evts[len(l.evts)-l.max:])
	}
}

func (l *eventLog) list() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.evts)
}

// Checkpoint is a state digest at a log index. Replicas that applied the
// same index must report the same digest.
type Checkpoint struct {
	Index  uint64 `json:"index"`
	Digest string `json:"digest"`
}

// NodeStatus describes one node for the cluster view.
type NodeStatus struct {
	ID              string            `json:"id"`
	Running         bool              `json:"running"`
	DownUntilMS     int64             `json:"down_until_ms,omitempty"`
	Isolated        bool              `json:"isolated"`
	IsolatedUntilMS int64             `json:"isolated_until_ms,omitempty"`
	State           string            `json:"state"`
	Term            uint64            `json:"term"`
	Lead            string            `json:"lead"`
	Commit          uint64            `json:"commit"`
	Applied         uint64            `json:"applied"`
	LastIndex       uint64            `json:"last_index"`
	SnapIndex       uint64            `json:"snap_index"`
	Digest          string            `json:"digest"`
	Checkpoints     []Checkpoint      `json:"checkpoints"`
	Peers           []raft.PeerStatus `json:"peers,omitempty"`
	Keys            uint64            `json:"keys"`
	Bytes           uint64            `json:"bytes"`
	Tenants         int               `json:"tenants"`
	Stats           Stats             `json:"stats"`
	Faults          []Fault           `json:"faults,omitempty"`
	Events          []Event           `json:"events"`
	Encrypted       bool              `json:"encrypted_at_rest"`
	TimeMS          int64             `json:"time_ms"`
}

// Status implements transport.Handler.
func (s *Server) Status() any { return s.NodeStatus() }

// NodeStatus returns this node's status.
func (s *Server) NodeStatus() NodeStatus {
	st := NodeStatus{
		ID:        s.cfg.ID,
		Isolated:  s.tr.Isolated(),
		Events:    s.events.list(),
		Encrypted: s.cfg.DataKey != nil,
		TimeMS:    time.Now().UnixMilli(),
	}
	if st.Isolated {
		st.IsolatedUntilMS = s.isolatedUntilMS.Load()
	}
	rep := s.replica()
	if rep == nil {
		st.State = "down"
		st.DownUntilMS = s.downUntilMS.Load()
		return st
	}
	rs := rep.node.Status()
	st.Running = true
	st.State = rs.State.String()
	st.Term = rs.Term
	st.Lead = rs.Lead
	st.Commit = rs.Commit
	st.LastIndex = rs.LastIndex
	st.SnapIndex = rs.SnapIndex
	st.Peers = rs.Peers
	idx, dg := rep.fsm.Digest()
	st.Applied = idx
	st.Digest = hex.EncodeToString(dg[:8])
	for i := idx &^ 31; i > 0 && len(st.Checkpoints) < 8; i -= 32 {
		if d, ok := rep.fsm.DigestAt(i); ok {
			st.Checkpoints = append(st.Checkpoints, Checkpoint{Index: i, Digest: hex.EncodeToString(d[:8])})
		}
		if i < 32 {
			break
		}
	}
	sum := rep.fsm.Summary()
	st.Keys, st.Bytes, st.Tenants, st.Stats = sum.Keys, sum.Bytes, sum.Tenants, sum.Stats
	now := time.Now().UnixMilli()
	for _, f := range sum.Faults {
		if f.UntilMS > now {
			st.Faults = append(st.Faults, f)
		}
	}
	return st
}

// LastFaultEndMS returns when the most recent chaos fault ends.
func (s *Server) LastFaultEndMS() int64 {
	rep := s.replica()
	if rep == nil {
		return 0
	}
	return rep.fsm.Summary().LastFaultEndMS
}

// TransportStats returns the transport's drop and rejection counters.
func (s *Server) TransportStats() (dropped, rejected uint64) { return s.tr.Stats() }

// PeerStatus fetches a peer's status over the peer transport.
func (s *Server) PeerStatus(ctx context.Context, id string) ([]byte, error) {
	return s.tr.PeerStatus(ctx, id)
}
