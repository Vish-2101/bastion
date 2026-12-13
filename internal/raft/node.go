package raft

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Storage persists Raft state for a Node.
type Storage interface {
	// Save durably records an incoming snapshot (if snap is non-nil), then
	// the hard state (unless empty) and entries. With sync false the write
	// may stay buffered; Node only passes false when losing it is safe.
	Save(hs HardState, ents []Entry, snap *Snapshot, sync bool) error
	// Compact records that the snapshot at meta, already written by the
	// application, is now the base of the log, and drops older entries.
	// retained holds the persisted entries after meta.Index.
	Compact(meta SnapshotMeta, hs HardState, retained []Entry) error
	SnapshotSource
}

// Transport delivers messages to peers. Send must not block: it may drop
// messages, which Raft tolerates.
type Transport interface {
	Send(msgs []Message)
}

// Application is the replicated state machine driven by a Node. All methods
// run on the Node's goroutine, in log order.
type Application interface {
	// Apply applies committed entries.
	Apply(ents []Entry)
	// Restore replaces the state machine with a snapshot from the leader.
	Restore(snap Snapshot) error
	// ReadStates delivers the results of ReadIndex requests.
	ReadStates(rs []ReadState)
	// SoftStateChanged reports a change of role or leader.
	SoftStateChanged(ss SoftState, term uint64)
}

// NodeConfig configures a Node.
type NodeConfig struct {
	Config
	TickInterval time.Duration
	Storage      Storage
	Transport    Transport
	App          Application
}

// ErrStopped is returned by calls on a stopped Node.
var ErrStopped = errors.New("raft: node stopped")

// maxProposalBatch bounds how many queued proposals are folded into one
// append, and therefore one fsync (group commit).
const maxProposalBatch = 512

type proposal struct {
	data [][]byte
	resp chan proposalResult
}

type proposalResult struct {
	index, term uint64
	err         error
}

// Node runs a Raft core on its own goroutine: it ticks the clock, feeds it
// messages and proposals, and processes each Ready against Storage,
// Transport and Application.
type Node struct {
	cfg    NodeConfig
	r      *Raft
	logger *slog.Logger

	propc chan proposal
	recvc chan Message
	execc chan func(*Raft)
	stopc chan struct{}
	donec chan struct{}
	once  sync.Once

	status atomic.Pointer[Status]
	errMu  sync.Mutex
	err    error
}

// StartNode creates the core and starts the Node's goroutine.
func StartNode(cfg NodeConfig) (*Node, error) {
	if cfg.Storage == nil || cfg.Transport == nil || cfg.App == nil {
		return nil, errors.New("raft: storage, transport and application are required")
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = 100 * time.Millisecond
	}
	if cfg.Snapshots == nil {
		cfg.Snapshots = cfg.Storage
	}
	r, err := New(cfg.Config)
	if err != nil {
		return nil, err
	}
	n := &Node{
		cfg:    cfg,
		r:      r,
		logger: r.logger,
		propc:  make(chan proposal, 1024),
		recvc:  make(chan Message, 4096),
		execc:  make(chan func(*Raft), 64),
		stopc:  make(chan struct{}),
		donec:  make(chan struct{}),
	}
	n.publishStatus()
	go n.run()
	return n, nil
}

func (n *Node) run() {
	defer close(n.donec)
	ticker := time.NewTicker(n.cfg.TickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			n.r.Tick()
		case m := <-n.recvc:
			_ = n.r.Step(m)
			n.drainMessages()
		case p := <-n.propc:
			n.handleProposals(p)
		case f := <-n.execc:
			f(n.r)
		case <-n.stopc:
			return
		}
		if err := n.processReady(); err != nil {
			n.setErr(err)
			n.logger.Error("raft node stopped after a storage or state machine failure", "err", err)
			return
		}
	}
}

func (n *Node) drainMessages() {
	for range 256 {
		select {
		case m := <-n.recvc:
			_ = n.r.Step(m)
		default:
			return
		}
	}
}

// handleProposals folds every queued proposal into one append.
func (n *Node) handleProposals(first proposal) {
	batch := []proposal{first}
	count := len(first.data)
drain:
	for count < maxProposalBatch {
		select {
		case p := <-n.propc:
			batch = append(batch, p)
			count += len(p.data)
		default:
			break drain
		}
	}
	all := make([][]byte, 0, count)
	for _, p := range batch {
		all = append(all, p.data...)
	}
	index, term, err := n.r.ProposeBatch(all)
	for _, p := range batch {
		p.resp <- proposalResult{index: index, term: term, err: err}
		index += uint64(len(p.data))
	}
}

func (n *Node) processReady() error {
	for n.r.HasReady() {
		rd := n.r.Ready()
		if rd.SoftState != nil {
			n.cfg.App.SoftStateChanged(*rd.SoftState, n.r.Term())
		}
		if !rd.HardState.IsEmpty() || len(rd.Entries) > 0 || rd.Snapshot != nil {
			if err := n.cfg.Storage.Save(rd.HardState, rd.Entries, rd.Snapshot, rd.MustSync); err != nil {
				return err
			}
		}
		// Messages may acknowledge what was just persisted, so they are sent
		// only after Save returns.
		if len(rd.Messages) > 0 {
			n.cfg.Transport.Send(rd.Messages)
		}
		if rd.Snapshot != nil {
			if err := n.cfg.App.Restore(*rd.Snapshot); err != nil {
				return err
			}
		}
		if len(rd.CommittedEntries) > 0 {
			n.cfg.App.Apply(rd.CommittedEntries)
		}
		if len(rd.ReadStates) > 0 {
			n.cfg.App.ReadStates(rd.ReadStates)
		}
		n.r.Advance(rd)
	}
	n.publishStatus()
	return nil
}

func (n *Node) publishStatus() {
	s := n.r.Status()
	n.status.Store(&s)
}

func (n *Node) setErr(err error) {
	n.errMu.Lock()
	defer n.errMu.Unlock()
	if n.err == nil {
		n.err = err
	}
}

// Err returns the error that stopped the node, if any.
func (n *Node) Err() error {
	n.errMu.Lock()
	defer n.errMu.Unlock()
	return n.err
}

// Done is closed when the node's goroutine exits.
func (n *Node) Done() <-chan struct{} { return n.donec }

// Stop stops the node and waits for its goroutine to exit.
func (n *Node) Stop() {
	n.once.Do(func() { close(n.stopc) })
	<-n.donec
}

// Status returns the status published after the last processed Ready.
func (n *Node) Status() Status { return *n.status.Load() }

// Propose appends data to the log if this node is the leader and returns
// the entry's index and term. The entry is not yet committed.
func (n *Node) Propose(ctx context.Context, data []byte) (uint64, uint64, error) {
	if len(data) == 0 {
		return 0, 0, errors.New("raft: proposal data must not be empty")
	}
	p := proposal{data: [][]byte{data}, resp: make(chan proposalResult, 1)}
	select {
	case n.propc <- p:
	case <-ctx.Done():
		return 0, 0, ctx.Err()
	case <-n.donec:
		return 0, 0, ErrStopped
	}
	select {
	case res := <-p.resp:
		return res.index, res.term, res.err
	case <-n.donec:
		return 0, 0, ErrStopped
	}
}

// exec runs f on the node's goroutine and waits for it to finish.
func (n *Node) exec(ctx context.Context, f func(*Raft) error) error {
	errc := make(chan error, 1)
	wrapped := func(r *Raft) { errc <- f(r) }
	select {
	case n.execc <- wrapped:
	case <-ctx.Done():
		return ctx.Err()
	case <-n.donec:
		return ErrStopped
	}
	select {
	case err := <-errc:
		return err
	case <-n.donec:
		return ErrStopped
	}
}

// ReadIndex starts a linearizable read identified by rctx. The result is
// delivered through Application.ReadStates. It returns ErrProposalDropped if
// no leader is known.
func (n *Node) ReadIndex(ctx context.Context, rctx []byte) error {
	return n.exec(ctx, func(r *Raft) error { return r.ReadIndex(rctx) })
}

// Step delivers a message from a peer. It never blocks: when the inbox is
// full the message is dropped, and Raft's retransmission recovers.
func (n *Node) Step(m Message) bool {
	select {
	case n.recvc <- m:
		return true
	default:
		return false
	}
}

// ReportUnreachable tells the leader a peer could not be reached.
func (n *Node) ReportUnreachable(id string) {
	select {
	case n.execc <- func(r *Raft) { r.ReportUnreachable(id) }:
	default:
	}
}

// ReportSnapshot reports the outcome of a snapshot transfer to id.
func (n *Node) ReportSnapshot(id string, ok bool) {
	select {
	case n.execc <- func(r *Raft) { r.ReportSnapshot(id, ok) }:
	case <-n.donec:
	}
}

// Compact makes the snapshot at meta, already written by the application,
// the new base of the log.
func (n *Node) Compact(ctx context.Context, meta SnapshotMeta) error {
	return n.exec(ctx, func(r *Raft) error {
		if meta.Index <= r.log.snapIndex {
			return nil // an incoming snapshot already covered it
		}
		if err := n.cfg.Storage.Compact(meta, r.HardState(), r.StableEntriesAfter(meta.Index)); err != nil {
			return err
		}
		return r.Compact(meta.Index)
	})
}
