package raft

import (
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math"
	"math/rand/v2"
	"slices"
)

// Errors returned by the core.
var (
	// ErrProposalDropped means the proposal was not appended, usually because
	// this node is not the leader. It is always safe to retry.
	ErrProposalDropped = errors.New("raft: proposal dropped")
	// ErrSnapshotTemporarilyUnavailable is returned by a SnapshotSource that
	// cannot produce a snapshot right now; the leader retries later.
	ErrSnapshotTemporarilyUnavailable = errors.New("raft: snapshot temporarily unavailable")
)

// SnapshotSource supplies the latest durable snapshot so the leader can send
// it to a follower whose next entries were compacted away.
type SnapshotSource interface {
	Snapshot() (Snapshot, error)
}

// Config configures a Raft core.
type Config struct {
	// ID is this node's ID. It must appear in Peers.
	ID string
	// Peers lists every voting member, including ID.
	Peers []string
	// ElectionTick is the minimum number of ticks without hearing from a
	// leader before a follower campaigns. The actual timeout is randomized in
	// [ElectionTick, 2*ElectionTick).
	ElectionTick int
	// HeartbeatTick is the number of ticks between leader heartbeats.
	HeartbeatTick int
	// MaxSizePerMsg bounds the entry bytes in one append message.
	MaxSizePerMsg uint64
	// MaxInflightMsgs bounds the unacknowledged append messages per follower.
	MaxInflightMsgs int
	// MaxUncommittedBytes bounds the proposal bytes the leader holds before
	// they commit. Proposals beyond it are dropped, which protects the leader
	// from running out of memory while it cannot reach a quorum.
	MaxUncommittedBytes uint64
	// MaxApplyBytes bounds the committed entry bytes in one Ready.
	MaxApplyBytes uint64
	// CheckQuorum makes a leader step down when it has not heard from a quorum
	// for an election timeout, and makes followers that recently heard from a
	// leader ignore vote requests.
	CheckQuorum bool
	// PreVote runs a pre-election that does not change terms, so a node that
	// was partitioned away cannot disrupt the cluster when it rejoins.
	PreVote bool
	// Seed seeds the randomized election timeout. The simulator sets it to
	// make runs reproducible.
	Seed uint64
	// Logger receives diagnostic logs. Nil discards them.
	Logger *slog.Logger

	// Persisted state recovered from storage.
	HardState    HardState
	SnapshotMeta SnapshotMeta
	Entries      []Entry
	// Applied is the last index already reflected in the state machine,
	// normally SnapshotMeta.Index after restoring from the snapshot.
	Applied uint64
	// Snapshots supplies snapshots to send to lagging followers.
	Snapshots SnapshotSource
}

func (c *Config) applyDefaults() {
	if c.ElectionTick == 0 {
		c.ElectionTick = 10
	}
	if c.HeartbeatTick == 0 {
		c.HeartbeatTick = 1
	}
	if c.MaxSizePerMsg == 0 {
		c.MaxSizePerMsg = 1 << 20
	}
	if c.MaxInflightMsgs == 0 {
		c.MaxInflightMsgs = 256
	}
	if c.MaxUncommittedBytes == 0 {
		c.MaxUncommittedBytes = 64 << 20
	}
	if c.MaxApplyBytes == 0 {
		c.MaxApplyBytes = 16 << 20
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
}

func (c *Config) validate() error {
	if c.ID == None {
		return errors.New("raft: node ID must not be empty")
	}
	seen := make(map[string]bool, len(c.Peers))
	for _, p := range c.Peers {
		if p == None {
			return errors.New("raft: peer ID must not be empty")
		}
		if seen[p] {
			return fmt.Errorf("raft: duplicate peer %q", p)
		}
		seen[p] = true
	}
	if !seen[c.ID] {
		return fmt.Errorf("raft: node %q is not in the peer list", c.ID)
	}
	if c.HeartbeatTick <= 0 {
		return errors.New("raft: heartbeat tick must be positive")
	}
	if c.ElectionTick <= c.HeartbeatTick {
		return errors.New("raft: election tick must be greater than heartbeat tick")
	}
	if c.MaxInflightMsgs <= 0 {
		return errors.New("raft: max inflight messages must be positive")
	}
	if c.HardState.Vote != None && !seen[c.HardState.Vote] {
		return fmt.Errorf("raft: persisted vote for unknown node %q", c.HardState.Vote)
	}
	return nil
}

type stepFunc func(r *Raft, m Message) error

type campaignType uint8

const (
	campaignPreElection campaignType = iota
	campaignElection
)

type voteResult uint8

const (
	votePending voteResult = iota
	voteLost
	voteWon
)

// Raft is the consensus core. It is not safe for concurrent use: a single
// goroutine (Node, or the simulator) owns it.
type Raft struct {
	id      string
	peers   []string // sorted, includes id
	peerSet map[string]bool

	term  uint64
	vote  string
	log   *raftLog
	state StateType
	lead  string

	prs   map[string]*Progress
	votes map[string]bool

	msgs             []Message
	readStates       []ReadState
	readOnly         *readOnly
	pendingReadIndex []Message

	electionElapsed           int
	heartbeatElapsed          int
	electionTimeout           int
	heartbeatTimeout          int
	randomizedElectionTimeout int

	checkQuorum      bool
	preVote          bool
	maxMsgSize       uint64
	maxInflight      int
	maxUncommitted   uint64
	uncommittedBytes uint64

	rand      *rand.Rand
	logger    *slog.Logger
	snapshots SnapshotSource
	step      stepFunc

	prevSoft SoftState
	prevHard HardState
}

// New creates a Raft core from persisted state.
func New(c Config) (*Raft, error) {
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	l, err := newLog(c.SnapshotMeta, c.Entries, c.HardState, c.Applied, c.MaxApplyBytes)
	if err != nil {
		return nil, err
	}
	if lt := l.lastTerm(); lt > c.HardState.Term {
		return nil, fmt.Errorf("raft: last log term %d is beyond persisted term %d", lt, c.HardState.Term)
	}
	peers := slices.Clone(c.Peers)
	slices.Sort(peers)
	h := fnv.New64a()
	_, _ = h.Write([]byte(c.ID))
	r := &Raft{
		id:               c.ID,
		peers:            peers,
		peerSet:          make(map[string]bool, len(peers)),
		term:             c.HardState.Term,
		vote:             c.HardState.Vote,
		log:              l,
		prs:              make(map[string]*Progress, len(peers)),
		electionTimeout:  c.ElectionTick,
		heartbeatTimeout: c.HeartbeatTick,
		checkQuorum:      c.CheckQuorum,
		preVote:          c.PreVote,
		maxMsgSize:       c.MaxSizePerMsg,
		maxInflight:      c.MaxInflightMsgs,
		maxUncommitted:   c.MaxUncommittedBytes,
		// #nosec G404 -- election timeout jitter needs spread, not unpredictability
		rand:      rand.New(rand.NewPCG(c.Seed, h.Sum64())),
		logger:    c.Logger.With("component", "raft"),
		snapshots: c.Snapshots,
	}
	for _, p := range peers {
		r.peerSet[p] = true
	}
	r.becomeFollower(r.term, None)
	r.prevHard = r.hardState()
	r.prevSoft = r.softState()
	return r, nil
}

// ID returns this node's ID.
func (r *Raft) ID() string { return r.id }

// Term returns the current term.
func (r *Raft) Term() uint64 { return r.term }

// Lead returns the known leader, or None.
func (r *Raft) Lead() string { return r.lead }

// State returns the node's role.
func (r *Raft) State() StateType { return r.state }

// Peers returns the sorted member list.
func (r *Raft) Peers() []string { return slices.Clone(r.peers) }

func (r *Raft) quorum() int { return len(r.peers)/2 + 1 }

func (r *Raft) softState() SoftState { return SoftState{Lead: r.lead, State: r.state} }

func (r *Raft) hardState() HardState {
	return HardState{Term: r.term, Vote: r.vote, Commit: r.log.committed}
}

// send queues a message. Vote messages carry an explicit term; all others
// get the current term, except proposals and read requests, which are local
// requests that may be forwarded and therefore carry term 0.
func (r *Raft) send(m Message) {
	if m.From == None {
		m.From = r.id
	}
	switch m.Type {
	case MsgVote, MsgVoteResp, MsgPreVote, MsgPreVoteResp:
		if m.Term == 0 {
			panic(fmt.Sprintf("raft: term must be set when sending %s", m.Type))
		}
	default:
		if m.Term != 0 {
			panic(fmt.Sprintf("raft: term must not be set when sending %s", m.Type))
		}
		if m.Type != MsgProp && m.Type != MsgReadIndex {
			m.Term = r.term
		}
	}
	r.msgs = append(r.msgs, m)
}

func (r *Raft) reset(term uint64) {
	if r.term != term {
		r.term = term
		r.vote = None
	}
	r.lead = None
	r.electionElapsed = 0
	r.heartbeatElapsed = 0
	r.randomizedElectionTimeout = r.electionTimeout + r.rand.IntN(r.electionTimeout)
	r.votes = make(map[string]bool, len(r.peers))
	for _, id := range r.peers {
		pr := &Progress{Next: r.log.lastIndex() + 1, ins: newInflights(r.maxInflight)}
		if id == r.id {
			pr.Match = r.log.lastIndex()
		}
		r.prs[id] = pr
	}
	r.readOnly = newReadOnly()
	r.pendingReadIndex = nil
	r.uncommittedBytes = 0
}

func (r *Raft) becomeFollower(term uint64, lead string) {
	r.reset(term)
	r.lead = lead
	r.state = StateFollower
	r.step = stepFollower
	r.logger.Debug("became follower", "term", r.term, "lead", lead)
}

func (r *Raft) becomePreCandidate() {
	if r.state == StateLeader {
		panic("raft: invalid transition leader -> pre-candidate")
	}
	// A pre-candidate changes neither its term nor its vote.
	r.votes = make(map[string]bool, len(r.peers))
	r.lead = None
	r.state = StatePreCandidate
	r.step = stepCandidate
	r.logger.Debug("became pre-candidate", "term", r.term)
}

func (r *Raft) becomeCandidate() {
	if r.state == StateLeader {
		panic("raft: invalid transition leader -> candidate")
	}
	r.reset(r.term + 1)
	r.vote = r.id
	r.state = StateCandidate
	r.step = stepCandidate
	r.logger.Debug("became candidate", "term", r.term)
}

func (r *Raft) becomeLeader() {
	if r.state == StateFollower {
		panic("raft: invalid transition follower -> leader")
	}
	r.reset(r.term)
	r.lead = r.id
	r.state = StateLeader
	r.step = stepLeader
	pr := r.prs[r.id]
	pr.becomeReplicate()
	pr.RecentActive = true
	// A no-op entry from the new term lets the leader commit entries from
	// earlier terms (Raft §5.4.2) and serve ReadIndex requests (§6.4).
	if !r.appendEntry(Entry{}) {
		panic("raft: leader could not append its no-op entry")
	}
	r.logger.Info("became leader", "term", r.term)
}

// Tick advances the logical clock by one tick.
func (r *Raft) Tick() {
	if r.state == StateLeader {
		r.tickHeartbeat()
	} else {
		r.tickElection()
	}
}

func (r *Raft) tickElection() {
	r.electionElapsed++
	if r.electionElapsed >= r.randomizedElectionTimeout {
		r.electionElapsed = 0
		_ = r.Step(Message{From: r.id, Type: MsgHup})
	}
}

func (r *Raft) tickHeartbeat() {
	r.heartbeatElapsed++
	r.electionElapsed++
	if r.electionElapsed >= r.electionTimeout {
		r.electionElapsed = 0
		if r.checkQuorum {
			_ = r.Step(Message{From: r.id, Type: MsgCheckQuorum})
		}
	}
	if r.state != StateLeader {
		return
	}
	if r.heartbeatElapsed >= r.heartbeatTimeout {
		r.heartbeatElapsed = 0
		_ = r.Step(Message{From: r.id, Type: MsgBeat})
	}
}

// Step advances the state machine with a message. Local messages have term 0.
func (r *Raft) Step(m Message) error {
	if m.Term != 0 {
		// Remote message: drop anything not addressed to a known member.
		if !r.peerSet[m.From] || (m.To != None && m.To != r.id) {
			return nil
		}
	}
	switch {
	case m.Term == 0:
	case m.Term > r.term:
		if m.Type == MsgVote || m.Type == MsgPreVote {
			inLease := r.checkQuorum && r.lead != None && r.electionElapsed < r.electionTimeout
			if inLease {
				// We heard from a live leader within the minimum election
				// timeout, so this candidate is disruptive: ignore it.
				return nil
			}
		}
		switch {
		case m.Type == MsgPreVote:
			// Never change term in response to a pre-vote.
		case m.Type == MsgPreVoteResp && !m.Reject:
			// A granted pre-vote carries the term we will campaign in. The
			// term only changes once the pre-election is won.
		default:
			if m.Type == MsgApp || m.Type == MsgHeartbeat || m.Type == MsgSnap {
				r.becomeFollower(m.Term, m.From)
			} else {
				r.becomeFollower(m.Term, None)
			}
		}
	case m.Term < r.term:
		if (r.checkQuorum || r.preVote) && (m.Type == MsgHeartbeat || m.Type == MsgApp) {
			// A stale leader may never learn about the new term otherwise,
			// because with CheckQuorum/PreVote nodes may not advance their
			// term on votes. Answering makes it step down.
			r.send(Message{To: m.From, Type: MsgAppResp})
		} else if m.Type == MsgPreVote {
			// Tell the pre-candidate about our higher term.
			r.send(Message{To: m.From, Term: r.term, Type: MsgPreVoteResp, Reject: true})
		}
		return nil
	}

	switch m.Type {
	case MsgHup:
		if r.state != StateLeader {
			if r.preVote {
				r.campaign(campaignPreElection)
			} else {
				r.campaign(campaignElection)
			}
		}
	case MsgVote, MsgPreVote:
		canVote := r.vote == m.From ||
			(r.vote == None && r.lead == None) ||
			(m.Type == MsgPreVote && m.Term > r.term)
		if canVote && r.log.isUpToDate(m.Index, m.LogTerm) {
			// Reply with the request's term: for a pre-vote our own term may
			// be lower, and the pre-candidate would ignore a stale reply.
			r.send(Message{To: m.From, Term: m.Term, Type: voteRespType(m.Type)})
			if m.Type == MsgVote {
				r.electionElapsed = 0
				r.vote = m.From
			}
		} else {
			r.send(Message{To: m.From, Term: r.term, Type: voteRespType(m.Type), Reject: true})
		}
	default:
		return r.step(r, m)
	}
	return nil
}

func voteRespType(t MessageType) MessageType {
	if t == MsgPreVote {
		return MsgPreVoteResp
	}
	return MsgVoteResp
}

func (r *Raft) campaign(t campaignType) {
	var term uint64
	var voteMsg MessageType
	if t == campaignPreElection {
		r.becomePreCandidate()
		voteMsg = MsgPreVote
		term = r.term + 1
	} else {
		r.becomeCandidate()
		voteMsg = MsgVote
		term = r.term
	}
	if _, _, res := r.poll(r.id, voteRespType(voteMsg), true); res == voteWon {
		// Single-node cluster.
		if t == campaignPreElection {
			r.campaign(campaignElection)
		} else {
			r.becomeLeader()
		}
		return
	}
	for _, id := range r.peers {
		if id == r.id {
			continue
		}
		r.send(Message{To: id, Term: term, Type: voteMsg, Index: r.log.lastIndex(), LogTerm: r.log.lastTerm()})
	}
}

func (r *Raft) poll(id string, t MessageType, granted bool) (int, int, voteResult) {
	if _, ok := r.votes[id]; !ok {
		r.votes[id] = granted
	}
	g, rej := 0, 0
	for _, v := range r.votes {
		if v {
			g++
		} else {
			rej++
		}
	}
	switch {
	case g >= r.quorum():
		return g, rej, voteWon
	case len(r.peers)-rej < r.quorum():
		return g, rej, voteLost
	}
	return g, rej, votePending
}

// appendEntry appends entries to the leader's log. It returns false if the
// uncommitted-bytes limit would be exceeded.
func (r *Raft) appendEntry(es ...Entry) bool {
	li := r.log.lastIndex()
	var size uint64
	for i := range es {
		es[i].Term = r.term
		es[i].Index = li + 1 + uint64(i)
		size += uint64(len(es[i].Data))
	}
	if r.maxUncommitted > 0 && r.uncommittedBytes > 0 && r.uncommittedBytes+size > r.maxUncommitted {
		return false
	}
	r.uncommittedBytes += size
	li = r.log.append(es...)
	r.prs[r.id].maybeUpdate(li)
	r.maybeCommit()
	return true
}

// maybeCommit advances the commit index to the highest index replicated on
// a quorum, if that entry is from the current term.
func (r *Raft) maybeCommit() bool {
	matches := make([]uint64, 0, len(r.peers))
	for _, id := range r.peers {
		matches = append(matches, r.prs[id].Match)
	}
	slices.Sort(matches)
	mci := matches[len(matches)-r.quorum()]
	old := r.log.committed
	if !r.log.maybeCommit(mci, r.term) {
		return false
	}
	r.reduceUncommitted(old+1, r.log.committed)
	return true
}

func (r *Raft) reduceUncommitted(lo, hi uint64) {
	if r.uncommittedBytes == 0 || lo > hi {
		return
	}
	ents, err := r.log.slice(lo, hi+1, math.MaxUint64)
	if err != nil {
		r.uncommittedBytes = 0
		return
	}
	for _, e := range ents {
		if e.Term != r.term {
			continue
		}
		s := uint64(len(e.Data))
		if s >= r.uncommittedBytes {
			r.uncommittedBytes = 0
			return
		}
		r.uncommittedBytes -= s
	}
}

func (r *Raft) sendAppend(to string) { r.maybeSendAppend(to, true) }

// maybeSendAppend sends an append (or a snapshot, if the needed entries are
// compacted) to a follower. With sendIfEmpty false it only sends when there
// are new entries. It returns whether a message was sent.
func (r *Raft) maybeSendAppend(to string, sendIfEmpty bool) bool {
	pr := r.prs[to]
	if pr.isPaused() {
		return false
	}
	prevIndex := pr.Next - 1
	prevTerm, errt := r.log.term(prevIndex)
	if errors.Is(errt, ErrUnavailable) {
		// Next ran past our log: this is a bookkeeping bug, so recover by
		// probing from the last known match.
		r.logger.Error("follower next index beyond leader log", "peer", to, "next", pr.Next, "last", r.log.lastIndex())
		pr.becomeProbe()
		return false
	}
	ents, erre := r.log.entriesFrom(pr.Next, r.maxMsgSize)
	if errt != nil || erre != nil {
		return r.sendSnapshot(to, pr)
	}
	if len(ents) == 0 && !sendIfEmpty {
		return false
	}
	r.send(Message{To: to, Type: MsgApp, Index: prevIndex, LogTerm: prevTerm, Entries: ents, Commit: r.log.committed})
	switch pr.State {
	case ProgressReplicate:
		if n := len(ents); n > 0 {
			last := ents[n-1].Index
			pr.Next = last + 1
			pr.ins.add(last)
		}
	case ProgressProbe:
		pr.ProbeSent = true
	}
	return true
}

func (r *Raft) sendSnapshot(to string, pr *Progress) bool {
	if !pr.RecentActive {
		// Do not spend a snapshot transfer on a follower that may be down.
		return false
	}
	if r.snapshots == nil {
		r.logger.Error("follower needs a snapshot but no snapshot source is configured", "peer", to)
		return false
	}
	snap, err := r.snapshots.Snapshot()
	if err != nil {
		if !errors.Is(err, ErrSnapshotTemporarilyUnavailable) {
			r.logger.Error("failed to load snapshot", "err", err)
		}
		return false
	}
	if snap.IsEmpty() || snap.Meta.Index < r.log.snapIndex {
		r.logger.Error("snapshot source returned a stale snapshot", "index", snap.Meta.Index, "want", r.log.snapIndex)
		return false
	}
	r.send(Message{To: to, Type: MsgSnap, Snapshot: &snap})
	pr.becomeSnapshot(snap.Meta.Index)
	r.logger.Info("sent snapshot", "peer", to, "index", snap.Meta.Index)
	return true
}

func (r *Raft) bcastAppend() {
	for _, id := range r.peers {
		if id != r.id {
			r.sendAppend(id)
		}
	}
}

func (r *Raft) bcastHeartbeat() {
	r.bcastHeartbeatWithCtx(r.readOnly.lastPendingRequestCtx())
}

func (r *Raft) bcastHeartbeatWithCtx(ctx []byte) {
	for _, id := range r.peers {
		if id == r.id {
			continue
		}
		// Never tell a follower to commit beyond what it is known to have.
		commit := min(r.prs[id].Match, r.log.committed)
		r.send(Message{To: id, Type: MsgHeartbeat, Commit: commit, Context: ctx})
	}
}

func (r *Raft) quorumActive() bool {
	n := 0
	for _, id := range r.peers {
		if id == r.id || r.prs[id].RecentActive {
			n++
		}
	}
	return n >= r.quorum()
}

func (r *Raft) committedEntryInCurrentTerm() bool {
	t, err := r.log.term(r.log.committed)
	return err == nil && t == r.term
}

func (r *Raft) respondReadIndex(req Message, index uint64) {
	if req.From == None || req.From == r.id {
		r.readStates = append(r.readStates, ReadState{Index: index, RequestCtx: req.Context})
		return
	}
	r.send(Message{To: req.From, Type: MsgReadIndexResp, Index: index, Context: req.Context})
}

func (r *Raft) handleReadIndex(m Message) {
	r.readOnly.addRequest(r.log.committed, m)
	r.readOnly.recvAck(r.id, m.Context)
	r.bcastHeartbeatWithCtx(m.Context)
}

func (r *Raft) releasePendingReadIndex() {
	if len(r.pendingReadIndex) == 0 || !r.committedEntryInCurrentTerm() {
		return
	}
	pending := r.pendingReadIndex
	r.pendingReadIndex = nil
	for _, m := range pending {
		r.handleReadIndex(m)
	}
}

func stepLeader(r *Raft, m Message) error {
	switch m.Type {
	case MsgBeat:
		r.bcastHeartbeat()
		return nil
	case MsgCheckQuorum:
		if !r.quorumActive() {
			r.logger.Warn("stepping down: lost contact with a quorum", "term", r.term)
			r.becomeFollower(r.term, None)
			return nil
		}
		for _, id := range r.peers {
			if id != r.id {
				r.prs[id].RecentActive = false
			}
		}
		return nil
	case MsgProp:
		if len(m.Entries) == 0 {
			return errors.New("raft: empty proposal")
		}
		if !r.appendEntry(m.Entries...) {
			return ErrProposalDropped
		}
		r.bcastAppend()
		return nil
	case MsgReadIndex:
		if len(r.peers) == 1 {
			r.respondReadIndex(m, r.log.committed)
			return nil
		}
		if !r.committedEntryInCurrentTerm() {
			// Until the no-op from this term commits, the commit index may
			// lag behind entries committed by the previous leader.
			r.pendingReadIndex = append(r.pendingReadIndex, m)
			return nil
		}
		r.handleReadIndex(m)
		return nil
	}

	pr, ok := r.prs[m.From]
	if !ok || m.From == r.id {
		return nil
	}
	switch m.Type {
	case MsgAppResp:
		pr.RecentActive = true
		if m.Reject {
			nextProbe := m.RejectHint
			if m.LogTerm > 0 {
				nextProbe, _ = r.log.findConflictByTerm(m.RejectHint, m.LogTerm)
			}
			if pr.maybeDecrTo(m.Index, nextProbe) {
				if pr.State == ProgressReplicate {
					pr.becomeProbe()
				}
				r.sendAppend(m.From)
			}
			return nil
		}
		oldPaused := pr.isPaused()
		if !pr.maybeUpdate(m.Index) {
			return nil
		}
		switch {
		case pr.State == ProgressProbe:
			pr.becomeReplicate()
		case pr.State == ProgressSnapshot && pr.Match+1 >= r.log.firstIndex():
			pr.becomeProbe()
			pr.becomeReplicate()
		case pr.State == ProgressReplicate:
			pr.ins.freeLE(m.Index)
		}
		if r.maybeCommit() {
			r.releasePendingReadIndex()
			r.bcastAppend()
		} else if oldPaused {
			r.sendAppend(m.From)
		}
		// Flow control may now allow several messages: keep the pipe full.
		for r.maybeSendAppend(m.From, false) {
		}
	case MsgHeartbeatResp:
		pr.RecentActive = true
		pr.ProbeSent = false
		if pr.State == ProgressReplicate && pr.ins.full() {
			pr.ins.freeFirstOne()
		}
		if pr.Match < r.log.lastIndex() {
			r.sendAppend(m.From)
		}
		if len(m.Context) == 0 {
			return nil
		}
		if len(r.readOnly.recvAck(m.From, m.Context)) < r.quorum() {
			return nil
		}
		for _, rs := range r.readOnly.advance(m.Context) {
			r.respondReadIndex(rs.req, rs.index)
		}
	case MsgSnapStatus:
		if pr.State != ProgressSnapshot {
			return nil
		}
		if m.Reject {
			pr.PendingSnapshot = 0
		}
		pr.becomeProbe()
		// Wait for the follower's response (on success) or the next
		// heartbeat (on failure) before sending again.
		pr.ProbeSent = true
	case MsgUnreachable:
		if pr.State == ProgressReplicate {
			pr.becomeProbe()
		}
	}
	return nil
}

func stepCandidate(r *Raft, m Message) error {
	myResp := MsgVoteResp
	if r.state == StatePreCandidate {
		myResp = MsgPreVoteResp
	}
	switch m.Type {
	case MsgProp, MsgReadIndex:
		return ErrProposalDropped
	case MsgApp:
		r.becomeFollower(m.Term, m.From)
		r.handleAppendEntries(m)
	case MsgHeartbeat:
		r.becomeFollower(m.Term, m.From)
		r.handleHeartbeat(m)
	case MsgSnap:
		r.becomeFollower(m.Term, m.From)
		r.handleSnapshot(m)
	case myResp:
		_, _, res := r.poll(m.From, m.Type, !m.Reject)
		switch res {
		case voteWon:
			if r.state == StatePreCandidate {
				r.campaign(campaignElection)
			} else {
				r.becomeLeader()
				r.bcastAppend()
			}
		case voteLost:
			r.becomeFollower(r.term, None)
		}
	}
	return nil
}

func stepFollower(r *Raft, m Message) error {
	switch m.Type {
	case MsgProp:
		return ErrProposalDropped
	case MsgApp:
		r.electionElapsed = 0
		r.lead = m.From
		r.handleAppendEntries(m)
	case MsgHeartbeat:
		r.electionElapsed = 0
		r.lead = m.From
		r.handleHeartbeat(m)
	case MsgSnap:
		r.electionElapsed = 0
		r.lead = m.From
		r.handleSnapshot(m)
	case MsgReadIndex:
		if r.lead == None {
			return ErrProposalDropped
		}
		m.To = r.lead
		r.send(m)
	case MsgReadIndexResp:
		if len(m.Context) > 0 {
			r.readStates = append(r.readStates, ReadState{Index: m.Index, RequestCtx: m.Context})
		}
	}
	return nil
}

// validAppend checks the shape of an append message before it touches the
// log: entries must be contiguous after Index, and their terms must be
// non-decreasing and no greater than the message term.
func validAppend(m Message) bool {
	prevTerm := m.LogTerm
	for i, e := range m.Entries {
		if e.Index != m.Index+1+uint64(i) || e.Term < prevTerm || e.Term > m.Term {
			return false
		}
		prevTerm = e.Term
	}
	return true
}

func (r *Raft) handleAppendEntries(m Message) {
	if !validAppend(m) {
		r.logger.Error("dropping malformed append", "from", m.From)
		return
	}
	if m.Index < r.log.committed {
		r.send(Message{To: m.From, Type: MsgAppResp, Index: r.log.committed})
		return
	}
	if last, ok := r.log.maybeAppend(m.Index, m.LogTerm, m.Commit, m.Entries); ok {
		r.send(Message{To: m.From, Type: MsgAppResp, Index: last})
		return
	}
	hintIndex := min(m.Index, r.log.lastIndex())
	hintIndex, hintTerm := r.log.findConflictByTerm(hintIndex, m.LogTerm)
	r.send(Message{To: m.From, Type: MsgAppResp, Index: m.Index, Reject: true, RejectHint: hintIndex, LogTerm: hintTerm})
}

func (r *Raft) handleHeartbeat(m Message) {
	commit := m.Commit
	if last := r.log.lastIndex(); commit > last {
		// Only possible if this node lost acknowledged entries (for example
		// a wiped disk). Clamp rather than crash.
		r.logger.Error("heartbeat commit beyond last index", "commit", commit, "last", last)
		commit = last
	}
	r.log.commitTo(commit)
	r.send(Message{To: m.From, Type: MsgHeartbeatResp, Context: m.Context})
}

func (r *Raft) handleSnapshot(m Message) {
	if m.Snapshot == nil || m.Snapshot.IsEmpty() {
		return
	}
	s := *m.Snapshot
	if r.restore(&s) {
		r.send(Message{To: m.From, Type: MsgAppResp, Index: r.log.lastIndex()})
	} else {
		r.send(Message{To: m.From, Type: MsgAppResp, Index: r.log.committed})
	}
}

func (r *Raft) restore(s *Snapshot) bool {
	if s.Meta.Index <= r.log.committed {
		return false
	}
	if r.state != StateFollower {
		// Defense in depth: only a follower may install a snapshot.
		r.logger.Error("non-follower asked to restore a snapshot; stepping down")
		r.becomeFollower(r.term+1, None)
		return false
	}
	if r.log.matchTerm(s.Meta.Index, s.Meta.Term) {
		// We already have the entry: just advance the commit index.
		r.log.commitTo(s.Meta.Index)
		return false
	}
	r.log.restore(s)
	r.logger.Info("restoring snapshot", "index", s.Meta.Index, "term", s.Meta.Term)
	return true
}

// Propose appends one entry if this node is the leader and returns its
// index and term. data must be non-empty.
func (r *Raft) Propose(data []byte) (uint64, uint64, error) {
	return r.ProposeBatch([][]byte{data})
}

// ProposeBatch appends entries in one step (group commit). It returns the
// index of the first entry and the term.
func (r *Raft) ProposeBatch(data [][]byte) (uint64, uint64, error) {
	if len(data) == 0 {
		return 0, 0, errors.New("raft: empty proposal")
	}
	ents := make([]Entry, len(data))
	for i, d := range data {
		if len(d) == 0 {
			return 0, 0, errors.New("raft: proposal data must not be empty")
		}
		ents[i].Data = d
	}
	if err := r.Step(Message{Type: MsgProp, Entries: ents}); err != nil {
		return 0, 0, err
	}
	return ents[0].Index, ents[0].Term, nil
}

// ReadIndex requests a linearizable read. When safe, a ReadState carrying
// ctx is returned through Ready. ctx must be non-empty and unique.
func (r *Raft) ReadIndex(ctx []byte) error {
	if len(ctx) == 0 {
		return errors.New("raft: read index context must not be empty")
	}
	return r.Step(Message{Type: MsgReadIndex, Context: ctx})
}

// ReportUnreachable tells the leader that a message to id was not delivered.
func (r *Raft) ReportUnreachable(id string) {
	_ = r.Step(Message{Type: MsgUnreachable, From: id})
}

// ReportSnapshot tells the leader whether a snapshot transfer to id
// succeeded.
func (r *Raft) ReportSnapshot(id string, ok bool) {
	_ = r.Step(Message{Type: MsgSnapStatus, From: id, Reject: !ok})
}

// Compact discards log entries up to index, after the application has
// durably saved a snapshot covering them.
func (r *Raft) Compact(index uint64) error { return r.log.compact(index) }

// StableEntriesAfter returns persisted entries with index > i. Storage uses
// them to rewrite the live tail of the log when it rotates after a snapshot.
func (r *Raft) StableEntriesAfter(i uint64) []Entry {
	lo := max(i, r.log.snapIndex) + 1
	hi := min(r.log.stabled, r.log.lastIndex())
	if lo > hi {
		return nil
	}
	ents, err := r.log.slice(lo, hi+1, math.MaxUint64)
	if err != nil {
		return nil
	}
	return slices.Clone(ents)
}

// HardState returns the current hard state.
func (r *Raft) HardState() HardState { return r.hardState() }

// HasReady reports whether the application has work to do.
func (r *Raft) HasReady() bool {
	if r.softState() != r.prevSoft || r.hardState() != r.prevHard {
		return true
	}
	if r.log.pendingSnapshot != nil || len(r.msgs) > 0 || len(r.readStates) > 0 {
		return true
	}
	return len(r.log.unstableEntries()) > 0 || r.log.hasNextCommittedEnts()
}

// Ready returns the pending work. The application must process it and then
// call Advance before calling Ready again.
func (r *Raft) Ready() Ready {
	rd := Ready{
		Entries:          slices.Clone(r.log.unstableEntries()),
		CommittedEntries: slices.Clone(r.log.nextCommittedEnts()),
		Messages:         r.msgs,
		ReadStates:       r.readStates,
		Snapshot:         r.log.pendingSnapshot,
	}
	if ss := r.softState(); ss != r.prevSoft {
		rd.SoftState = &ss
		r.prevSoft = ss
	}
	hs := r.hardState()
	if hs != r.prevHard {
		rd.HardState = hs
	}
	rd.MustSync = len(rd.Entries) > 0 || rd.Snapshot != nil ||
		hs.Term != r.prevHard.Term || hs.Vote != r.prevHard.Vote
	r.msgs = nil
	r.readStates = nil
	return rd
}

// Advance tells the core that the application processed rd.
func (r *Raft) Advance(rd Ready) {
	if !rd.HardState.IsEmpty() {
		r.prevHard = rd.HardState
	}
	if rd.Snapshot != nil {
		r.log.stableSnapTo(rd.Snapshot.Meta.Index)
		if rd.Snapshot.Meta.Index > r.log.applied {
			r.log.appliedTo(rd.Snapshot.Meta.Index)
		}
	}
	if n := len(rd.Entries); n > 0 {
		last := rd.Entries[n-1]
		r.log.stableTo(last.Index, last.Term)
	}
	if n := len(rd.CommittedEntries); n > 0 {
		r.log.appliedTo(rd.CommittedEntries[n-1].Index)
	}
}

// Status returns a summary for monitoring.
func (r *Raft) Status() Status {
	s := Status{
		ID:        r.id,
		State:     r.state,
		Term:      r.term,
		Vote:      r.vote,
		Lead:      r.lead,
		Commit:    r.log.committed,
		Applied:   r.log.applied,
		LastIndex: r.log.lastIndex(),
		SnapIndex: r.log.snapIndex,
	}
	if r.state == StateLeader {
		for _, id := range r.peers {
			pr := r.prs[id]
			s.Peers = append(s.Peers, PeerStatus{
				ID:           id,
				Match:        pr.Match,
				Next:         pr.Next,
				State:        pr.State.String(),
				RecentActive: pr.RecentActive || id == r.id,
			})
		}
	}
	return s
}
