package raft

// inflights tracks the last index of each append message sent to a follower
// in replicate mode but not yet acknowledged. It bounds how far the leader
// runs ahead of a follower.
type inflights struct {
	size int
	buf  []uint64 // ascending
}

func newInflights(size int) *inflights { return &inflights{size: size} }

func (in *inflights) add(index uint64) {
	if in.full() {
		panic("raft: cannot add to a full inflights window")
	}
	in.buf = append(in.buf, index)
}

// freeLE frees every in-flight message whose last index is <= to.
func (in *inflights) freeLE(to uint64) {
	i := 0
	for i < len(in.buf) && in.buf[i] <= to {
		i++
	}
	in.buf = in.buf[i:]
	if len(in.buf) == 0 {
		in.buf = nil
	}
}

func (in *inflights) freeFirstOne() {
	if len(in.buf) > 0 {
		in.freeLE(in.buf[0])
	}
}

func (in *inflights) full() bool { return len(in.buf) >= in.size }
func (in *inflights) count() int { return len(in.buf) }
func (in *inflights) reset()     { in.buf = nil }

// Progress is the leader's view of one follower's log (Raft §5.3, extended
// with etcd-style flow control).
type Progress struct {
	Match, Next uint64
	State       ProgressState
	// PendingSnapshot is the index of the snapshot being sent, if any.
	PendingSnapshot uint64
	// RecentActive is set when the follower responds, and cleared by each
	// CheckQuorum round.
	RecentActive bool
	// ProbeSent pauses a probing follower until it answers.
	ProbeSent bool
	ins       *inflights
}

func (p *Progress) resetState(s ProgressState) {
	p.ProbeSent = false
	p.PendingSnapshot = 0
	p.State = s
	p.ins.reset()
}

func (p *Progress) becomeProbe() {
	if p.State == ProgressSnapshot {
		pending := p.PendingSnapshot
		p.resetState(ProgressProbe)
		p.Next = max(p.Match+1, pending+1)
		return
	}
	p.resetState(ProgressProbe)
	p.Next = p.Match + 1
}

func (p *Progress) becomeReplicate() {
	p.resetState(ProgressReplicate)
	p.Next = p.Match + 1
}

func (p *Progress) becomeSnapshot(index uint64) {
	p.resetState(ProgressSnapshot)
	p.PendingSnapshot = index
}

// maybeUpdate records a successful append up to n. It reports whether Match
// advanced.
func (p *Progress) maybeUpdate(n uint64) bool {
	updated := false
	if p.Match < n {
		p.Match = n
		updated = true
		p.ProbeSent = false
	}
	p.Next = max(p.Next, n+1)
	return updated
}

// maybeDecrTo handles a rejected append for index rejected, where matchHint
// is the follower's guess of the last matching index. It returns false if the
// rejection is stale.
func (p *Progress) maybeDecrTo(rejected, matchHint uint64) bool {
	if p.State == ProgressReplicate {
		if rejected <= p.Match {
			return false
		}
		p.Next = p.Match + 1
		return true
	}
	// Probes carry one message at a time, so any rejection that is not for
	// Next-1 is stale.
	if p.Next-1 != rejected {
		return false
	}
	p.Next = max(min(rejected, matchHint+1), p.Match+1)
	p.ProbeSent = false
	return true
}

func (p *Progress) isPaused() bool {
	switch p.State {
	case ProgressProbe:
		return p.ProbeSent
	case ProgressReplicate:
		return p.ins.full()
	default:
		return true
	}
}
