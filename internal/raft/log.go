package raft

import (
	"errors"
	"fmt"
	"slices"
)

// Errors returned when reading the log.
var (
	ErrCompacted   = errors.New("raft: requested index is compacted")
	ErrUnavailable = errors.New("raft: requested index is beyond the last index")
)

// entryOverhead approximates the per-entry encoding overhead in bytes, used
// when bounding message and batch sizes.
const entryOverhead = 24

// raftLog is the in-memory replicated log: a compacted prefix described by
// (snapIndex, snapTerm), followed by entries.
//
// Invariants: snapIndex <= applied <= committed <= lastIndex, and
// entries[i].Index == snapIndex+1+i.
//
// Slices handed out by this type (in messages and Ready) are never mutated
// afterwards: truncation always copies into a fresh backing array.
type raftLog struct {
	snapIndex uint64
	snapTerm  uint64
	entries   []Entry
	committed uint64
	applied   uint64
	// stabled is the highest index known to be persisted.
	stabled uint64
	// pendingSnapshot was received from the leader and is not yet persisted
	// and applied.
	pendingSnapshot *Snapshot
	// maxApplyBytes bounds the committed entries handed out in one Ready.
	maxApplyBytes uint64
}

func newLog(snap SnapshotMeta, ents []Entry, hs HardState, applied, maxApplyBytes uint64) (*raftLog, error) {
	for i, e := range ents {
		if want := snap.Index + 1 + uint64(i); e.Index != want {
			return nil, fmt.Errorf("raft: log entry %d has index %d, want %d", i, e.Index, want)
		}
		if e.Term < snap.Term {
			return nil, fmt.Errorf("raft: log entry %d has term %d below snapshot term %d", e.Index, e.Term, snap.Term)
		}
		if i > 0 && e.Term < ents[i-1].Term {
			return nil, fmt.Errorf("raft: log terms decrease at index %d", e.Index)
		}
	}
	l := &raftLog{
		snapIndex:     snap.Index,
		snapTerm:      snap.Term,
		entries:       slices.Clone(ents),
		maxApplyBytes: maxApplyBytes,
	}
	l.stabled = l.lastIndex()
	commit := max(hs.Commit, snap.Index)
	if commit > l.lastIndex() {
		return nil, fmt.Errorf("raft: commit index %d is beyond last index %d", commit, l.lastIndex())
	}
	l.committed = commit
	applied = max(applied, snap.Index)
	if applied > commit {
		return nil, fmt.Errorf("raft: applied index %d is beyond commit index %d", applied, commit)
	}
	l.applied = applied
	return l, nil
}

func (l *raftLog) firstIndex() uint64 { return l.snapIndex + 1 }

func (l *raftLog) lastIndex() uint64 { return l.snapIndex + uint64(len(l.entries)) }

func (l *raftLog) lastTerm() uint64 {
	t, err := l.term(l.lastIndex())
	if err != nil {
		panic(fmt.Sprintf("raft: unexpected error reading last term: %v", err))
	}
	return t
}

func (l *raftLog) term(i uint64) (uint64, error) {
	switch {
	case i == l.snapIndex:
		return l.snapTerm, nil
	case i < l.snapIndex:
		return 0, ErrCompacted
	case i > l.lastIndex():
		return 0, ErrUnavailable
	}
	return l.entries[i-l.snapIndex-1].Term, nil
}

func (l *raftLog) matchTerm(i, t uint64) bool {
	tt, err := l.term(i)
	return err == nil && tt == t
}

// isUpToDate reports whether a log ending at (lasti, term) is at least as
// up-to-date as this one (Raft §5.4.1).
func (l *raftLog) isUpToDate(lasti, term uint64) bool {
	lt := l.lastTerm()
	return term > lt || (term == lt && lasti >= l.lastIndex())
}

// findConflict returns the index of the first entry in ents that is missing
// from or conflicts with the log, or 0 if all entries are already present.
func (l *raftLog) findConflict(ents []Entry) uint64 {
	for _, e := range ents {
		if !l.matchTerm(e.Index, e.Term) {
			return e.Index
		}
	}
	return 0
}

// findConflictByTerm returns the largest index <= index whose term is <= term,
// or whose term is unknown because it is compacted. It lets a follower point
// the leader past a whole term of conflicting entries in one round trip.
func (l *raftLog) findConflictByTerm(index, term uint64) (uint64, uint64) {
	for ; index > 0; index-- {
		ourTerm, err := l.term(index)
		if err != nil {
			return index, 0
		}
		if ourTerm <= term {
			return index, ourTerm
		}
	}
	return 0, 0
}

// maybeAppend implements the receiver side of AppendEntries. It returns the
// index of the last entry the message covers and whether the log matched at
// prevIndex.
func (l *raftLog) maybeAppend(prevIndex, prevTerm, committed uint64, ents []Entry) (uint64, bool) {
	if !l.matchTerm(prevIndex, prevTerm) {
		return 0, false
	}
	lastNew := prevIndex + uint64(len(ents))
	ci := l.findConflict(ents)
	switch {
	case ci == 0:
	case ci <= l.committed:
		panic(fmt.Sprintf("raft: entry %d conflicts with committed entry (committed=%d)", ci, l.committed))
	default:
		l.append(ents[ci-(prevIndex+1):]...)
	}
	l.commitTo(min(committed, lastNew))
	return lastNew, true
}

// append adds entries, truncating any existing entries at or after the first
// new index. It returns the new last index.
func (l *raftLog) append(ents ...Entry) uint64 {
	if len(ents) == 0 {
		return l.lastIndex()
	}
	after := ents[0].Index - 1
	if after < l.committed {
		panic(fmt.Sprintf("raft: cannot truncate at %d below commit index %d", after, l.committed))
	}
	if after < l.lastIndex() {
		// Copy so that slices previously handed out are never overwritten.
		kept := l.entries[:after-l.snapIndex]
		l.entries = append(slices.Clone(kept), ents...)
		l.stabled = min(l.stabled, after)
		return l.lastIndex()
	}
	if after != l.lastIndex() {
		panic(fmt.Sprintf("raft: gap in log: appending %d after last index %d", ents[0].Index, l.lastIndex()))
	}
	l.entries = append(l.entries, ents...)
	return l.lastIndex()
}

// slice returns entries in [lo, hi), keeping their total size within
// maxBytes but always returning at least one entry.
func (l *raftLog) slice(lo, hi, maxBytes uint64) ([]Entry, error) {
	if lo > hi {
		panic(fmt.Sprintf("raft: invalid slice %d > %d", lo, hi))
	}
	if lo <= l.snapIndex {
		return nil, ErrCompacted
	}
	if hi > l.lastIndex()+1 {
		panic(fmt.Sprintf("raft: slice [%d,%d) out of bound (last=%d)", lo, hi, l.lastIndex()))
	}
	if lo == hi {
		return nil, nil
	}
	ents := l.entries[lo-l.snapIndex-1 : hi-l.snapIndex-1]
	return limitSize(ents, maxBytes), nil
}

// entriesFrom returns entries starting at i, bounded by maxBytes.
func (l *raftLog) entriesFrom(i, maxBytes uint64) ([]Entry, error) {
	if i > l.lastIndex() {
		return nil, nil
	}
	return l.slice(i, l.lastIndex()+1, maxBytes)
}

func limitSize(ents []Entry, maxBytes uint64) []Entry {
	if len(ents) == 0 {
		return ents
	}
	size := uint64(len(ents[0].Data) + entryOverhead)
	n := 1
	for ; n < len(ents); n++ {
		size += uint64(len(ents[n].Data) + entryOverhead)
		if size > maxBytes {
			break
		}
	}
	return ents[:n:n]
}

func (l *raftLog) commitTo(c uint64) {
	if c <= l.committed {
		return
	}
	if c > l.lastIndex() {
		panic(fmt.Sprintf("raft: commit index %d is out of range (last=%d)", c, l.lastIndex()))
	}
	l.committed = c
}

// maybeCommit advances the commit index to maxIndex if the entry there is
// from the given term. A leader only commits entries from its own term by
// counting replicas (Raft §5.4.2).
func (l *raftLog) maybeCommit(maxIndex, term uint64) bool {
	if maxIndex <= l.committed {
		return false
	}
	if t, err := l.term(maxIndex); err == nil && t == term {
		l.commitTo(maxIndex)
		return true
	}
	return false
}

func (l *raftLog) appliedTo(i uint64) {
	if i == 0 {
		return
	}
	if i > l.committed || i < l.applied {
		panic(fmt.Sprintf("raft: applied(%d) out of range [applied(%d), committed(%d)]", i, l.applied, l.committed))
	}
	l.applied = i
}

func (l *raftLog) stableTo(i, t uint64) {
	if i > l.stabled && l.matchTerm(i, t) {
		l.stabled = i
	}
}

func (l *raftLog) stableSnapTo(i uint64) {
	if l.pendingSnapshot != nil && l.pendingSnapshot.Meta.Index == i {
		l.pendingSnapshot = nil
	}
}

func (l *raftLog) unstableEntries() []Entry {
	if l.stabled >= l.lastIndex() {
		return nil
	}
	start := max(l.stabled+1, l.firstIndex())
	ents := l.entries[start-l.snapIndex-1:]
	return ents[:len(ents):len(ents)]
}

func (l *raftLog) hasNextCommittedEnts() bool {
	return l.pendingSnapshot == nil && l.committed > l.applied
}

func (l *raftLog) nextCommittedEnts() []Entry {
	if !l.hasNextCommittedEnts() {
		return nil
	}
	lo := max(l.applied+1, l.firstIndex())
	ents, err := l.slice(lo, l.committed+1, l.maxApplyBytes)
	if err != nil {
		panic(fmt.Sprintf("raft: committed entries unavailable: %v", err))
	}
	return ents
}

// restore replaces the log with a snapshot received from the leader.
func (l *raftLog) restore(s *Snapshot) {
	l.snapIndex = s.Meta.Index
	l.snapTerm = s.Meta.Term
	l.entries = nil
	l.committed = s.Meta.Index
	l.stabled = s.Meta.Index
	l.pendingSnapshot = s
}

// compact discards entries up to and including i, which must be applied.
func (l *raftLog) compact(i uint64) error {
	if i <= l.snapIndex {
		return ErrCompacted
	}
	if i > l.applied {
		return fmt.Errorf("raft: cannot compact to %d beyond applied index %d", i, l.applied)
	}
	t, err := l.term(i)
	if err != nil {
		return err
	}
	l.entries = slices.Clone(l.entries[i-l.snapIndex:])
	l.snapIndex, l.snapTerm = i, t
	return nil
}
