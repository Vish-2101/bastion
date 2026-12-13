// Package raft implements the Raft consensus algorithm as a deterministic,
// single-threaded state machine, in the style of etcd's raft library but
// written from scratch.
//
// The core (Raft) performs no I/O and reads no clocks. It is driven by three
// inputs (Tick, Step and proposals) and reports what the application must do
// through Ready: entries and state to persist, messages to send, committed
// entries to apply, and linearizable read indexes. Because the core is a pure
// function of its inputs and a seeded random source, the deterministic
// simulator in internal/sim can replay any failure scenario exactly from a
// seed.
//
// Implemented: leader election with randomized timeouts, PreVote,
// CheckQuorum (leader leases for vote rejection), log replication with
// pipelining and flow control, fast log backtracking, log compaction,
// InstallSnapshot, and ReadIndex linearizable reads (including follower
// reads). Membership is static.
package raft

import "fmt"

// None is the empty node ID, used when there is no leader or no vote.
const None = ""

// StateType is the role of a node.
type StateType uint8

// Possible node roles.
const (
	StateFollower StateType = iota
	StateCandidate
	StateLeader
	StatePreCandidate
)

func (s StateType) String() string {
	switch s {
	case StateFollower:
		return "follower"
	case StateCandidate:
		return "candidate"
	case StateLeader:
		return "leader"
	case StatePreCandidate:
		return "pre-candidate"
	default:
		return fmt.Sprintf("state(%d)", uint8(s))
	}
}

// Entry is one record in the replicated log. An entry with nil Data is a
// no-op, which a new leader appends to commit entries from earlier terms.
type Entry struct {
	Term  uint64
	Index uint64
	Data  []byte
}

// HardState is the state a node must persist before it acts on it.
type HardState struct {
	Term   uint64
	Vote   string
	Commit uint64
}

// IsEmpty reports whether h is the zero value.
func (h HardState) IsEmpty() bool { return h == HardState{} }

// SnapshotMeta identifies the last log entry a snapshot covers.
type SnapshotMeta struct {
	Index uint64
	Term  uint64
}

// Snapshot is a serialized state machine image plus its metadata.
type Snapshot struct {
	Meta SnapshotMeta
	Data []byte
}

// IsEmpty reports whether the snapshot covers no entries.
func (s *Snapshot) IsEmpty() bool { return s == nil || s.Meta.Index == 0 }

// MessageType identifies a Raft message.
type MessageType uint8

// Message types. Types marked "local" never cross the network: the transport
// drops them if a peer sends one.
const (
	MsgHup           MessageType = iota // local: start an election
	MsgBeat                             // local: leader heartbeat tick
	MsgProp                             // local: propose entries
	MsgApp                              // append entries
	MsgAppResp                          // append entries response
	MsgVote                             // request vote
	MsgVoteResp                         // vote response
	MsgPreVote                          // pre-vote request
	MsgPreVoteResp                      // pre-vote response
	MsgSnap                             // install snapshot
	MsgHeartbeat                        // leader heartbeat
	MsgHeartbeatResp                    // heartbeat response
	MsgReadIndex                        // linearizable read request
	MsgReadIndexResp                    // linearizable read response
	MsgUnreachable                      // local: transport could not reach a peer
	MsgSnapStatus                       // local: result of sending a snapshot
	MsgCheckQuorum                      // local: leader checks it still has a quorum
	numMessageTypes
)

var messageTypeNames = [...]string{
	"MsgHup", "MsgBeat", "MsgProp", "MsgApp", "MsgAppResp", "MsgVote",
	"MsgVoteResp", "MsgPreVote", "MsgPreVoteResp", "MsgSnap", "MsgHeartbeat",
	"MsgHeartbeatResp", "MsgReadIndex", "MsgReadIndexResp", "MsgUnreachable",
	"MsgSnapStatus", "MsgCheckQuorum",
}

func (t MessageType) String() string {
	if int(t) < len(messageTypeNames) {
		return messageTypeNames[t]
	}
	return fmt.Sprintf("MessageType(%d)", uint8(t))
}

// IsRemote reports whether a peer may legitimately send this message type.
func (t MessageType) IsRemote() bool {
	switch t {
	case MsgApp, MsgAppResp, MsgVote, MsgVoteResp, MsgPreVote, MsgPreVoteResp,
		MsgSnap, MsgHeartbeat, MsgHeartbeatResp, MsgReadIndex, MsgReadIndexResp:
		return true
	}
	return false
}

// Message is the unit of communication between Raft nodes.
type Message struct {
	Type    MessageType
	From    string
	To      string
	Term    uint64
	LogTerm uint64 // MsgApp: term of Index. Votes: candidate's last log term. MsgAppResp reject: hint term.
	Index   uint64 // MsgApp: index preceding Entries. Votes: last log index. MsgAppResp: last matched index.
	Entries []Entry
	Commit  uint64
	Reject  bool
	// RejectHint is the follower's best guess of where its log diverges.
	RejectHint uint64
	Snapshot   *Snapshot
	// Context carries the request ID of a ReadIndex request.
	Context []byte
}

func (m Message) String() string {
	return fmt.Sprintf("%s %s->%s term=%d logterm=%d index=%d commit=%d entries=%d reject=%v",
		m.Type, m.From, m.To, m.Term, m.LogTerm, m.Index, m.Commit, len(m.Entries), m.Reject)
}

// ReadState reports that a ReadIndex request identified by RequestCtx may be
// served once the local state machine has applied Index.
type ReadState struct {
	Index      uint64
	RequestCtx []byte
}

// SoftState is volatile state that the application may want to observe.
type SoftState struct {
	Lead  string
	State StateType
}

// Ready bundles everything the application must do after the core changed
// state. The application must handle a Ready in this order:
//
//  1. Persist Snapshot (if any), then HardState and Entries. Fsync if MustSync.
//  2. Send Messages. They may only leave after step 1, because they can
//     acknowledge the state persisted there.
//  3. Restore the state machine from Snapshot, then apply CommittedEntries.
//  4. Call Advance.
type Ready struct {
	SoftState        *SoftState
	HardState        HardState
	ReadStates       []ReadState
	Entries          []Entry
	Snapshot         *Snapshot
	CommittedEntries []Entry
	Messages         []Message
	MustSync         bool
}

// ProgressState is the leader's replication mode for one follower.
type ProgressState uint8

// Replication modes.
const (
	// ProgressProbe sends one append at a time until the follower's match
	// index is known.
	ProgressProbe ProgressState = iota
	// ProgressReplicate streams appends optimistically, bounded by the
	// in-flight window.
	ProgressReplicate
	// ProgressSnapshot waits for a snapshot transfer to complete.
	ProgressSnapshot
)

func (s ProgressState) String() string {
	switch s {
	case ProgressProbe:
		return "probe"
	case ProgressReplicate:
		return "replicate"
	case ProgressSnapshot:
		return "snapshot"
	}
	return "unknown"
}

// PeerStatus is the leader's view of one follower.
type PeerStatus struct {
	ID           string `json:"id"`
	Match        uint64 `json:"match"`
	Next         uint64 `json:"next"`
	State        string `json:"state"`
	RecentActive bool   `json:"recent_active"`
}

// Status is a point-in-time summary of a node, for monitoring.
type Status struct {
	ID        string
	State     StateType
	Term      uint64
	Vote      string
	Lead      string
	Commit    uint64
	Applied   uint64
	LastIndex uint64
	SnapIndex uint64
	Peers     []PeerStatus // leader only
}
