package kv

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/Vish-2101/bastion/internal/raft"
)

// Code is the outcome of applying a command.
type Code uint8

// Result codes. Values are part of the snapshot format.
const (
	CodeOK                 Code = 0
	CodeNotFound           Code = 1
	CodePreconditionFailed Code = 2
	CodeQuotaExceeded      Code = 3
	CodeStaleSequence      Code = 4
	CodeInvalid            Code = 5
	CodeRejected           Code = 6
)

func (c Code) String() string {
	switch c {
	case CodeOK:
		return "ok"
	case CodeNotFound:
		return "not_found"
	case CodePreconditionFailed:
		return "precondition_failed"
	case CodeQuotaExceeded:
		return "quota_exceeded"
	case CodeStaleSequence:
		return "stale_sequence"
	case CodeInvalid:
		return "invalid"
	case CodeRejected:
		return "rejected"
	}
	return "unknown"
}

// Result is what applying a command produced.
type Result struct {
	Code Code
	// Version is the key's new version after a successful write, or its
	// current version after a failed precondition (0 if absent).
	Version uint64
	// Index is the log index at which the command was applied.
	Index uint64
	// Succeeded reports whether a transaction's conditions held.
	Succeeded bool
}

// Item is a stored value. Items are immutable once stored: a write replaces
// the pointer, which lets snapshots copy the map without copying values.
type Item struct {
	Value []byte
	// Version is the log index of the last write (like etcd's mod revision).
	Version uint64
	// Created is the log index at which the key was created.
	Created uint64
}

type tenant struct {
	name        string
	items       map[string]*Item
	bytes       uint64
	ephemeral   bool
	lastWriteMS int64
	lru         *list.Element // position in FSM.ephemeral (ephemeral tenants only)
}

type session struct {
	key       string
	lastSeq   uint64
	result    Result
	lastIndex uint64
	lru       *list.Element
}

// Fault is an active chaos fault recorded in the replicated state.
type Fault struct {
	Action  ChaosAction `json:"action"`
	Target  string      `json:"target"`
	StartMS int64       `json:"start_ms"`
	UntilMS int64       `json:"until_ms"`
	Index   uint64      `json:"index"`
}

// Stats counts applied operations. They are part of the replicated state,
// so every replica reports the same numbers at the same index.
type Stats struct {
	Puts                 uint64 `json:"puts"`
	Deletes              uint64 `json:"deletes"`
	Txns                 uint64 `json:"txns"`
	TxnsFailed           uint64 `json:"txns_failed"`
	PreconditionFailures uint64 `json:"precondition_failures"`
	QuotaRejections      uint64 `json:"quota_rejections"`
	ChaosAccepted        uint64 `json:"chaos_accepted"`
	ChaosRejected        uint64 `json:"chaos_rejected"`
}

const digestRing = 512

type digestPoint struct {
	index  uint64
	digest [32]byte
}

// FSM is the replicated state machine. Apply and Restore run on the Raft
// goroutine; reads may run concurrently from API goroutines.
type FSM struct {
	mu        sync.RWMutex
	tenants   map[string]*tenant
	ephemeral *list.List // of *tenant, least recently written first
	sessions  map[string]*session
	sessLRU   *list.List // of *session, least recently used first

	appliedIndex uint64
	appliedTerm  uint64
	nowMS        int64
	digest       [32]byte
	digests      []digestPoint

	faults         []Fault // the latest accepted fault (at most one is active)
	lastFaultEndMS int64
	stats          Stats
	totalKeys      uint64
	totalBytes     uint64
}

// NewFSM returns an empty state machine.
func NewFSM() *FSM {
	return &FSM{
		tenants:   make(map[string]*tenant),
		ephemeral: list.New(),
		sessions:  make(map[string]*session),
		sessLRU:   list.New(),
	}
}

func itemSize(key string, it *Item) uint64 {
	if it == nil {
		return 0
	}
	return uint64(len(key) + len(it.Value))
}

func condHolds(c Cond, cur *Item) bool {
	switch c.Kind {
	case CondNone:
		return true
	case CondVersion:
		return cur != nil && cur.Version == c.Version
	case CondNotExists:
		return cur == nil
	case CondExists:
		return cur != nil
	}
	return false
}

func versionOf(it *Item) uint64 {
	if it == nil {
		return 0
	}
	return it.Version
}

// Apply applies one committed entry and returns the decoded command (nil for
// no-ops and undecodable entries) and its result.
func (f *FSM) Apply(ent raft.Entry) (*Command, Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appliedIndex = ent.Index
	f.appliedTerm = ent.Term
	f.updateDigest(ent)
	if ent.Data == nil {
		return nil, Result{Index: ent.Index}
	}
	cmd, err := DecodeCommand(ent.Data)
	if err != nil {
		// Every replica sees the same bytes, so every replica rejects this
		// entry identically and the state stays consistent.
		return nil, Result{Code: CodeInvalid, Index: ent.Index}
	}
	f.nowMS = max(f.nowMS, cmd.TimeMS)
	if cmd.ClientID != "" {
		if s, ok := f.sessions[sessionKey(cmd.Principal, cmd.ClientID)]; ok {
			switch {
			case cmd.Seq == s.lastSeq:
				// A retry of a request that already applied: return the
				// original result instead of applying it twice.
				return cmd, s.result
			case cmd.Seq < s.lastSeq:
				return cmd, Result{Code: CodeStaleSequence, Index: ent.Index}
			}
		}
	}
	res := f.apply(cmd, ent.Index)
	res.Index = ent.Index
	if cmd.ClientID != "" {
		f.recordSession(cmd, res, ent.Index)
	}
	return cmd, res
}

func (f *FSM) apply(cmd *Command, index uint64) Result {
	switch cmd.Op {
	case OpPut:
		return f.put(cmd, index)
	case OpDelete:
		return f.del(cmd, index)
	case OpTxn:
		return f.txn(cmd, index)
	case OpExpireTenants:
		f.expireTenants(cmd.CutoffMS)
		return Result{Code: CodeOK}
	case OpChaos:
		return f.chaos(cmd, index)
	}
	return Result{Code: CodeInvalid}
}

func sessionKey(principal, clientID string) string { return principal + "\x00" + clientID }

func (f *FSM) recordSession(cmd *Command, res Result, index uint64) {
	key := sessionKey(cmd.Principal, cmd.ClientID)
	s, ok := f.sessions[key]
	if !ok {
		if lim := cmd.Limits.MaxSessions; lim > 0 {
			for uint64(len(f.sessions)) >= lim {
				oldest := f.sessLRU.Front()
				if oldest == nil {
					break
				}
				os := oldest.Value.(*session)
				f.sessLRU.Remove(oldest)
				delete(f.sessions, os.key)
			}
		}
		s = &session{key: key}
		s.lru = f.sessLRU.PushBack(s)
		f.sessions[key] = s
	} else {
		f.sessLRU.MoveToBack(s.lru)
	}
	s.lastSeq = cmd.Seq
	s.result = res
	s.lastIndex = index
}

// tenantFor returns the command's tenant, creating it if create is set. For
// ephemeral tenants it enforces the cluster-wide cap by evicting the least
// recently written playground tenant.
func (f *FSM) tenantFor(cmd *Command, create bool) *tenant {
	t := f.tenants[cmd.Tenant]
	if t != nil || !create {
		return t
	}
	t = &tenant{name: cmd.Tenant, items: make(map[string]*Item), ephemeral: cmd.Ephemeral}
	if t.ephemeral {
		if lim := cmd.Limits.MaxEphemeralTenant; lim > 0 {
			// #nosec G115 -- a length is never negative
			for uint64(f.ephemeral.Len()) >= lim {
				f.dropTenant(f.ephemeral.Front().Value.(*tenant))
			}
		}
		t.lru = f.ephemeral.PushBack(t)
	}
	f.tenants[t.name] = t
	return t
}

func (f *FSM) touch(t *tenant) {
	t.lastWriteMS = f.nowMS
	if t.lru != nil {
		f.ephemeral.MoveToBack(t.lru)
	}
}

func (f *FSM) dropTenant(t *tenant) {
	f.totalKeys -= uint64(len(t.items))
	f.totalBytes -= t.bytes
	if t.lru != nil {
		f.ephemeral.Remove(t.lru)
	}
	delete(f.tenants, t.name)
}

func (f *FSM) maybeDropEmpty(t *tenant) {
	if len(t.items) == 0 && !t.ephemeral {
		f.dropTenant(t)
	}
}

func (f *FSM) setItem(t *tenant, key string, it *Item) {
	old := t.items[key]
	if old == nil {
		f.totalKeys++
	}
	oldSize, newSize := itemSize(key, old), itemSize(key, it)
	t.bytes = t.bytes - oldSize + newSize
	f.totalBytes = f.totalBytes - oldSize + newSize
	t.items[key] = it
}

func (f *FSM) deleteItem(t *tenant, key string) {
	old := t.items[key]
	if old == nil {
		return
	}
	size := itemSize(key, old)
	t.bytes -= size
	f.totalBytes -= size
	f.totalKeys--
	delete(t.items, key)
}

// quotaOK checks the per-tenant limits for a tenant that would end up with
// keys items and bytes bytes.
func quotaOK(l Limits, keys, bytes uint64) bool {
	if l.MaxKeys > 0 && keys > l.MaxKeys {
		return false
	}
	if l.MaxBytes > 0 && bytes > l.MaxBytes {
		return false
	}
	return true
}

func (f *FSM) put(cmd *Command, index uint64) Result {
	t := f.tenantFor(cmd, false)
	var cur *Item
	var keys, bytes uint64
	if t != nil {
		cur = t.items[cmd.Key]
		keys, bytes = uint64(len(t.items)), t.bytes
	}
	if !condHolds(cmd.Cond, cur) {
		f.stats.PreconditionFailures++
		return Result{Code: CodePreconditionFailed, Version: versionOf(cur)}
	}
	newItem := &Item{Value: cmd.Value, Version: index, Created: index}
	if cur != nil {
		newItem.Created = cur.Created
	} else {
		keys++
	}
	bytes = bytes - itemSize(cmd.Key, cur) + itemSize(cmd.Key, newItem)
	if (cmd.Limits.MaxValue > 0 && uint64(len(cmd.Value)) > cmd.Limits.MaxValue) || !quotaOK(cmd.Limits, keys, bytes) {
		f.stats.QuotaRejections++
		return Result{Code: CodeQuotaExceeded, Version: versionOf(cur)}
	}
	t = f.tenantFor(cmd, true)
	f.setItem(t, cmd.Key, newItem)
	f.touch(t)
	f.stats.Puts++
	return Result{Code: CodeOK, Version: index}
}

func (f *FSM) del(cmd *Command, index uint64) Result {
	t := f.tenantFor(cmd, false)
	var cur *Item
	if t != nil {
		cur = t.items[cmd.Key]
	}
	if !condHolds(cmd.Cond, cur) {
		f.stats.PreconditionFailures++
		return Result{Code: CodePreconditionFailed, Version: versionOf(cur)}
	}
	if cur == nil {
		return Result{Code: CodeNotFound}
	}
	f.deleteItem(t, cmd.Key)
	f.touch(t)
	f.maybeDropEmpty(t)
	f.stats.Deletes++
	return Result{Code: CodeOK, Version: index}
}

func (f *FSM) txn(cmd *Command, index uint64) Result {
	t := f.tenantFor(cmd, false)
	lookup := func(k string) *Item {
		if t == nil {
			return nil
		}
		return t.items[k]
	}
	for _, c := range cmd.Txn.Conds {
		if !condHolds(c.Cond, lookup(c.Key)) {
			f.stats.TxnsFailed++
			return Result{Code: CodePreconditionFailed, Version: versionOf(lookup(c.Key))}
		}
	}
	// Check quotas against the final state before touching anything, so
	// the transaction applies completely or not at all.
	final := make(map[string]*Item, len(cmd.Txn.Ops))
	for _, op := range cmd.Txn.Ops {
		if op.Op == OpPut {
			if cmd.Limits.MaxValue > 0 && uint64(len(op.Value)) > cmd.Limits.MaxValue {
				f.stats.QuotaRejections++
				return Result{Code: CodeQuotaExceeded}
			}
			final[op.Key] = &Item{Value: op.Value, Version: index, Created: index}
		} else {
			final[op.Key] = nil
		}
	}
	var keys, bytes uint64
	if t != nil {
		keys, bytes = uint64(len(t.items)), t.bytes
	}
	for k, it := range final {
		cur := lookup(k)
		switch {
		case cur == nil && it != nil:
			keys++
		case cur != nil && it == nil:
			keys--
		}
		bytes = bytes - itemSize(k, cur) + itemSize(k, it)
	}
	if !quotaOK(cmd.Limits, keys, bytes) {
		f.stats.QuotaRejections++
		return Result{Code: CodeQuotaExceeded}
	}
	t = f.tenantFor(cmd, true)
	for _, op := range cmd.Txn.Ops {
		if op.Op == OpPut {
			it := &Item{Value: op.Value, Version: index, Created: index}
			if cur := t.items[op.Key]; cur != nil {
				it.Created = cur.Created
			}
			f.setItem(t, op.Key, it)
		} else {
			f.deleteItem(t, op.Key)
		}
	}
	f.touch(t)
	f.maybeDropEmpty(t)
	f.stats.Txns++
	return Result{Code: CodeOK, Version: index, Succeeded: true}
}

func (f *FSM) expireTenants(cutoffMS int64) {
	for e := f.ephemeral.Front(); e != nil; {
		t := e.Value.(*tenant)
		if t.lastWriteMS >= cutoffMS {
			break // the list is ordered by last write
		}
		next := e.Next()
		f.dropTenant(t)
		e = next
	}
}

func (f *FSM) chaos(cmd *Command, index uint64) Result {
	now := cmd.TimeMS
	for _, flt := range f.faults {
		if flt.UntilMS > now {
			f.stats.ChaosRejected++
			return Result{Code: CodeRejected}
		}
	}
	if f.lastFaultEndMS > 0 && now < f.lastFaultEndMS+cmd.Chaos.CooldownMS {
		f.stats.ChaosRejected++
		return Result{Code: CodeRejected}
	}
	flt := Fault{
		Action:  cmd.Chaos.Action,
		Target:  cmd.Chaos.Target,
		StartMS: now,
		UntilMS: now + cmd.Chaos.DurationMS,
		Index:   index,
	}
	f.faults = []Fault{flt}
	f.lastFaultEndMS = flt.UntilMS
	f.stats.ChaosAccepted++
	return Result{Code: CodeOK}
}

func (f *FSM) updateDigest(ent raft.Entry) {
	h := sha256.New()
	h.Write(f.digest[:])
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[:8], ent.Index)
	binary.BigEndian.PutUint64(hdr[8:], ent.Term)
	h.Write(hdr[:])
	h.Write(ent.Data)
	h.Sum(f.digest[:0])
	if len(f.digests) >= digestRing {
		copy(f.digests, f.digests[1:])
		f.digests = f.digests[:len(f.digests)-1]
	}
	f.digests = append(f.digests, digestPoint{index: ent.Index, digest: f.digest})
}

// Get returns the item stored under key.
func (f *FSM) Get(tenantName, key string) (Item, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	t := f.tenants[tenantName]
	if t == nil {
		return Item{}, false
	}
	it := t.items[key]
	if it == nil {
		return Item{}, false
	}
	return *it, true
}

// GetMany reads several keys at the same applied index.
func (f *FSM) GetMany(tenantName string, keys []string) (map[string]Item, uint64) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make(map[string]Item, len(keys))
	if t := f.tenants[tenantName]; t != nil {
		for _, k := range keys {
			if it := t.items[k]; it != nil {
				out[k] = *it
			}
		}
	}
	return out, f.appliedIndex
}

// KeyInfo describes a key in a listing.
type KeyInfo struct {
	Key     string `json:"key"`
	Version uint64 `json:"version"`
	Size    int    `json:"size"`
}

// List returns up to limit keys with the given prefix that sort after
// `after`, and whether more remain.
func (f *FSM) List(tenantName, prefix, after string, limit int) ([]KeyInfo, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	t := f.tenants[tenantName]
	if t == nil {
		return nil, false
	}
	keys := make([]string, 0, min(len(t.items), 1024))
	for k := range t.items {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	more := len(keys) > limit
	if more {
		keys = keys[:limit]
	}
	out := make([]KeyInfo, len(keys))
	for i, k := range keys {
		it := t.items[k]
		out[i] = KeyInfo{Key: k, Version: it.Version, Size: len(it.Value)}
	}
	return out, more
}

// TenantUsage reports a tenant's key count and bytes.
func (f *FSM) TenantUsage(tenantName string) (keys int, bytes uint64) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if t := f.tenants[tenantName]; t != nil {
		return len(t.items), t.bytes
	}
	return 0, 0
}

// Applied returns the last applied index and its term.
func (f *FSM) Applied() (uint64, uint64) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.appliedIndex, f.appliedTerm
}

// Digest returns the rolling hash of every applied entry, at the applied
// index. Replicas that applied the same log prefix have the same digest.
func (f *FSM) Digest() (uint64, [32]byte) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.appliedIndex, f.digest
}

// DigestAt returns the digest at a recent index, if still remembered.
func (f *FSM) DigestAt(index uint64) ([32]byte, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	i, ok := slices.BinarySearchFunc(f.digests, index, func(p digestPoint, idx uint64) int {
		switch {
		case p.index < idx:
			return -1
		case p.index > idx:
			return 1
		}
		return 0
	})
	if !ok {
		return [32]byte{}, false
	}
	return f.digests[i].digest, true
}

// Summary is a snapshot of state machine metadata for status pages.
type Summary struct {
	AppliedIndex   uint64
	AppliedTerm    uint64
	NowMS          int64
	Keys           uint64
	Bytes          uint64
	Tenants        int
	EphemeralCount int
	Sessions       int
	Faults         []Fault
	LastFaultEndMS int64
	Stats          Stats
}

// Summary returns state machine metadata.
func (f *FSM) Summary() Summary {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return Summary{
		AppliedIndex:   f.appliedIndex,
		AppliedTerm:    f.appliedTerm,
		NowMS:          f.nowMS,
		Keys:           f.totalKeys,
		Bytes:          f.totalBytes,
		Tenants:        len(f.tenants),
		EphemeralCount: f.ephemeral.Len(),
		Sessions:       len(f.sessions),
		Faults:         slices.Clone(f.faults),
		LastFaultEndMS: f.lastFaultEndMS,
		Stats:          f.stats,
	}
}
