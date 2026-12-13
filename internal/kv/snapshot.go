package kv

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"

	"github.com/Vish-2101/bastion/internal/wire"
)

const snapshotVersion = 1

// Image is a consistent copy of the state machine taken at one applied index.
// Capturing it is cheap (it copies maps of pointers to immutable items), so
// the Raft goroutine is not blocked while the image is encoded and written.
type Image struct {
	AppliedIndex uint64
	AppliedTerm  uint64

	nowMS          int64
	digest         [32]byte
	faults         []Fault
	lastFaultEndMS int64
	stats          Stats
	sessions       []session
	tenants        []tenantImage
}

type tenantImage struct {
	name        string
	ephemeral   bool
	lastWriteMS int64
	items       map[string]*Item
}

// Capture copies the current state. It must run on the goroutine that calls
// Apply so that no write is in progress.
func (f *FSM) Capture() *Image {
	f.mu.RLock()
	defer f.mu.RUnlock()
	img := &Image{
		AppliedIndex:   f.appliedIndex,
		AppliedTerm:    f.appliedTerm,
		nowMS:          f.nowMS,
		digest:         f.digest,
		faults:         slices.Clone(f.faults),
		lastFaultEndMS: f.lastFaultEndMS,
		stats:          f.stats,
	}
	for e := f.sessLRU.Front(); e != nil; e = e.Next() {
		s := *e.Value.(*session)
		s.lru = nil
		img.sessions = append(img.sessions, s)
	}
	names := make([]string, 0, len(f.tenants))
	for name, t := range f.tenants {
		if !t.ephemeral {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	add := func(t *tenant) {
		img.tenants = append(img.tenants, tenantImage{
			name:        t.name,
			ephemeral:   t.ephemeral,
			lastWriteMS: t.lastWriteMS,
			items:       maps.Clone(t.items),
		})
	}
	for _, name := range names {
		add(f.tenants[name])
	}
	for e := f.ephemeral.Front(); e != nil; e = e.Next() {
		add(e.Value.(*tenant))
	}
	return img
}

// Encode serializes the image deterministically: identical states produce
// identical bytes.
func (img *Image) Encode() []byte {
	e := wire.NewEncoder(1 << 16)
	e.Uint8(snapshotVersion)
	e.Uvarint(img.AppliedIndex)
	e.Uvarint(img.AppliedTerm)
	e.Varint(img.nowMS)
	e.Raw(img.digest[:])
	e.Varint(img.lastFaultEndMS)
	e.Uvarint(uint64(len(img.faults)))
	for _, f := range img.faults {
		e.Uint8(uint8(f.Action))
		e.String(f.Target)
		e.Varint(f.StartMS)
		e.Varint(f.UntilMS)
		e.Uvarint(f.Index)
	}
	s := img.stats
	for _, v := range []uint64{s.Puts, s.Deletes, s.Txns, s.TxnsFailed, s.PreconditionFailures, s.QuotaRejections, s.ChaosAccepted, s.ChaosRejected} {
		e.Uvarint(v)
	}
	e.Uvarint(uint64(len(img.sessions)))
	for _, ss := range img.sessions {
		e.String(ss.key)
		e.Uvarint(ss.lastSeq)
		e.Uvarint(ss.lastIndex)
		e.Uint8(uint8(ss.result.Code))
		e.Uvarint(ss.result.Version)
		e.Uvarint(ss.result.Index)
		e.Bool(ss.result.Succeeded)
	}
	e.Uvarint(uint64(len(img.tenants)))
	for _, t := range img.tenants {
		e.String(t.name)
		e.Bool(t.ephemeral)
		e.Varint(t.lastWriteMS)
		keys := slices.Sorted(maps.Keys(t.items))
		e.Uvarint(uint64(len(keys)))
		for _, k := range keys {
			it := t.items[k]
			e.String(k)
			e.Blob(it.Value)
			e.Uvarint(it.Version)
			e.Uvarint(it.Created)
		}
	}
	return e.Bytes()
}

// Restore replaces the state with a snapshot produced by Image.Encode. The
// input is validated as untrusted: it may come from a peer or from disk.
func (f *FSM) Restore(data []byte) error {
	n, err := decodeSnapshot(data)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tenants = n.tenants
	f.ephemeral = n.ephemeral
	f.sessions = n.sessions
	f.sessLRU = n.sessLRU
	f.appliedIndex = n.appliedIndex
	f.appliedTerm = n.appliedTerm
	f.nowMS = n.nowMS
	f.digest = n.digest
	f.digests = []digestPoint{{index: n.appliedIndex, digest: n.digest}}
	f.faults = n.faults
	f.lastFaultEndMS = n.lastFaultEndMS
	f.stats = n.stats
	f.totalKeys = n.totalKeys
	f.totalBytes = n.totalBytes
	return nil
}

func decodeSnapshot(data []byte) (*FSM, error) {
	d := wire.NewDecoder(data)
	if v := d.Uint8(); d.Err() == nil && v != snapshotVersion {
		return nil, fmt.Errorf("kv: unsupported snapshot version %d", v)
	}
	n := NewFSM()
	n.appliedIndex = d.Uvarint()
	n.appliedTerm = d.Uvarint()
	n.nowMS = d.Varint()
	copy(n.digest[:], d.Raw(32))
	n.lastFaultEndMS = d.Varint()
	for range d.Count(16) {
		var flt Fault
		flt.Action = ChaosAction(d.Uint8())
		flt.Target = d.String(MaxPrincipalLen)
		flt.StartMS = d.Varint()
		flt.UntilMS = d.Varint()
		flt.Index = d.Uvarint()
		n.faults = append(n.faults, flt)
	}
	st := &n.stats
	for _, p := range []*uint64{&st.Puts, &st.Deletes, &st.Txns, &st.TxnsFailed, &st.PreconditionFailures, &st.QuotaRejections, &st.ChaosAccepted, &st.ChaosRejected} {
		*p = d.Uvarint()
	}
	for range d.Count(math.MaxInt32) {
		s := &session{}
		s.key = d.String(MaxPrincipalLen + 1 + MaxClientIDLen)
		s.lastSeq = d.Uvarint()
		s.lastIndex = d.Uvarint()
		s.result.Code = Code(d.Uint8())
		s.result.Version = d.Uvarint()
		s.result.Index = d.Uvarint()
		s.result.Succeeded = d.Bool()
		if d.Err() != nil {
			break
		}
		if _, dup := n.sessions[s.key]; dup {
			return nil, fmt.Errorf("kv: snapshot has duplicate session")
		}
		s.lru = n.sessLRU.PushBack(s)
		n.sessions[s.key] = s
	}
	for range d.Count(math.MaxInt32) {
		t := &tenant{items: make(map[string]*Item)}
		t.name = d.String(MaxTenantLen)
		t.ephemeral = d.Bool()
		t.lastWriteMS = d.Varint()
		if d.Err() != nil {
			break
		}
		if err := ValidateTenant(t.name); err != nil {
			return nil, fmt.Errorf("kv: snapshot has invalid tenant: %w", err)
		}
		if _, dup := n.tenants[t.name]; dup {
			return nil, fmt.Errorf("kv: snapshot has duplicate tenant")
		}
		for range d.Count(math.MaxInt32) {
			k := d.String(MaxKeyLen)
			it := &Item{Value: d.Blob(MaxValueLen)}
			it.Version = d.Uvarint()
			it.Created = d.Uvarint()
			if d.Err() != nil {
				break
			}
			if err := ValidateKey(k); err != nil {
				return nil, fmt.Errorf("kv: snapshot has invalid key: %w", err)
			}
			if _, dup := t.items[k]; dup {
				return nil, fmt.Errorf("kv: snapshot has duplicate key")
			}
			t.items[k] = it
			t.bytes += itemSize(k, it)
		}
		if t.ephemeral {
			t.lru = n.ephemeral.PushBack(t)
		}
		n.tenants[t.name] = t
		n.totalKeys += uint64(len(t.items))
		n.totalBytes += t.bytes
	}
	if err := d.Finish(); err != nil {
		return nil, fmt.Errorf("kv: malformed snapshot: %w", err)
	}
	return n, nil
}
