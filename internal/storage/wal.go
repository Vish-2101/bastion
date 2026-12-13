package storage

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Vish-2101/bastion/internal/raft"
	"github.com/Vish-2101/bastion/internal/wire"
)

// File format constants.
const (
	walMagic      = "BSTNWAL1"
	snapMagic     = "BSTNSNP1"
	formatVersion = 1
	headerSize    = 40 // magic(8) version(1) flags(1) reserved(6) salt(16) keyID(8)
	flagEncrypted = 1

	recordHeaderSize = 8 // length(4) crc32c(4)
	nonceSize        = 12
	tagSize          = 16
	maxRecordBytes   = 128 << 20
	maxEntriesBytes  = 16 << 20 // split larger batches into several records

	recEntries   byte = 1
	recHardState byte = 2
	recMarker    byte = 3 // the log now starts after (index, term) of a snapshot
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// Options configures the WAL.
type Options struct {
	Dir string
	// Key is the 32-byte master data key. Nil disables encryption.
	Key []byte
	// SegmentBytes is the size after which a new segment is started.
	SegmentBytes int64
	// NoSync skips fsync. Only for benchmarks: it gives up durability.
	NoSync bool
	Logger *slog.Logger
}

// Recovered is the state found on disk.
type Recovered struct {
	HardState raft.HardState
	Snapshot  raft.Snapshot
	Entries   []raft.Entry
	// TornBytes is how many bytes of an incomplete final record were
	// discarded (a crash during a write).
	TornBytes int64
}

type segment struct {
	f         *os.File
	seq       uint64
	size      int64
	recordNum uint64
	prevTag   [tagSize]byte
	aead      cipher.AEAD
}

// WAL is the durable store behind a Raft node. Save, Compact and Snapshot
// run on the Raft goroutine; WriteSnapshotFile may run concurrently.
type WAL struct {
	opts    Options
	keys    *keyring
	walDir  string
	snapDir string
	logger  *slog.Logger

	mu  sync.Mutex
	seg *segment
	// hs is the last persisted hard state. Every rotation rewrites it, so
	// deleting old segments can never lose the current term and vote.
	hs       raft.HardState
	snapMeta raft.SnapshotMeta
	snapData []byte // cached data of the current snapshot, loaded lazily
	closed   bool
}

// Open opens (or creates) a WAL directory and recovers its state.
func Open(opts Options) (*WAL, *Recovered, error) {
	if opts.SegmentBytes <= 0 {
		opts.SegmentBytes = 64 << 20
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	keys, err := newKeyring(opts.Key)
	if err != nil {
		return nil, nil, err
	}
	w := &WAL{
		opts:    opts,
		keys:    keys,
		walDir:  filepath.Join(opts.Dir, "wal"),
		snapDir: filepath.Join(opts.Dir, "snap"),
		logger:  opts.Logger,
	}
	for _, d := range []string{opts.Dir, w.walDir, w.snapDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, nil, err
		}
	}
	rec, lastSeq, err := w.recover()
	if err != nil {
		return nil, nil, err
	}
	// Always continue in a fresh segment. Never appending to a recovered
	// file keeps recovery simple and guarantees no nonce or position reuse.
	if err := w.openSegment(lastSeq + 1); err != nil {
		return nil, nil, err
	}
	return w, rec, nil
}

func segmentName(seq uint64) string { return fmt.Sprintf("%016x.wal", seq) }

func snapshotName(m raft.SnapshotMeta) string {
	return fmt.Sprintf("%016x-%016x.snap", m.Index, m.Term)
}

func listSegments(dir string) ([]uint64, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var seqs []uint64
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".wal") {
			continue
		}
		seq, err := strconv.ParseUint(strings.TrimSuffix(name, ".wal"), 16, 64)
		if err != nil {
			continue
		}
		seqs = append(seqs, seq)
	}
	slices.Sort(seqs)
	return seqs, nil
}

func listSnapshots(dir string, cleanTmp bool) ([]raft.SnapshotMeta, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var metas []raft.SnapshotMeta
	for _, e := range ents {
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") {
			if cleanTmp {
				_ = os.Remove(filepath.Join(dir, name)) // leftover from a crash
			}
			continue
		}
		base, ok := strings.CutSuffix(name, ".snap")
		if !ok {
			continue
		}
		parts := strings.Split(base, "-")
		if len(parts) != 2 {
			continue
		}
		idx, err1 := strconv.ParseUint(parts[0], 16, 64)
		term, err2 := strconv.ParseUint(parts[1], 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		metas = append(metas, raft.SnapshotMeta{Index: idx, Term: term})
	}
	return metas, nil
}

// replayState accumulates the log while segments are replayed.
type replayState struct {
	hs      raft.HardState
	base    raft.SnapshotMeta
	entries []raft.Entry
}

func (s *replayState) lastIndex() uint64 { return s.base.Index + uint64(len(s.entries)) }

func (s *replayState) term(i uint64) (uint64, bool) {
	if i == s.base.Index {
		return s.base.Term, true
	}
	if i < s.base.Index || i > s.lastIndex() {
		return 0, false
	}
	return s.entries[i-s.base.Index-1].Term, true
}

func (s *replayState) appendEntries(ents []raft.Entry) error {
	for _, e := range ents {
		if e.Index <= s.base.Index {
			continue
		}
		if e.Index > s.lastIndex()+1 {
			return fmt.Errorf("%w: gap in log at index %d (last %d)", ErrCorrupt, e.Index, s.lastIndex())
		}
		s.entries = append(s.entries[:e.Index-s.base.Index-1], e)
	}
	return nil
}

// applyMarker mirrors Raft's snapshot rule: keep the entries after the
// snapshot only if the log contains the snapshot's last entry.
func (s *replayState) applyMarker(m raft.SnapshotMeta) {
	if m.Index <= s.base.Index {
		return
	}
	if t, ok := s.term(m.Index); ok && t == m.Term {
		s.entries = slices.Clone(s.entries[m.Index-s.base.Index:])
	} else {
		s.entries = nil
	}
	s.base = m
}

func (w *WAL) recover() (*Recovered, uint64, error) {
	seqs, err := listSegments(w.walDir)
	if err != nil {
		return nil, 0, err
	}
	st := &replayState{}
	rec := &Recovered{}
	var lastSeq uint64
	for i, seq := range seqs {
		last := i == len(seqs)-1
		torn, err := w.replaySegment(seq, last, st)
		if err != nil {
			return nil, 0, fmt.Errorf("segment %s: %w", segmentName(seq), err)
		}
		rec.TornBytes += torn
		lastSeq = seq
	}
	// Old segments are only deleted by the next rotation, which first writes
	// a self-contained segment. Deleting them here could lose entries whose
	// copy in a newer, torn segment did not survive the crash.

	metas, err := listSnapshots(w.snapDir, true)
	if err != nil {
		return nil, 0, err
	}
	for _, m := range metas {
		if m != st.base {
			// Older snapshots are obsolete; newer ones belong to an
			// operation that crashed before its WAL marker was written.
			_ = os.Remove(filepath.Join(w.snapDir, snapshotName(m)))
		}
	}
	if st.base.Index > 0 {
		snap, err := w.readSnapshotFile(st.base)
		if err != nil {
			return nil, 0, fmt.Errorf("loading snapshot %s: %w", snapshotName(st.base), err)
		}
		rec.Snapshot = snap
		w.snapMeta = st.base
		w.snapData = snap.Data
	}
	rec.HardState = st.hs
	if rec.HardState.Commit > st.lastIndex() {
		rec.HardState.Commit = st.lastIndex()
	}
	if st.base.Index > 0 {
		rec.HardState.Commit = max(rec.HardState.Commit, st.base.Index)
	}
	rec.Entries = st.entries
	w.hs = rec.HardState
	if err := syncDir(w.walDir); err != nil {
		return nil, 0, err
	}
	return rec, lastSeq, nil
}

// replaySegment reads one segment into st. A torn final record in the last
// segment is truncated; any other damage is an error.
func (w *WAL) replaySegment(seq uint64, last bool, st *replayState) (int64, error) {
	path := filepath.Join(w.walDir, segmentName(seq))
	// #nosec G304 -- segment path built from the node's own data directory
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	if len(data) < headerSize {
		if last {
			// Crashed while creating the segment: it holds no records.
			if err := os.Remove(path); err != nil {
				return 0, err
			}
			return int64(len(data)), nil
		}
		return 0, fmt.Errorf("%w: short header", ErrCorrupt)
	}
	seg := &segment{seq: seq}
	if err := w.checkHeader(data[:headerSize], walMagic, seg, "wal"); err != nil {
		return 0, err
	}
	seg.prevTag = initialTag(data[:headerSize])
	off := headerSize
	for off < len(data) {
		rest := data[off:]
		torn := func() (int64, error) {
			if !last {
				return 0, fmt.Errorf("%w: incomplete record at offset %d", ErrCorrupt, off)
			}
			if err := os.Truncate(path, int64(off)); err != nil {
				return 0, err
			}
			w.logger.Warn("discarded torn WAL record", "segment", segmentName(seq), "offset", off, "bytes", len(rest))
			return int64(len(rest)), nil
		}
		if len(rest) < recordHeaderSize {
			return torn()
		}
		n := int(binary.BigEndian.Uint32(rest[:4]))
		sum := binary.BigEndian.Uint32(rest[4:8])
		if n > maxRecordBytes || n > len(rest)-recordHeaderSize {
			return torn()
		}
		payload := rest[recordHeaderSize : recordHeaderSize+n]
		if crc32.Checksum(payload, crcTable) != sum {
			if last && off+recordHeaderSize+n == len(data) {
				return torn() // the final write was cut short
			}
			return 0, fmt.Errorf("%w: checksum mismatch at offset %d", ErrCorrupt, off)
		}
		plain, err := seg.open(payload)
		if err != nil {
			return 0, err
		}
		if len(plain) == 0 {
			return 0, fmt.Errorf("%w: empty record", ErrCorrupt)
		}
		if err := applyRecord(st, plain[0], plain[1:]); err != nil {
			return 0, err
		}
		off += recordHeaderSize + n
	}
	return 0, nil
}

func applyRecord(st *replayState, typ byte, body []byte) error {
	d := wire.NewDecoder(body)
	switch typ {
	case recEntries:
		n := d.Count(math.MaxInt32)
		ents := make([]raft.Entry, 0, n)
		for range n {
			ents = append(ents, raft.DecodeEntry(d))
		}
		if err := d.Finish(); err != nil {
			return fmt.Errorf("%w: entries record: %v", ErrCorrupt, err)
		}
		return st.appendEntries(ents)
	case recHardState:
		hs := raft.DecodeHardState(d)
		if err := d.Finish(); err != nil {
			return fmt.Errorf("%w: hard state record: %v", ErrCorrupt, err)
		}
		st.hs = hs
	case recMarker:
		var m raft.SnapshotMeta
		m.Index = d.Uvarint()
		m.Term = d.Uvarint()
		if err := d.Finish(); err != nil {
			return fmt.Errorf("%w: marker record: %v", ErrCorrupt, err)
		}
		st.applyMarker(m)
	default:
		return fmt.Errorf("%w: unknown record type %d", ErrCorrupt, typ)
	}
	return nil
}

func initialTag(header []byte) [tagSize]byte {
	sum := sha256.Sum256(header)
	var t [tagSize]byte
	copy(t[:], sum[:tagSize])
	return t
}

// checkHeader validates a file header and, for encrypted files, derives
// the file's AEAD into seg.
func (w *WAL) checkHeader(h []byte, magic string, seg *segment, purpose string) error {
	if string(h[:8]) != magic {
		return fmt.Errorf("%w: bad magic", ErrCorrupt)
	}
	if h[8] != formatVersion {
		return fmt.Errorf("%w: unsupported format version %d", ErrCorrupt, h[8])
	}
	encrypted := h[9]&flagEncrypted != 0
	if encrypted != (w.keys != nil) {
		return ErrEncryptionMismatch
	}
	if !encrypted {
		return nil
	}
	if !bytes.Equal(h[32:40], w.keys.id[:]) {
		return ErrWrongKey
	}
	aead, err := w.keys.aead(h[16:32], purpose)
	if err != nil {
		return err
	}
	seg.aead = aead
	return nil
}

func (w *WAL) newHeader(magic string) ([]byte, cipher.AEAD, error) {
	h := make([]byte, headerSize)
	copy(h, magic)
	h[8] = formatVersion
	if w.keys == nil {
		return h, nil, nil
	}
	h[9] = flagEncrypted
	if _, err := rand.Read(h[16:32]); err != nil {
		return nil, nil, err
	}
	copy(h[32:40], w.keys.id[:])
	purpose := "wal"
	if magic == snapMagic {
		purpose = "snapshot"
	}
	aead, err := w.keys.aead(h[16:32], purpose)
	return h, aead, err
}

func (s *segment) aad() []byte {
	a := make([]byte, 0, 16+tagSize)
	a = binary.BigEndian.AppendUint64(a, s.seq)
	a = binary.BigEndian.AppendUint64(a, s.recordNum)
	return append(a, s.prevTag[:]...)
}

// open authenticates and decrypts a record payload read from disk.
func (s *segment) open(payload []byte) ([]byte, error) {
	defer func() { s.recordNum++ }()
	if s.aead == nil {
		return payload, nil
	}
	if len(payload) < nonceSize+tagSize {
		return nil, fmt.Errorf("%w: short encrypted record", ErrCorrupt)
	}
	nonce, ct := payload[:nonceSize], payload[nonceSize:]
	plain, err := s.aead.Open(nil, nonce, ct, s.aad())
	if err != nil {
		return nil, ErrTampered
	}
	copy(s.prevTag[:], ct[len(ct)-tagSize:])
	return plain, nil
}

// seal frames, encrypts and checksums a record and appends it to buf.
func (s *segment) seal(buf []byte, typ byte, body []byte) []byte {
	plain := make([]byte, 0, 1+len(body))
	plain = append(plain, typ)
	plain = append(plain, body...)
	payload := plain
	if s.aead != nil {
		nonce := make([]byte, nonceSize)
		if _, err := rand.Read(nonce); err != nil {
			panic(err) // crypto/rand never fails on supported platforms
		}
		payload = make([]byte, 0, nonceSize+len(plain)+tagSize)
		payload = append(payload, nonce...)
		payload = s.aead.Seal(payload, nonce, plain, s.aad())
		copy(s.prevTag[:], payload[len(payload)-tagSize:])
	}
	s.recordNum++
	// #nosec G115 -- payloads stay far below 4 GiB: entry batches are split at maxEntriesBytes
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(payload)))
	buf = binary.BigEndian.AppendUint32(buf, crc32.Checksum(payload, crcTable))
	return append(buf, payload...)
}

func (w *WAL) openSegment(seq uint64) error {
	path := filepath.Join(w.walDir, segmentName(seq))
	// #nosec G304 -- segment path built from the node's own data directory
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	h, aead, err := w.newHeader(walMagic)
	if err != nil {
		_ = f.Close() // the error being returned matters more
		return err
	}
	if _, err := f.Write(h); err != nil {
		_ = f.Close() // the error being returned matters more
		return err
	}
	if err := w.fsync(f); err != nil {
		_ = f.Close() // the error being returned matters more
		return err
	}
	if err := syncDir(w.walDir); err != nil {
		_ = f.Close() // the error being returned matters more
		return err
	}
	w.seg = &segment{f: f, seq: seq, size: headerSize, aead: aead, prevTag: initialTag(h)}
	return nil
}

func (w *WAL) fsync(f *os.File) error {
	if w.opts.NoSync {
		return nil
	}
	return f.Sync()
}

func encodeEntriesRecords(ents []raft.Entry) [][]byte {
	var out [][]byte
	e := wire.NewEncoder(1024)
	start := 0
	size := 0
	flush := func(end int) {
		if end == start {
			return
		}
		e.Reset()
		// #nosec G115 -- end >= start
		e.Uvarint(uint64(end - start))
		for i := start; i < end; i++ {
			raft.EncodeEntry(e, &ents[i])
		}
		out = append(out, slices.Clone(e.Bytes()))
		start = end
		size = 0
	}
	for i := range ents {
		sz := len(ents[i].Data) + 24
		if size > 0 && size+sz > maxEntriesBytes {
			flush(i)
		}
		size += sz
	}
	flush(len(ents))
	return out
}

func encodeHardState(hs raft.HardState) []byte {
	e := wire.NewEncoder(32)
	raft.EncodeHardState(e, hs)
	return e.Bytes()
}

func encodeMarker(m raft.SnapshotMeta) []byte {
	e := wire.NewEncoder(20)
	e.Uvarint(m.Index)
	e.Uvarint(m.Term)
	return e.Bytes()
}

// Save implements raft.Storage.
func (w *WAL) Save(hs raft.HardState, ents []raft.Entry, snap *raft.Snapshot, sync bool) error {
	if snap != nil {
		// A snapshot from the leader: write the file, then rotate so the new
		// segment starts at the snapshot.
		if err := w.WriteSnapshotFile(*snap); err != nil {
			return err
		}
		w.mu.Lock()
		err := w.rotate(snap.Meta, hs, nil)
		if err == nil {
			w.snapData = snap.Data
		}
		w.mu.Unlock()
		if err != nil {
			return err
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errors.New("storage: closed")
	}
	if w.seg.size >= w.opts.SegmentBytes {
		if err := w.closeSegment(); err != nil {
			return err
		}
		if err := w.openSegment(w.seg.seq + 1); err != nil {
			return err
		}
	}
	var buf []byte
	for _, body := range encodeEntriesRecords(ents) {
		buf = w.seg.seal(buf, recEntries, body)
	}
	if !hs.IsEmpty() {
		buf = w.seg.seal(buf, recHardState, encodeHardState(hs))
	}
	if len(buf) == 0 {
		return nil
	}
	if _, err := w.seg.f.Write(buf); err != nil {
		return err
	}
	w.seg.size += int64(len(buf))
	if !hs.IsEmpty() {
		w.hs = hs
	}
	if sync || snap != nil {
		return w.fsync(w.seg.f)
	}
	return nil
}

func (w *WAL) closeSegment() error {
	if w.seg == nil || w.seg.f == nil {
		return nil
	}
	if err := w.fsync(w.seg.f); err != nil {
		return err
	}
	err := w.seg.f.Close()
	w.seg.f = nil
	return err
}

// rotate starts a new self-contained segment holding [marker, retained
// entries, hard state], then deletes everything it supersedes. The hard
// state written is the newest one: hs if non-empty, else the last persisted
// one. Caller holds w.mu.
func (w *WAL) rotate(meta raft.SnapshotMeta, hs raft.HardState, retained []raft.Entry) error {
	if w.closed {
		return errors.New("storage: closed")
	}
	if !hs.IsEmpty() {
		w.hs = hs
	}
	full := w.hs
	full.Commit = max(full.Commit, meta.Index)
	old := w.seg.seq
	if err := w.closeSegment(); err != nil {
		return err
	}
	if err := w.openSegment(old + 1); err != nil {
		return err
	}
	buf := w.seg.seal(nil, recMarker, encodeMarker(meta))
	for _, body := range encodeEntriesRecords(retained) {
		buf = w.seg.seal(buf, recEntries, body)
	}
	if !full.IsEmpty() {
		buf = w.seg.seal(buf, recHardState, encodeHardState(full))
	}
	if _, err := w.seg.f.Write(buf); err != nil {
		return err
	}
	w.seg.size += int64(len(buf))
	if err := w.fsync(w.seg.f); err != nil {
		return err
	}
	w.snapMeta = meta
	w.snapData = nil
	return w.removeObsolete()
}

// removeObsolete deletes segments before the current one and snapshots
// older than the current base. Caller holds w.mu.
func (w *WAL) removeObsolete() error {
	seqs, err := listSegments(w.walDir)
	if err != nil {
		return err
	}
	for _, seq := range seqs {
		if seq < w.seg.seq {
			if err := os.Remove(filepath.Join(w.walDir, segmentName(seq))); err != nil {
				return err
			}
		}
	}
	metas, err := listSnapshots(w.snapDir, false)
	if err != nil {
		return err
	}
	for _, m := range metas {
		if m.Index < w.snapMeta.Index {
			_ = os.Remove(filepath.Join(w.snapDir, snapshotName(m)))
		}
	}
	if err := syncDir(w.walDir); err != nil {
		return err
	}
	return syncDir(w.snapDir)
}

// Compact implements raft.Storage. The snapshot file for meta must already
// have been written with WriteSnapshotFile.
func (w *WAL) Compact(meta raft.SnapshotMeta, hs raft.HardState, retained []raft.Entry) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if meta.Index <= w.snapMeta.Index {
		return nil
	}
	if _, err := os.Stat(filepath.Join(w.snapDir, snapshotName(meta))); err != nil {
		return fmt.Errorf("storage: snapshot file for index %d missing: %w", meta.Index, err)
	}
	return w.rotate(meta, hs, retained)
}

// WriteSnapshotFile durably writes a snapshot file (write to a temporary
// file, fsync, rename, fsync the directory). It is safe to call
// concurrently with Save.
func (w *WAL) WriteSnapshotFile(snap raft.Snapshot) error {
	h, aead, err := w.newHeader(snapMagic)
	if err != nil {
		return err
	}
	body := make([]byte, 0, 16+len(snap.Data))
	body = binary.BigEndian.AppendUint64(body, snap.Meta.Index)
	body = binary.BigEndian.AppendUint64(body, snap.Meta.Term)
	body = append(body, snap.Data...)
	var out []byte
	if aead != nil {
		nonce := make([]byte, nonceSize)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		out = make([]byte, 0, headerSize+nonceSize+len(body)+tagSize)
		out = append(out, h...)
		out = append(out, nonce...)
		out = aead.Seal(out, nonce, body, h)
	} else {
		out = make([]byte, 0, headerSize+len(body)+4)
		out = append(out, h...)
		out = append(out, body...)
		out = binary.BigEndian.AppendUint32(out, crc32.Checksum(out, crcTable))
	}
	tmp, err := os.CreateTemp(w.snapDir, "snap-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close() // the error being returned matters more
		return err
	}
	if err := w.fsync(tmp); err != nil {
		_ = tmp.Close() // the error being returned matters more
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(w.snapDir, snapshotName(snap.Meta))); err != nil {
		return err
	}
	return syncDir(w.snapDir)
}

func (w *WAL) readSnapshotFile(meta raft.SnapshotMeta) (raft.Snapshot, error) {
	data, err := os.ReadFile(filepath.Join(w.snapDir, snapshotName(meta)))
	if err != nil {
		return raft.Snapshot{}, err
	}
	if len(data) < headerSize {
		return raft.Snapshot{}, fmt.Errorf("%w: short snapshot", ErrCorrupt)
	}
	h := data[:headerSize]
	seg := &segment{}
	if err := w.checkHeader(h, snapMagic, seg, "snapshot"); err != nil {
		return raft.Snapshot{}, err
	}
	var body []byte
	if seg.aead != nil {
		rest := data[headerSize:]
		if len(rest) < nonceSize+tagSize {
			return raft.Snapshot{}, fmt.Errorf("%w: short snapshot", ErrCorrupt)
		}
		body, err = seg.aead.Open(nil, rest[:nonceSize], rest[nonceSize:], h)
		if err != nil {
			return raft.Snapshot{}, ErrTampered
		}
	} else {
		if len(data) < headerSize+4 {
			return raft.Snapshot{}, fmt.Errorf("%w: short snapshot", ErrCorrupt)
		}
		end := len(data) - 4
		if crc32.Checksum(data[:end], crcTable) != binary.BigEndian.Uint32(data[end:]) {
			return raft.Snapshot{}, fmt.Errorf("%w: snapshot checksum mismatch", ErrCorrupt)
		}
		body = data[headerSize:end]
	}
	if len(body) < 16 {
		return raft.Snapshot{}, fmt.Errorf("%w: short snapshot body", ErrCorrupt)
	}
	got := raft.SnapshotMeta{Index: binary.BigEndian.Uint64(body[:8]), Term: binary.BigEndian.Uint64(body[8:16])}
	if got != meta {
		return raft.Snapshot{}, fmt.Errorf("%w: snapshot metadata does not match its file name", ErrCorrupt)
	}
	return raft.Snapshot{Meta: meta, Data: body[16:]}, nil
}

// Snapshot implements raft.SnapshotSource.
func (w *WAL) Snapshot() (raft.Snapshot, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.snapMeta.Index == 0 {
		return raft.Snapshot{}, raft.ErrSnapshotTemporarilyUnavailable
	}
	if w.snapData == nil {
		snap, err := w.readSnapshotFile(w.snapMeta)
		if err != nil {
			return raft.Snapshot{}, err
		}
		w.snapData = snap.Data
	}
	return raft.Snapshot{Meta: w.snapMeta, Data: w.snapData}, nil
}

// SnapshotMeta returns the metadata of the current base snapshot.
func (w *WAL) SnapshotMeta() raft.SnapshotMeta {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.snapMeta
}

// Close syncs and closes the current segment.
func (w *WAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	return w.closeSegment()
}

// syncDir makes renames and file creations in dir durable. Windows cannot
// fsync a directory, and NTFS journals metadata, so it is skipped there.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	// #nosec G304 -- the node's own data directory
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
