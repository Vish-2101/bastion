package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Vish-2101/bastion/internal/raft"
)

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, KeySize) }

func ents(lo, hi, term uint64) []raft.Entry {
	var out []raft.Entry
	for i := lo; i <= hi; i++ {
		out = append(out, raft.Entry{Index: i, Term: term, Data: []byte(fmt.Sprintf("entry-%d-%d", term, i))})
	}
	return out
}

func mustOpen(t *testing.T, dir string, key []byte) (*WAL, *Recovered) {
	t.Helper()
	w, rec, err := Open(Options{Dir: dir, Key: key})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { w.Close() }) // Windows cannot delete open files
	return w, rec
}

func indexes(es []raft.Entry) []uint64 {
	var out []uint64
	for _, e := range es {
		out = append(out, e.Index)
	}
	return out
}

func checkEntries(t *testing.T, got []raft.Entry, want []raft.Entry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d entries %v, want %d %v", len(got), indexes(got), len(want), indexes(want))
	}
	for i := range got {
		if got[i].Index != want[i].Index || got[i].Term != want[i].Term || !bytes.Equal(got[i].Data, want[i].Data) {
			t.Fatalf("entry %d: got %+v want %+v", i, got[i], want[i])
		}
	}
}

func forBothModes(t *testing.T, f func(t *testing.T, key []byte)) {
	t.Run("plaintext", func(t *testing.T) { f(t, nil) })
	t.Run("encrypted", func(t *testing.T) { f(t, testKey(7)) })
}

func TestRoundTrip(t *testing.T) {
	forBothModes(t, func(t *testing.T, key []byte) {
		dir := t.TempDir()
		w, rec := mustOpen(t, dir, key)
		if !rec.HardState.IsEmpty() || len(rec.Entries) != 0 {
			t.Fatalf("fresh WAL not empty: %+v", rec)
		}
		hs := raft.HardState{Term: 3, Vote: "n2", Commit: 5}
		if err := w.Save(hs, ents(1, 10, 3), nil, true); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		_, rec = mustOpen(t, dir, key)
		if rec.HardState != hs {
			t.Fatalf("hard state %+v, want %+v", rec.HardState, hs)
		}
		checkEntries(t, rec.Entries, ents(1, 10, 3))
	})
}

func TestConflictingEntriesTruncate(t *testing.T) {
	forBothModes(t, func(t *testing.T, key []byte) {
		dir := t.TempDir()
		w, _ := mustOpen(t, dir, key)
		_ = w.Save(raft.HardState{Term: 1}, ents(1, 10, 1), nil, true)
		// A new leader overwrites the uncommitted suffix starting at 8.
		_ = w.Save(raft.HardState{Term: 2}, ents(8, 9, 2), nil, true)
		w.Close()
		_, rec := mustOpen(t, dir, key)
		want := append(ents(1, 7, 1), ents(8, 9, 2)...)
		checkEntries(t, rec.Entries, want)
	})
}

func TestEncryptedFilesContainNoPlaintext(t *testing.T) {
	dir := t.TempDir()
	w, _ := mustOpen(t, dir, testKey(1))
	secret := []byte("top-secret-value-0123456789")
	_ = w.Save(raft.HardState{Term: 1, Vote: "nodeA"}, []raft.Entry{{Index: 1, Term: 1, Data: secret}}, nil, true)
	_ = w.WriteSnapshotFile(raft.Snapshot{Meta: raft.SnapshotMeta{Index: 1, Term: 1}, Data: secret})
	w.Close()
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, _ := os.ReadFile(path)
		if bytes.Contains(data, secret) || bytes.Contains(data, []byte("nodeA")) {
			t.Errorf("%s contains plaintext", path)
		}
		return nil
	})
}

func TestWrongKeyAndMismatch(t *testing.T) {
	dir := t.TempDir()
	w, _ := mustOpen(t, dir, testKey(1))
	_ = w.Save(raft.HardState{Term: 1}, ents(1, 3, 1), nil, true)
	w.Close()
	if _, _, err := Open(Options{Dir: dir, Key: testKey(2)}); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: got %v, want ErrWrongKey", err)
	}
	if _, _, err := Open(Options{Dir: dir}); !errors.Is(err, ErrEncryptionMismatch) {
		t.Fatalf("missing key: got %v, want ErrEncryptionMismatch", err)
	}
	if _, _, err := Open(Options{Dir: dir, Key: []byte("short")}); err == nil {
		t.Fatal("short key accepted")
	}
}

// segmentFiles returns the WAL segment paths in order.
func segmentFiles(t *testing.T, dir string) []string {
	t.Helper()
	seqs, err := listSegments(filepath.Join(dir, "wal"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range seqs {
		out = append(out, filepath.Join(dir, "wal", segmentName(s)))
	}
	return out
}

// records splits a segment into its raw records.
func records(t *testing.T, data []byte) [][]byte {
	t.Helper()
	var out [][]byte
	off := headerSize
	for off < len(data) {
		n := int(binary.BigEndian.Uint32(data[off:]))
		out = append(out, data[off:off+recordHeaderSize+n])
		off += recordHeaderSize + n
	}
	return out
}

// writeSegmentWithRecords rewrites a segment from a header and records.
func writeSegmentWithRecords(t *testing.T, path string, header []byte, recs [][]byte) {
	t.Helper()
	out := slices.Clone(header)
	for _, r := range recs {
		out = append(out, r...)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixCRC recomputes a record's checksum, as an attacker who understands the
// format would.
func fixCRC(rec []byte) {
	binary.BigEndian.PutUint32(rec[4:8], crc32.Checksum(rec[recordHeaderSize:], crcTable))
}

// writeThreeRecords creates a WAL whose first segment holds three records.
func writeThreeRecords(t *testing.T, key []byte) (dir, seg string) {
	t.Helper()
	dir = t.TempDir()
	w, _ := mustOpen(t, dir, key)
	for i := uint64(1); i <= 3; i++ {
		if err := w.Save(raft.HardState{}, ents(i, i, 1), nil, true); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	return dir, segmentFiles(t, dir)[0]
}

func TestTornWriteIsRepaired(t *testing.T) {
	forBothModes(t, func(t *testing.T, key []byte) {
		dir, seg := writeThreeRecords(t, key)
		// Remove the extra empty segment created by the last Open so the
		// damaged segment is the newest one, as after a real crash.
		for _, s := range segmentFiles(t, dir)[1:] {
			os.Remove(s)
		}
		data, _ := os.ReadFile(seg)
		if err := os.WriteFile(seg, data[:len(data)-5], 0o600); err != nil {
			t.Fatal(err)
		}
		_, rec := mustOpen(t, dir, key)
		if rec.TornBytes == 0 {
			t.Fatal("torn tail not reported")
		}
		checkEntries(t, rec.Entries, ents(1, 2, 1))
	})
}

func TestCorruptionInOlderSegmentIsFatal(t *testing.T) {
	forBothModes(t, func(t *testing.T, key []byte) {
		dir, seg := writeThreeRecords(t, key)
		data, _ := os.ReadFile(seg)
		data[headerSize+recordHeaderSize+3] ^= 0xff // inside the first record
		os.WriteFile(seg, data, 0o600)
		if _, _, err := Open(Options{Dir: dir, Key: key}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("got %v, want ErrCorrupt", err)
		}
	})
}

func TestTamperingIsDetected(t *testing.T) {
	key := testKey(9)
	t.Run("modified", func(t *testing.T) {
		dir, seg := writeThreeRecords(t, key)
		data, _ := os.ReadFile(seg)
		recs := records(t, data[:])
		recs[1][recordHeaderSize+nonceSize+2] ^= 0x01
		fixCRC(recs[1])
		writeSegmentWithRecords(t, seg, data[:headerSize], recs)
		if _, _, err := Open(Options{Dir: dir, Key: key}); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v, want ErrTampered", err)
		}
	})
	t.Run("reordered", func(t *testing.T) {
		dir, seg := writeThreeRecords(t, key)
		data, _ := os.ReadFile(seg)
		recs := records(t, data)
		recs[0], recs[1] = recs[1], recs[0]
		writeSegmentWithRecords(t, seg, data[:headerSize], recs)
		if _, _, err := Open(Options{Dir: dir, Key: key}); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v, want ErrTampered", err)
		}
	})
	t.Run("deleted", func(t *testing.T) {
		dir, seg := writeThreeRecords(t, key)
		data, _ := os.ReadFile(seg)
		recs := records(t, data)
		writeSegmentWithRecords(t, seg, data[:headerSize], [][]byte{recs[0], recs[2]})
		if _, _, err := Open(Options{Dir: dir, Key: key}); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v, want ErrTampered", err)
		}
	})
	t.Run("spliced from another segment", func(t *testing.T) {
		dir, seg := writeThreeRecords(t, key)
		w, _ := mustOpen(t, dir, key)
		_ = w.Save(raft.HardState{}, ents(4, 4, 1), nil, true)
		w.Close()
		segs := segmentFiles(t, dir)
		other, _ := os.ReadFile(segs[len(segs)-1])
		foreign := records(t, other)[0]
		data, _ := os.ReadFile(seg)
		recs := records(t, data)
		recs = append(recs, foreign)
		writeSegmentWithRecords(t, seg, data[:headerSize], recs)
		if _, _, err := Open(Options{Dir: dir, Key: key}); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v, want ErrTampered", err)
		}
	})
}

func TestCompaction(t *testing.T) {
	forBothModes(t, func(t *testing.T, key []byte) {
		dir := t.TempDir()
		w, _ := mustOpen(t, dir, key)
		hs := raft.HardState{Term: 2, Vote: "n1", Commit: 80}
		_ = w.Save(hs, ents(1, 100, 2), nil, true)
		snap := raft.Snapshot{Meta: raft.SnapshotMeta{Index: 50, Term: 2}, Data: []byte("state@50")}
		if err := w.WriteSnapshotFile(snap); err != nil {
			t.Fatal(err)
		}
		// Compact with an empty hard state: the WAL must carry the last
		// persisted one into the new segment, or term and vote would be lost.
		if err := w.Compact(snap.Meta, raft.HardState{}, ents(51, 100, 2)); err != nil {
			t.Fatal(err)
		}
		if n := len(segmentFiles(t, dir)); n != 1 {
			t.Fatalf("%d segments after compaction, want 1", n)
		}
		got, err := w.Snapshot()
		if err != nil || got.Meta != snap.Meta || string(got.Data) != "state@50" {
			t.Fatalf("snapshot %+v err %v", got, err)
		}
		w.Close()
		_, rec := mustOpen(t, dir, key)
		if rec.HardState != hs {
			t.Fatalf("hard state %+v, want %+v", rec.HardState, hs)
		}
		if rec.Snapshot.Meta != snap.Meta || string(rec.Snapshot.Data) != "state@50" {
			t.Fatalf("snapshot %+v", rec.Snapshot.Meta)
		}
		checkEntries(t, rec.Entries, ents(51, 100, 2))
	})
}

func TestInstallSnapshotDiscardsConflictingLog(t *testing.T) {
	forBothModes(t, func(t *testing.T, key []byte) {
		dir := t.TempDir()
		w, _ := mustOpen(t, dir, key)
		_ = w.Save(raft.HardState{Term: 1}, ents(1, 30, 1), nil, true)
		snap := &raft.Snapshot{Meta: raft.SnapshotMeta{Index: 200, Term: 4}, Data: []byte("leader state")}
		if err := w.Save(raft.HardState{Term: 4, Commit: 200}, ents(201, 205, 4), snap, true); err != nil {
			t.Fatal(err)
		}
		w.Close()
		_, rec := mustOpen(t, dir, key)
		if rec.Snapshot.Meta != snap.Meta {
			t.Fatalf("snapshot %+v", rec.Snapshot.Meta)
		}
		checkEntries(t, rec.Entries, ents(201, 205, 4))
		if rec.HardState.Term != 4 || rec.HardState.Commit != 200 {
			t.Fatalf("hard state %+v", rec.HardState)
		}
	})
}

func TestCrashBeforeMarkerIgnoresNewSnapshot(t *testing.T) {
	dir := t.TempDir()
	w, _ := mustOpen(t, dir, nil)
	_ = w.Save(raft.HardState{Term: 1, Commit: 20}, ents(1, 20, 1), nil, true)
	// The snapshot file is written but the process dies before Compact.
	_ = w.WriteSnapshotFile(raft.Snapshot{Meta: raft.SnapshotMeta{Index: 10, Term: 1}, Data: []byte("x")})
	w.Close()
	_, rec := mustOpen(t, dir, nil)
	if !rec.Snapshot.IsEmpty() {
		t.Fatalf("unexpected snapshot %+v", rec.Snapshot.Meta)
	}
	checkEntries(t, rec.Entries, ents(1, 20, 1))
	metas, _ := listSnapshots(filepath.Join(dir, "snap"), false)
	if len(metas) != 0 {
		t.Fatalf("orphaned snapshot not removed: %v", metas)
	}
}

func TestSegmentRotationBySize(t *testing.T) {
	dir := t.TempDir()
	w, _, err := Open(Options{Dir: dir, SegmentBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	for i := uint64(1); i <= 50; i++ {
		if err := w.Save(raft.HardState{Term: 1, Commit: i}, ents(i, i, 1), nil, true); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	if n := len(segmentFiles(t, dir)); n < 3 {
		t.Fatalf("expected several segments, got %d", n)
	}
	_, rec := mustOpen(t, dir, nil)
	checkEntries(t, rec.Entries, ents(1, 50, 1))
	if rec.HardState.Commit != 50 {
		t.Fatalf("commit %d", rec.HardState.Commit)
	}
}

func TestSnapshotFileTamperDetected(t *testing.T) {
	dir := t.TempDir()
	key := testKey(3)
	w, _ := mustOpen(t, dir, key)
	_ = w.Save(raft.HardState{Term: 1, Commit: 5}, ents(1, 5, 1), nil, true)
	snap := raft.Snapshot{Meta: raft.SnapshotMeta{Index: 5, Term: 1}, Data: []byte("state")}
	_ = w.WriteSnapshotFile(snap)
	_ = w.Compact(snap.Meta, raft.HardState{}, nil)
	w.Close()
	path := filepath.Join(dir, "snap", snapshotName(snap.Meta))
	data, _ := os.ReadFile(path)
	data[len(data)-20] ^= 1
	os.WriteFile(path, data, 0o600)
	if _, _, err := Open(Options{Dir: dir, Key: key}); !errors.Is(err, ErrTampered) {
		t.Fatalf("got %v, want ErrTampered", err)
	}
}

// FuzzReplay feeds arbitrary bytes to recovery as a WAL segment. Recovery
// must never panic, whatever the input.
func FuzzReplay(f *testing.F) {
	dir := f.TempDir()
	w, _, _ := Open(Options{Dir: dir})
	_ = w.Save(raft.HardState{Term: 1, Commit: 2}, ents(1, 3, 1), nil, true)
	w.Close()
	seqs, _ := listSegments(filepath.Join(dir, "wal"))
	seed, _ := os.ReadFile(filepath.Join(dir, "wal", segmentName(seqs[0])))
	f.Add(seed)
	f.Add([]byte(walMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "wal"), 0o700)
		os.WriteFile(filepath.Join(d, "wal", segmentName(1)), data, 0o600)
		// Durability is irrelevant here: skipping fsync lets the fuzzer spend
		// its time on parsing rather than waiting for the disk.
		w, _, err := Open(Options{Dir: d, NoSync: true})
		if err == nil {
			w.Close()
		}
	})
}
