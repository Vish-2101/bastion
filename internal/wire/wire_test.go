package wire

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	e := NewEncoder(64)
	e.Uvarint(math.MaxUint64)
	e.Varint(math.MinInt64)
	e.Uint8(7)
	e.Bool(true)
	e.Uint32(0xdeadbeef)
	e.Uint64(42)
	e.Blob([]byte("blob"))
	e.Blob(nil)
	e.String("héllo")
	d := NewDecoder(e.Bytes())
	if d.Uvarint() != math.MaxUint64 || d.Varint() != math.MinInt64 || d.Uint8() != 7 || !d.Bool() ||
		d.Uint32() != 0xdeadbeef || d.Uint64() != 42 {
		t.Fatal("scalar mismatch")
	}
	if b := d.Blob(10); !bytes.Equal(b, []byte("blob")) {
		t.Fatalf("blob %q", b)
	}
	if b := d.Blob(10); b != nil {
		t.Fatal("an empty blob must decode as nil")
	}
	if s := d.String(10); s != "héllo" {
		t.Fatalf("string %q", s)
	}
	if err := d.Finish(); err != nil {
		t.Fatal(err)
	}
}

func TestErrorsAreSticky(t *testing.T) {
	d := NewDecoder([]byte{0x01})
	_ = d.Uint64() // needs 8 bytes
	if !errors.Is(d.Err(), ErrTruncated) {
		t.Fatalf("got %v", d.Err())
	}
	if v := d.Uint8(); v != 0 || !errors.Is(d.Err(), ErrTruncated) {
		t.Fatal("reads after an error must return zero values and keep the error")
	}
}

func TestLimits(t *testing.T) {
	e := NewEncoder(16)
	e.Blob(bytes.Repeat([]byte("x"), 100))
	if d := NewDecoder(e.Bytes()); d.Blob(99) != nil || !errors.Is(d.Err(), ErrTooLarge) {
		t.Fatalf("blob over its limit: %v", d.Err())
	}
	// A count that claims far more elements than the input can hold is
	// refused before anything is allocated.
	e = NewEncoder(16)
	e.Uvarint(1 << 40)
	if d := NewDecoder(e.Bytes()); d.Count(1<<50) != 0 || d.Err() == nil {
		t.Fatal("impossible element count accepted")
	}
	if d := NewDecoder([]byte{2}); d.Bool() || !errors.Is(d.Err(), ErrInvalid) {
		t.Fatal("a bool must be 0 or 1")
	}
	if d := NewDecoder([]byte{1, 2}); d.Uint8() != 1 || !errors.Is(d.Finish(), ErrTrailing) {
		t.Fatal("trailing bytes must be rejected")
	}
	over := bytes.Repeat([]byte{0xff}, 11)
	if d := NewDecoder(over); d.Uvarint() != 0 || d.Err() == nil {
		t.Fatal("overlong varint accepted")
	}
}

func FuzzDecoder(f *testing.F) {
	f.Add([]byte{0x05, 'h', 'e', 'l', 'l', 'o', 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		d := NewDecoder(data)
		_ = d.String(16)
		_ = d.Count(1 << 20)
		_ = d.Blob(1 << 10)
		_ = d.Bool()
		_ = d.Varint()
		_ = d.Finish()
	})
}
