// Package wire implements the compact binary encoding Bastion uses for Raft
// messages, log entries, KV commands and snapshots.
//
// Every decoder in this package is written for hostile input. All lengths are
// checked against the remaining input and an explicit limit before anything is
// allocated, errors are sticky, and decoding never panics. The fuzz tests in
// this repository check all three properties.
package wire

import (
	"encoding/binary"
	"errors"
)

// Decoding errors.
var (
	ErrTruncated = errors.New("wire: truncated input")
	ErrOverflow  = errors.New("wire: varint overflows 64 bits")
	ErrTooLarge  = errors.New("wire: length exceeds limit")
	ErrTrailing  = errors.New("wire: trailing bytes after value")
	ErrInvalid   = errors.New("wire: invalid value")
)

// Encoder appends values to a growable buffer. The zero value is ready to use.
type Encoder struct {
	buf []byte
}

// NewEncoder returns an encoder with the given initial capacity.
func NewEncoder(capacity int) *Encoder {
	return &Encoder{buf: make([]byte, 0, capacity)}
}

// Bytes returns the encoded bytes. The slice aliases the encoder's buffer.
func (e *Encoder) Bytes() []byte { return e.buf }

// Len returns the number of bytes encoded so far.
func (e *Encoder) Len() int { return len(e.buf) }

// Reset empties the buffer while keeping its capacity.
func (e *Encoder) Reset() { e.buf = e.buf[:0] }

// Uvarint appends an unsigned varint.
func (e *Encoder) Uvarint(v uint64) { e.buf = binary.AppendUvarint(e.buf, v) }

// Varint appends a zig-zag signed varint.
func (e *Encoder) Varint(v int64) { e.buf = binary.AppendVarint(e.buf, v) }

// Uint8 appends a single byte.
func (e *Encoder) Uint8(v uint8) { e.buf = append(e.buf, v) }

// Bool appends a boolean as one byte.
func (e *Encoder) Bool(v bool) {
	if v {
		e.buf = append(e.buf, 1)
	} else {
		e.buf = append(e.buf, 0)
	}
}

// Uint32 appends a fixed-width big-endian uint32.
func (e *Encoder) Uint32(v uint32) { e.buf = binary.BigEndian.AppendUint32(e.buf, v) }

// Uint64 appends a fixed-width big-endian uint64.
func (e *Encoder) Uint64(v uint64) { e.buf = binary.BigEndian.AppendUint64(e.buf, v) }

// Blob appends a length-prefixed byte slice.
func (e *Encoder) Blob(b []byte) {
	e.Uvarint(uint64(len(b)))
	e.buf = append(e.buf, b...)
}

// String appends a length-prefixed string.
func (e *Encoder) String(s string) {
	e.Uvarint(uint64(len(s)))
	e.buf = append(e.buf, s...)
}

// Raw appends bytes without a length prefix.
func (e *Encoder) Raw(b []byte) { e.buf = append(e.buf, b...) }

// Decoder reads values from a byte slice. The first error is sticky: after
// it, every read returns the zero value and Err reports the error.
type Decoder struct {
	buf []byte
	off int
	err error
}

// NewDecoder returns a decoder over b. The decoder never modifies b.
func NewDecoder(b []byte) *Decoder { return &Decoder{buf: b} }

// Err returns the first error encountered, if any.
func (d *Decoder) Err() error { return d.err }

// Remaining returns the number of unread bytes.
func (d *Decoder) Remaining() int { return len(d.buf) - d.off }

// Fail records err if no error has been recorded yet.
func (d *Decoder) Fail(err error) {
	if d.err == nil {
		d.err = err
	}
}

// Finish returns an error if decoding failed or if unread bytes remain.
func (d *Decoder) Finish() error {
	if d.err != nil {
		return d.err
	}
	if d.off != len(d.buf) {
		return ErrTrailing
	}
	return nil
}

// Uvarint reads an unsigned varint.
func (d *Decoder) Uvarint() uint64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Uvarint(d.buf[d.off:])
	switch {
	case n == 0:
		d.err = ErrTruncated
		return 0
	case n < 0:
		d.err = ErrOverflow
		return 0
	}
	d.off += n
	return v
}

// Varint reads a zig-zag signed varint.
func (d *Decoder) Varint() int64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Varint(d.buf[d.off:])
	switch {
	case n == 0:
		d.err = ErrTruncated
		return 0
	case n < 0:
		d.err = ErrOverflow
		return 0
	}
	d.off += n
	return v
}

// Uint8 reads one byte.
func (d *Decoder) Uint8() uint8 {
	if d.err != nil {
		return 0
	}
	if d.Remaining() < 1 {
		d.err = ErrTruncated
		return 0
	}
	v := d.buf[d.off]
	d.off++
	return v
}

// Bool reads a boolean. Any byte other than 0 or 1 is rejected so that every
// value has exactly one encoding.
func (d *Decoder) Bool() bool {
	switch d.Uint8() {
	case 0:
		return false
	case 1:
		return true
	default:
		d.Fail(ErrInvalid)
		return false
	}
}

// Uint32 reads a fixed-width big-endian uint32.
func (d *Decoder) Uint32() uint32 {
	if d.err != nil {
		return 0
	}
	if d.Remaining() < 4 {
		d.err = ErrTruncated
		return 0
	}
	v := binary.BigEndian.Uint32(d.buf[d.off:])
	d.off += 4
	return v
}

// Uint64 reads a fixed-width big-endian uint64.
func (d *Decoder) Uint64() uint64 {
	if d.err != nil {
		return 0
	}
	if d.Remaining() < 8 {
		d.err = ErrTruncated
		return 0
	}
	v := binary.BigEndian.Uint64(d.buf[d.off:])
	d.off += 8
	return v
}

// length reads a length prefix and checks it against max and the input size.
func (d *Decoder) length(max int) int {
	n := d.Uvarint()
	if d.err != nil {
		return 0
	}
	// #nosec G115 -- max is a non-negative length limit
	if n > uint64(max) {
		d.err = ErrTooLarge
		return 0
	}
	// #nosec G115 -- Remaining() is never negative
	if n > uint64(d.Remaining()) {
		d.err = ErrTruncated
		return 0
	}
	// #nosec G115 -- n is bounded by max and by the remaining input, both ints
	return int(n)
}

// Blob reads a length-prefixed byte slice of at most max bytes. The result is
// a copy, so callers may keep it after the input buffer is reused. A zero
// length decodes as nil.
func (d *Decoder) Blob(max int) []byte {
	n := d.length(max)
	if d.err != nil || n == 0 {
		return nil
	}
	out := make([]byte, n)
	copy(out, d.buf[d.off:d.off+n])
	d.off += n
	return out
}

// String reads a length-prefixed string of at most max bytes.
func (d *Decoder) String(max int) string {
	n := d.length(max)
	if d.err != nil || n == 0 {
		return ""
	}
	s := string(d.buf[d.off : d.off+n])
	d.off += n
	return s
}

// Raw reads exactly n bytes without a length prefix and returns a copy.
func (d *Decoder) Raw(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n < 0 || n > d.Remaining() {
		d.err = ErrTruncated
		return nil
	}
	out := make([]byte, n)
	copy(out, d.buf[d.off:d.off+n])
	d.off += n
	return out
}

// Count reads an element count of at most max. Every element takes at least
// one byte, so a count larger than the remaining input is rejected before the
// caller allocates anything for it.
func (d *Decoder) Count(max int) int {
	n := d.Uvarint()
	if d.err != nil {
		return 0
	}
	// #nosec G115 -- max is a non-negative length limit
	if n > uint64(max) {
		d.err = ErrTooLarge
		return 0
	}
	// #nosec G115 -- Remaining() is never negative
	if n > uint64(d.Remaining()) {
		d.err = ErrTruncated
		return 0
	}
	// #nosec G115 -- n is bounded by max and by the remaining input, both ints
	return int(n)
}
