package raft

import (
	"errors"
	"fmt"

	"github.com/Vish-2101/bastion/internal/wire"
)

// Decoding limits. They bound memory use when decoding input from the
// network or from disk.
const (
	MaxIDLen         = 128
	MaxEntryBytes    = 8 << 20
	MaxEntriesPerMsg = 1 << 16
	MaxContextLen    = 64
	MaxSnapshotBytes = 1 << 30
	maxBatchMsgs     = 1 << 14
)

const batchVersion = 1

// EncodeEntry appends an entry.
func EncodeEntry(e *wire.Encoder, ent *Entry) {
	e.Uvarint(ent.Term)
	e.Uvarint(ent.Index)
	e.Blob(ent.Data)
}

// DecodeEntry reads an entry. A zero-length payload decodes as nil (no-op).
func DecodeEntry(d *wire.Decoder) Entry {
	var ent Entry
	ent.Term = d.Uvarint()
	ent.Index = d.Uvarint()
	ent.Data = d.Blob(MaxEntryBytes)
	return ent
}

// EncodeHardState appends a hard state.
func EncodeHardState(e *wire.Encoder, hs HardState) {
	e.Uvarint(hs.Term)
	e.String(hs.Vote)
	e.Uvarint(hs.Commit)
}

// DecodeHardState reads a hard state.
func DecodeHardState(d *wire.Decoder) HardState {
	var hs HardState
	hs.Term = d.Uvarint()
	hs.Vote = d.String(MaxIDLen)
	hs.Commit = d.Uvarint()
	return hs
}

// EncodeMessage appends a message.
func EncodeMessage(e *wire.Encoder, m *Message) {
	e.Uint8(uint8(m.Type))
	e.String(m.From)
	e.String(m.To)
	e.Uvarint(m.Term)
	e.Uvarint(m.LogTerm)
	e.Uvarint(m.Index)
	e.Uvarint(m.Commit)
	e.Bool(m.Reject)
	e.Uvarint(m.RejectHint)
	e.Blob(m.Context)
	e.Uvarint(uint64(len(m.Entries)))
	for i := range m.Entries {
		EncodeEntry(e, &m.Entries[i])
	}
	if m.Snapshot == nil {
		e.Bool(false)
		return
	}
	e.Bool(true)
	e.Uvarint(m.Snapshot.Meta.Index)
	e.Uvarint(m.Snapshot.Meta.Term)
	e.Blob(m.Snapshot.Data)
}

// DecodeMessage reads a message.
func DecodeMessage(d *wire.Decoder) Message {
	var m Message
	t := d.Uint8()
	if t >= uint8(numMessageTypes) {
		d.Fail(fmt.Errorf("raft: unknown message type %d", t))
		return m
	}
	m.Type = MessageType(t)
	m.From = d.String(MaxIDLen)
	m.To = d.String(MaxIDLen)
	m.Term = d.Uvarint()
	m.LogTerm = d.Uvarint()
	m.Index = d.Uvarint()
	m.Commit = d.Uvarint()
	m.Reject = d.Bool()
	m.RejectHint = d.Uvarint()
	m.Context = d.Blob(MaxContextLen)
	if n := d.Count(MaxEntriesPerMsg); n > 0 {
		m.Entries = make([]Entry, n)
		for i := range m.Entries {
			m.Entries[i] = DecodeEntry(d)
		}
	}
	if d.Bool() {
		s := &Snapshot{}
		s.Meta.Index = d.Uvarint()
		s.Meta.Term = d.Uvarint()
		s.Data = d.Blob(MaxSnapshotBytes)
		m.Snapshot = s
	}
	return m
}

// EncodeBatch encodes messages for one transport request.
func EncodeBatch(msgs []Message) []byte {
	e := wire.NewEncoder(256)
	e.Uint8(batchVersion)
	e.Uvarint(uint64(len(msgs)))
	for i := range msgs {
		EncodeMessage(e, &msgs[i])
	}
	return e.Bytes()
}

// DecodeBatch decodes a transport request body.
func DecodeBatch(b []byte) ([]Message, error) {
	d := wire.NewDecoder(b)
	if v := d.Uint8(); d.Err() == nil && v != batchVersion {
		return nil, fmt.Errorf("raft: unsupported batch version %d", v)
	}
	n := d.Count(maxBatchMsgs)
	msgs := make([]Message, 0, n)
	for range n {
		msgs = append(msgs, DecodeMessage(d))
		if d.Err() != nil {
			break
		}
	}
	if err := d.Finish(); err != nil {
		return nil, errors.Join(errors.New("raft: malformed message batch"), err)
	}
	return msgs, nil
}
