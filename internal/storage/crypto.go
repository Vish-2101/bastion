// Package storage persists Raft state: an append-only, checksummed and
// optionally encrypted write-ahead log (WAL) plus snapshot files.
//
// Encryption at rest uses AES-256-GCM. Every file gets its own key, derived
// with HKDF-SHA256 from the master data key and a random per-file salt, and
// every record gets a fresh random nonce. Each WAL record's associated data
// binds it to its segment, its position, and the authentication tag of the
// previous record, so records cannot be modified, reordered, spliced between
// segments or dropped from the middle of a segment without detection.
package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
)

// KeySize is the size of the master data key.
const KeySize = 32

// Errors reported when reading files.
var (
	// ErrWrongKey means a file was written with a different data key.
	ErrWrongKey = errors.New("storage: file was encrypted with a different data key")
	// ErrTampered means authentication failed: the data was modified.
	ErrTampered = errors.New("storage: authentication failed (data corrupted or tampered with)")
	// ErrCorrupt means a checksum or structural check failed somewhere other
	// than the torn tail of the newest WAL segment.
	ErrCorrupt = errors.New("storage: corrupt data")
	// ErrEncryptionMismatch means the file's encryption setting differs from
	// the configured one.
	ErrEncryptionMismatch = errors.New("storage: file encryption setting does not match configuration")
)

// keyring holds the master key and derives per-file AEADs.
type keyring struct {
	master []byte
	id     [8]byte
}

func newKeyring(master []byte) (*keyring, error) {
	if master == nil {
		return nil, nil
	}
	if len(master) != KeySize {
		return nil, fmt.Errorf("storage: data key must be %d bytes, got %d", KeySize, len(master))
	}
	k := &keyring{master: append([]byte(nil), master...)}
	m := hmac.New(sha256.New, k.master)
	m.Write([]byte("bastion/key-id/v1"))
	copy(k.id[:], m.Sum(nil))
	return k, nil
}

// aead derives the AEAD for one file.
func (k *keyring) aead(salt []byte, purpose string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, k.master, salt, "bastion/"+purpose+"/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
