package sealed

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Keys are the keys of a storage key file. The first seals, all of them open.
type Keys struct{ ring []sealKey }

type sealKey struct {
	id   [idLen]byte // says which key sealed a value; tells nothing about the key
	aead cipher.AEAD
}

func (k sealKey) name() string { return hex.EncodeToString(k.id[:]) }

const (
	idLen = 8
	// magic begins every sealed value. No PEM or JSON text begins with NUL.
	magic = "\x00cinc-sealed\x01"
	// purpose keeps a key also used for something else from opening these values.
	purpose = "cinc-server-ng stored credential v1"
)

// ParseKeys reads a key file: base64 of 32 random bytes on each line. Anything
// else is an error, so that a passphrase is never taken for a key. Errors name
// the line, never what is on it.
func ParseKeys(file []byte) (*Keys, error) {
	k := &Keys{}
	n := 0
	for line := range strings.Lines(string(file)) {
		n++
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("storage key file, line %d: want 32 random bytes in base64, as \"openssl rand -base64 32\" prints", n)
		}
		key, err := newKey(raw)
		if err != nil {
			return nil, err
		}
		for _, other := range k.ring {
			if other.id == key.id {
				return nil, fmt.Errorf("storage key file, line %d: the key is in the file twice", n)
			}
		}
		k.ring = append(k.ring, key)
	}
	if len(k.ring) == 0 {
		return nil, errors.New("storage key file: no key in it")
	}
	return k, nil
}

func newKey(raw []byte) (sealKey, error) {
	var key sealKey
	id, err := hkdf.Key(sha256.New, raw, nil, purpose+": id", idLen)
	if err != nil {
		return key, err
	}
	copy(key.id[:], id)
	enc, err := hkdf.Key(sha256.New, raw, nil, purpose+": encryption", 32)
	if err != nil {
		return key, err
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return key, err
	}
	key.aead, err = cipher.NewGCMWithRandomNonce(block)
	return key, err
}

// binding is the associated data of a value: what it is and where it belongs,
// so that it opens nowhere else. Lengths keep two places from reading alike.
func binding(org, coll, key string) []byte {
	b := []byte(magic + purpose)
	for _, s := range []string{org, coll, key} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // names are at most MaxKeyBytes long
		b = append(b, s...)
	}
	return b
}

func (k *Keys) seal(org, coll, key string, val []byte) []byte {
	first := k.ring[0]
	out := append([]byte(magic), first.id[:]...)
	return first.aead.Seal(out, nil, val, binding(org, coll, key))
}

// sealedBy returns the ID of the key that sealed a value, or false if the value
// is not a sealed one.
func sealedBy(stored []byte) (id [idLen]byte, ok bool) {
	if len(stored) < len(magic)+idLen || string(stored[:len(magic)]) != magic {
		return id, false
	}
	copy(id[:], stored[len(magic):])
	return id, true
}

func (k *Keys) open(org, coll, key string, stored []byte) ([]byte, error) {
	where := coll + "/" + key
	if org != "" {
		where = org + "/" + where
	}
	id, ok := sealedBy(stored)
	if !ok {
		return nil, fmt.Errorf("%w: %q is stored in the clear in a sealed store", ErrUnreadable, where)
	}
	for _, sk := range k.ring {
		if sk.id != id {
			continue
		}
		val, err := sk.aead.Open([]byte{}, nil, stored[len(magic)+idLen:], binding(org, coll, key))
		if err != nil {
			return nil, fmt.Errorf("%w: %q has been changed or moved since it was sealed", ErrUnreadable, where)
		}
		return val, nil
	}
	return nil, fmt.Errorf("%w: %q was sealed with key %x, which is not in the storage key file", ErrUnreadable, where, id)
}
