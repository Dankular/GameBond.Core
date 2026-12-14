package bond

import (
	"crypto/cipher"
	"encoding/binary"
	"math"
)

// Compact frames (GB04) drop the 32 bytes every GB03 frame repeats: the session and the sender prefix. After the
// handshake both ends know the sender's prefix, so a frame only needs a short sender handle to find the right
// cipher; the session is already bound into the key (derive uses it as the HKDF salt), so a frame from another
// session simply fails authentication. The kind and sequence stay in the authenticated header.
//
//	[0]      compactMagic (0xB4)  - never the first byte of a GB03 frame ('G'), so the two formats cannot be confused
//	[1]      kind
//	[2:6]    sender handle: the first 4 bytes of the sender's 16-byte prefix
//	[6:14]   sequence (also the AEAD nonce, as in GB03)
//	[14:]    sealed payload (16-byte AEAD tag)
//
// That is 30 bytes of overhead against GB03's 61.
const (
	compactMagic        byte = 0xB4
	CompactHeaderSize        = 14
	CompactOverhead          = 30
)

// IsCompact reports whether a datagram is a compact frame.
func IsCompact(frame []byte) bool { return len(frame) >= CompactOverhead && frame[0] == compactMagic }

// CompactHandle is the handle a sender with this prefix puts in its compact frames.
func CompactHandle(prefix [16]byte) [4]byte { return [4]byte{prefix[0], prefix[1], prefix[2], prefix[3]} }

// EncodeCompact seals payload as a compact frame. It shares the GB03 sequence counter, so a sequence is never
// reused across the two formats under one key.
func (c *Codec) EncodeCompact(kind byte, payload []byte) ([]byte, error) {
	if kind < Data || kind > ExitLoad || len(payload)+CompactOverhead > 65507 {
		return nil, ErrFrame
	}
	var sequence uint64
	for {
		sequence = c.sequence.Load()
		if sequence == math.MaxUint64 {
			return nil, ErrNonceExhausted
		}
		if c.sequence.CompareAndSwap(sequence, sequence+1) {
			break
		}
	}
	header := make([]byte, CompactHeaderSize, CompactHeaderSize+len(payload)+c.tx.Overhead())
	header[0] = compactMagic
	header[1] = kind
	h := CompactHandle(c.Prefix)
	copy(header[2:6], h[:])
	binary.BigEndian.PutUint64(header[6:], sequence)
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], sequence)
	return c.tx.Seal(header, nonce[:], payload, header), nil
}

// DecodeCompact opens a compact frame from a sender whose full prefix this side learned in the handshake. The
// caller passes the prefixes it knows; the handle selects among them and authentication confirms the choice, so a
// handle collision between two senders only costs a failed open, never a wrong accept.
func (c *Codec) DecodeCompact(frame []byte, known [][16]byte) (Packet, error) {
	var result Packet
	if !IsCompact(frame) || len(frame) > 65507 || frame[1] < Data || frame[1] > ExitLoad {
		return result, ErrFrame
	}
	sequence := binary.BigEndian.Uint64(frame[6:14])
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], sequence)
	handle := frame[2:6]
	c.rxMutex.Lock()
	defer c.rxMutex.Unlock()
	for _, prefix := range known {
		if string(prefix[:4]) != string(handle) {
			continue
		}
		aead := c.cachedRx(prefix)
		if aead == nil {
			var err error
			if aead, err = c.derive(prefix, peerRole(c.role)); err != nil {
				return result, err
			}
		}
		payload, err := aead.Open(nil, nonce[:], frame[CompactHeaderSize:], frame[:CompactHeaderSize])
		if err != nil {
			continue
		}
		result.Header = Header{Session: c.Session, Prefix: prefix, Kind: frame[1], Sequence: sequence}
		result.Payload = payload
		return result, nil
	}
	return result, ErrAuthentication
}

func (c *Codec) cachedRx(prefix [16]byte) cipher.AEAD {
	for _, k := range c.rx {
		if k.prefix == prefix {
			return k.cipher
		}
	}
	return nil
}

func peerRole(role string) string {
	if role == "client" {
		return "server"
	}
	return "client"
}
