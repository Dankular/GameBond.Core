package bond

import (
	"encoding/binary"
)

// Compact frames drop the 32 bytes every GB03 frame repeats (session and sender prefix) at the socket edge. The
// sealed bytes and the authenticated header are unchanged: the receiver rebuilds the GB03 header from the session it
// shares with the peer and the sender prefix it learned from an earlier full frame, then opens the frame exactly as
// before. Nothing inside the bond (sequence reads, probes, FEC, repair) sees a different format.
//
//	[0]      compactMagic (0xB4); a GB03 frame starts with 'G', so the formats cannot be confused
//	[1]      kind
//	[2:6]    sender handle: first 4 bytes of the sender's prefix
//	[6:14]   sequence (also the AEAD nonce)
//	[14:]    sealed payload including the 16-byte tag
//
// 30 bytes of overhead against GB03's 61. Handshake and control kinds always travel as full GB03 frames, so a
// receiver has always seen the sender's prefix before any compact frame can arrive.
const (
	compactMagic    byte = 0xB4
	CompactOverhead      = 30
	compactHeader        = 14
)

// IsCompact reports whether a datagram is a compact frame.
func IsCompact(frame []byte) bool { return len(frame) >= CompactOverhead && frame[0] == compactMagic }

// Compact converts a sealed GB03 frame to its compact wire form. A frame that is not a well-formed GB03 frame is
// returned unchanged.
func Compact(frame []byte) []byte {
	if len(frame) < Overhead || frame[0] != 'G' {
		return frame
	}
	out := make([]byte, 0, len(frame)-31)
	out = append(out, compactMagic, frame[36])
	out = append(out, frame[20:24]...)
	out = append(out, frame[37:45]...)
	return append(out, frame[HeaderSize:]...)
}

// Expand rebuilds the GB03 frame from a compact one. The sender is found among the prefixes this codec has already
// authenticated; the rebuilt frame still has to authenticate in Decode, so a handle collision or a forged handle costs
// a failed open and never a wrong accept.
func (c *Codec) Expand(frame []byte) ([]byte, error) {
	if !IsCompact(frame) || len(frame) > 65507 || frame[1] < Data || frame[1] > ExitLoad {
		return nil, ErrFrame
	}
	c.rxMutex.Lock()
	var candidates [][16]byte
	for _, k := range c.rx {
		if string(k.prefix[:4]) == string(frame[2:6]) {
			candidates = append(candidates, k.prefix)
		}
	}
	c.rxMutex.Unlock()
	if len(candidates) == 0 {
		return nil, ErrAuthentication
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], binary.BigEndian.Uint64(frame[6:14]))
	for _, prefix := range candidates {
		full := make([]byte, HeaderSize, HeaderSize+len(frame)-compactHeader)
		copy(full, "GB03")
		copy(full[4:20], c.Session[:])
		copy(full[20:36], prefix[:])
		full[36] = frame[1]
		copy(full[37:45], frame[6:14])
		full = append(full, frame[compactHeader:]...)
		c.rxMutex.Lock()
		var aead = c.cachedRxLocked(prefix)
		c.rxMutex.Unlock()
		if aead == nil {
			continue
		}
		if _, err := aead.Open(nil, nonce[:], full[HeaderSize:], full[:HeaderSize]); err == nil {
			return full, nil
		}
	}
	return nil, ErrAuthentication
}

func (c *Codec) cachedRxLocked(prefix [16]byte) interface {
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
} {
	for _, k := range c.rx {
		if k.prefix == prefix {
			return k.cipher
		}
	}
	return nil
}
