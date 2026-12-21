package pppoe

import (
	"bytes"
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// CHAP algorithm identifiers carried in the LCP Auth-Protocol option.
const (
	chapMD5     = 0x05
	chapMSCHAP2 = 0x81
)

// AuthMethod selects an authentication protocol.
type AuthMethod int

const (
	AuthPAP AuthMethod = 1 << iota
	AuthCHAP
	AuthMSCHAPv2
	AuthAny = AuthPAP | AuthCHAP | AuthMSCHAPv2
)

// chapMD5Response is MD5(id || secret || challenge) (RFC 1994).
func chapMD5Response(id byte, secret string, challenge []byte) []byte {
	h := md5.New()
	h.Write([]byte{id})
	h.Write([]byte(secret))
	h.Write(challenge)
	return h.Sum(nil)
}

func ntPasswordHash(password string) []byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

func desKey7to8(k []byte) []byte {
	out := make([]byte, 8)
	out[0] = k[0] >> 1 << 1
	out[1] = (k[0]<<7 | k[1]>>1) >> 1 << 1
	out[2] = (k[1]<<6 | k[2]>>2) >> 1 << 1
	out[3] = (k[2]<<5 | k[3]>>3) >> 1 << 1
	out[4] = (k[3]<<4 | k[4]>>4) >> 1 << 1
	out[5] = (k[4]<<3 | k[5]>>5) >> 1 << 1
	out[6] = (k[5]<<2 | k[6]>>6) >> 1 << 1
	out[7] = k[6] << 1
	return out
}

func challengeResponse(challenge8, hash []byte) []byte {
	z := make([]byte, 21)
	copy(z, hash)
	out := make([]byte, 0, 24)
	for i := 0; i < 3; i++ {
		c, _ := des.NewCipher(desKey7to8(z[i*7 : i*7+7]))
		blk := make([]byte, 8)
		c.Encrypt(blk, challenge8)
		out = append(out, blk...)
	}
	return out
}

func msChallengeHash(peerChallenge, authChallenge []byte, user string) []byte {
	h := sha1.New()
	h.Write(peerChallenge)
	h.Write(authChallenge)
	h.Write([]byte(user))
	return h.Sum(nil)[:8]
}

// msCHAPv2NTResponse implements GenerateNTResponse (RFC 2759 section 8.1).
func msCHAPv2NTResponse(authChallenge, peerChallenge []byte, user, password string) []byte {
	return challengeResponse(msChallengeHash(peerChallenge, authChallenge, user), ntPasswordHash(password))
}

// msCHAPv2AuthenticatorResponse implements GenerateAuthenticatorResponse
// (RFC 2759 section 8.7) and returns the "S=<40 hex>" string.
func msCHAPv2AuthenticatorResponse(password string, ntResponse, peerChallenge, authChallenge []byte, user string) string {
	magic1 := []byte("Magic server to client signing constant")
	magic2 := []byte("Pad to make it do more than one iteration")
	pwHashHash := md4.New()
	pwHashHash.Write(ntPasswordHash(password))
	h := sha1.New()
	h.Write(pwHashHash.Sum(nil))
	h.Write(ntResponse)
	h.Write(magic1)
	digest := h.Sum(nil)
	h = sha1.New()
	h.Write(digest)
	h.Write(msChallengeHash(peerChallenge, authChallenge, user))
	h.Write(magic2)
	return "S=" + strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

// msCHAPv2Value builds the 49-byte CHAP Response value:
// peer challenge(16) | reserved(8) | NT response(24) | flags(1).
func msCHAPv2Value(peerChallenge, nt []byte) []byte {
	v := make([]byte, 49)
	copy(v[0:16], peerChallenge)
	copy(v[24:48], nt)
	return v
}

func equalBytes(a, b []byte) bool { return bytes.Equal(a, b) }
