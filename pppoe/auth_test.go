package pppoe

import (
	"encoding/hex"
	"strings"
	"testing"
)

// RFC 2759 section 9.2 test vectors.
func TestMSCHAPv2RFCVectors(t *testing.T) {
	user, pass := "User", "clientPass"
	authCh, _ := hex.DecodeString("5B5D7C7D7B3F2F3E3C2C602132262628")
	peerCh, _ := hex.DecodeString("21402324255E262A28295F2B3A337C7E")
	wantNT := "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"
	wantAuth := "S=407A5589115FD0D6209F510FE9C04566932CDA56"
	nt := msCHAPv2NTResponse(authCh, peerCh, user, pass)
	if got := strings.ToUpper(hex.EncodeToString(nt)); got != wantNT {
		t.Fatalf("NT-Response %s want %s", got, wantNT)
	}
	if got := msCHAPv2AuthenticatorResponse(pass, nt, peerCh, authCh, user); got != wantAuth {
		t.Fatalf("authenticator response %s want %s", got, wantAuth)
	}
}

// RFC 1994 has no numeric vector; check the construction directly.
func TestCHAPMD5Construction(t *testing.T) {
	a := chapMD5Response(7, "secret", []byte("challenge"))
	b := chapMD5Response(7, "secret", []byte("challenge"))
	c := chapMD5Response(8, "secret", []byte("challenge"))
	if len(a) != 16 || !equalBytes(a, b) || equalBytes(a, c) {
		t.Fatal("CHAP-MD5 response is not a deterministic function of id")
	}
}
