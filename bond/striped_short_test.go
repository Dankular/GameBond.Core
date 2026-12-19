package bond

import (
	"bytes"
	"math"
	"testing"
	"time"
)

func TestStripedShortIsUsedOnlyWhenBothEndsAgreeAndExpandsToTheFullPayload(t *testing.T) {
	payload := tcpPacket("application data")
	build := func(short, peer bool, number uint64) (kind byte, body []byte) {
		f, s, _ := senderFixture(t, 1)
		s.r.shortStriped = short
		for _, p := range s.r.paths {
			p.shortPeer = peer
			p.txEpoch = 0xA1B2C3D4
		}
		var target *receivePath
		for _, p := range s.r.paths {
			target = p
		}
		frame, _, err := s.stripedFrame(target, 0x1122334455667788, number, payload, nil)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := f.c.Decode(frame)
		if err != nil {
			t.Fatal(err)
		}
		return packet.Header.Kind, packet.Payload
	}
	fullKind, full := build(false, false, 77)
	if fullKind != Striped || len(full) != 24+len(payload) {
		t.Fatalf("default must stay the 24-byte Striped form, got kind %d len %d", fullKind, len(full))
	}
	if k, _ := build(true, false, 77); k != Striped {
		t.Fatal("must not send the short form to a peer that did not advertise it")
	}
	if k, _ := build(false, true, 77); k != Striped {
		t.Fatal("must not send the short form when this side has it off")
	}
	if k, _ := build(true, true, math.MaxUint32+1); k != Striped {
		t.Fatal("a flow number beyond 32 bits must use the full form")
	}
	kind, short := build(true, true, 77)
	if kind != StripedShort || len(short) != 16+len(payload) {
		t.Fatalf("want the 16-byte header, got kind %d len %d", kind, len(short))
	}
	expanded, ok := expandStripedShort(short)
	if !ok || !bytes.Equal(expanded, full) {
		t.Fatalf("expanded short form differs from the full form:\n% x\n% x", expanded, full)
	}
	if _, ok := expandStripedShort(short[:15]); ok {
		t.Fatal("a truncated short header must be refused")
	}
	_ = time.Now
}

func TestVersionShortMarkerDoesNotDisturbEcnParsing(t *testing.T) {
	r := &Receiver{version: "abc123", shortStriped: true}
	p := &receivePath{ecnLocal: true, ecnPeer: true}
	version, ecn, short := parseVersionRequest(r.versionRequest(p))
	if version != "abc123" || !ecn || !short {
		t.Fatalf("request: %q ecn=%v short=%v", version, ecn, short)
	}
	version, _, ecn, short = parseVersionInfo(r.versionInfo(p))
	if version != "abc123" || !ecn || !short {
		t.Fatalf("info: %q ecn=%v short=%v", version, ecn, short)
	}
	r.shortStriped = false
	version, ecn, short = parseVersionRequest(r.versionRequest(p))
	if version != "abc123" || !ecn || short {
		t.Fatalf("off: %q ecn=%v short=%v", version, ecn, short)
	}
	// An older peer's parser takes everything before the first '|' as the version and requires the extension to be
	// exactly "ecn=1": the marker is in the version part, so that comparison still holds.
	wire := string((&Receiver{version: "abc123", shortStriped: true}).versionRequest(p))
	if _, ext, _ := cutOnce(wire); ext != "ecn=1" {
		t.Fatalf("older parser would see extension %q", ext)
	}
	long := &Receiver{version: string(bytes.Repeat([]byte("x"), 64)), shortStriped: true}
	if n := len(long.versionRequest(p)); n > 64 {
		t.Fatalf("version request is %d bytes", n)
	}
}

func cutOnce(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}
