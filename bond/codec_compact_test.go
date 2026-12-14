package bond

import (
	"bytes"
	"testing"
)

func TestCompactFrameRoundTripsAndSavesThirtyOneBytes(t *testing.T) {
	client, server := testCodec(t, "client"), testCodec(t, "server")
	payload := bytes.Repeat([]byte{7}, 1000)
	long, _ := client.Encode(Striped, payload)
	short, err := client.EncodeCompact(Striped, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(long)-len(short) != 31 || len(short) != len(payload)+CompactOverhead {
		t.Fatalf("saving %d, frame %d", len(long)-len(short), len(short))
	}
	if !IsCompact(short) || IsCompact(long) {
		t.Fatal("formats must be distinguishable by the first byte")
	}
	got, err := server.DecodeCompact(short, [][16]byte{client.Prefix})
	if err != nil || !bytes.Equal(got.Payload, payload) || got.Header.Kind != Striped || got.Header.Prefix != client.Prefix {
		t.Fatalf("%v %+v", err, got.Header)
	}
}

func TestCompactFrameRejectsTamperingWrongSessionAndUnknownSender(t *testing.T) {
	client, server := testCodec(t, "client"), testCodec(t, "server")
	frame, _ := client.EncodeCompact(Data, []byte("hello"))
	known := [][16]byte{client.Prefix}
	for i := range frame {
		bad := append([]byte(nil), frame...)
		bad[i] ^= 1
		if _, err := server.DecodeCompact(bad, known); err == nil {
			t.Fatalf("a flipped bit at byte %d was accepted", i)
		}
	}
	if _, err := server.DecodeCompact(frame, nil); err == nil {
		t.Fatal("a sender whose prefix was not learned in the handshake was accepted")
	}
	// another session's key: same handle, fails authentication, never a wrong accept
	other, _ := newCodec(bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{8}, 16), "server", [16]byte{})
	if _, err := other.DecodeCompact(frame, known); err == nil {
		t.Fatal("a frame from another session was accepted")
	}
}

func TestCompactHandleCollisionOnlyCostsAFailedOpen(t *testing.T) {
	client, server := testCodec(t, "client"), testCodec(t, "server")
	rival := client.Prefix
	rival[15] ^= 0xff // same 4-byte handle, different sender
	frame, _ := client.EncodeCompact(Data, []byte("x"))
	got, err := server.DecodeCompact(frame, [][16]byte{rival, client.Prefix})
	if err != nil || got.Header.Prefix != client.Prefix {
		t.Fatalf("colliding handle must still resolve to the real sender: %v", err)
	}
}

func TestCompactAndLegacyShareOneSequenceSpace(t *testing.T) {
	c := testCodec(t, "client")
	a, _ := c.Encode(Data, []byte("a"))
	b, _ := c.EncodeCompact(Data, []byte("b"))
	d, _ := c.Encode(Data, []byte("c"))
	seq := func(f []byte, off int) uint64 {
		var v uint64
		for _, x := range f[off : off+8] {
			v = v<<8 | uint64(x)
		}
		return v
	}
	if !(seq(b, 6) == seq(a, 37)+1 && seq(d, 37) == seq(b, 6)+1) {
		t.Fatal("a sequence number was reused across formats under one key")
	}
}
