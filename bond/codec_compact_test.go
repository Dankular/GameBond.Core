package bond

import (
	"bytes"
	"testing"
)

func learned(t *testing.T, client, server *Codec) {
	t.Helper()
	f, _ := client.Encode(Hello, []byte("hi"))
	if _, err := server.Decode(f); err != nil {
		t.Fatal(err)
	}
}

func TestCompactSavesThirtyOneBytesAndDecodesIdentically(t *testing.T) {
	client, server := testCodec(t, "client"), testCodec(t, "server")
	learned(t, client, server)
	payload := bytes.Repeat([]byte{7}, 1000)
	full, _ := client.Encode(Striped, payload)
	short := Compact(full)
	if len(full)-len(short) != 31 || len(short) != len(payload)+CompactOverhead || !IsCompact(short) || IsCompact(full) {
		t.Fatalf("sizes %d -> %d", len(full), len(short))
	}
	rebuilt, err := server.Expand(short)
	if err != nil || !bytes.Equal(rebuilt, full) {
		t.Fatalf("expanded frame differs from the original: %v", err)
	}
	got, err := server.Decode(rebuilt)
	if err != nil || !bytes.Equal(got.Payload, payload) {
		t.Fatal(err)
	}
}

func TestCompactRejectsTamperUnknownSenderAndOtherSession(t *testing.T) {
	client, server := testCodec(t, "client"), testCodec(t, "server")
	full, _ := client.Encode(Data, []byte("hello"))
	short := Compact(full)
	if _, err := server.Expand(short); err == nil {
		t.Fatal("a sender whose prefix was never seen in a full frame was accepted")
	}
	learned(t, client, server)
	for i := range short {
		bad := append([]byte(nil), short...)
		bad[i] ^= 1
		if _, err := server.Expand(bad); err == nil {
			t.Fatalf("flipped bit in byte %d accepted", i)
		}
	}
	other, _ := newCodec(bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{8}, 16), "server", [16]byte{})
	learned2, _ := newCodec(bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{8}, 16), "client", client.Prefix)
	f, _ := learned2.Encode(Hello, nil)
	other.Decode(f)
	if _, err := other.Expand(short); err == nil {
		t.Fatal("a frame from another session was accepted")
	}
}

func TestCompactHandleCollisionResolvesToTheRealSender(t *testing.T) {
	client, server := testCodec(t, "client"), testCodec(t, "server")
	rivalPrefix := client.Prefix
	rivalPrefix[15] ^= 0xff
	rival, _ := newCodec(client.key[:], client.Session[:], "client", rivalPrefix)
	learned(t, rival, server)
	learned(t, client, server)
	full, _ := client.Encode(Data, []byte("x"))
	got, err := server.Expand(Compact(full))
	if err != nil || !bytes.Equal(got, full) {
		t.Fatalf("collision not resolved: %v", err)
	}
}

func TestCompactLeavesNonGB03FramesAlone(t *testing.T) {
	if got := Compact([]byte("short")); string(got) != "short" {
		t.Fatal("a short frame was altered")
	}
}
