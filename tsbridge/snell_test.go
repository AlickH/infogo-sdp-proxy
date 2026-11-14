package tsbridge

import (
	"bytes"
	"testing"
)

func TestSnellNewVersions(t *testing.T) {
	for v := 1; v <= 5; v++ {
		h, err := SnellNew(`{"server":"127.0.0.1","port":443,"psk":"p","version":` +
			string(rune('0'+v)) + `}`)
		if err != nil {
			t.Fatalf("version %d: %v", v, err)
		}
		SnellClose(h)
	}
	if _, err := SnellNew(`{"server":"127.0.0.1","port":443,"psk":"p","version":7}`); err == nil {
		t.Fatal("version 7 should fail")
	}
	if _, err := SnellNew(`{"server":"127.0.0.1","port":443,"psk":"p","version":6,"mode":"unshaped"}`); err != nil {
		t.Fatalf("v6 unshaped should work: %v", err)
	}
	if _, err := SnellNew(`{"server":"127.0.0.1","port":443,"psk":"p","version":6}`); err == nil {
		t.Fatal("v6 default should fail (unshaped only)")
	}
	if _, err := SnellNew(`{"server":"127.0.0.1","port":443,"version":4}`); err == nil {
		t.Fatal("missing psk should fail")
	}
	if _, err := SnellNew(`{"server":"127.0.0.1","port":443,"psk":"p","version":4,"obfs":"http"}`); err == nil {
		t.Fatal("obfs should fail (native only plain)")
	}
	if id := SnellDial(99999, "example.com", 80, 1000); id >= 0 {
		t.Fatal("unknown handle should fail")
	}
}

func TestSnellV4Frame(t *testing.T) {
	psk := []byte("testpass")
	salt := bytes.Repeat([]byte{7}, 16)
	aead, err := newSnellAEAD(psk, salt)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	payload := []byte("hello snell v4")
	var buf bytes.Buffer
	if err := snellWriteFrame(&buf, aead, nonce, salt, payload, 32); err != nil {
		t.Fatal(err)
	}
	gotSalt := make([]byte, 16)
	if _, err := buf.Read(gotSalt); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSalt, salt) {
		t.Fatal("salt mismatch")
	}
	aead2, err := newSnellAEAD(psk, gotSalt)
	if err != nil {
		t.Fatal(err)
	}
	nonce2 := make([]byte, 12)
	got, err := snellReadFrame(&buf, aead2, nonce2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q", got)
	}
	if buf.Len() != 0 {
		t.Fatalf("leftover %d bytes", buf.Len())
	}
}

func TestSnellLegacyChunk(t *testing.T) {
	psk := []byte("testpass")
	salt := bytes.Repeat([]byte{9}, 16)
	key := snellLegacyKey(psk, salt, 16)
	aead, err := snellLegacyAEAD(key, 2)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	payload := []byte("hello snell v2")
	var buf bytes.Buffer
	if err := snellLegacyWrite(&buf, aead, nonce, payload); err != nil {
		t.Fatal(err)
	}
	aead2, _ := snellLegacyAEAD(key, 2)
	nonce2 := make([]byte, 12)
	got, err := snellLegacyReadChunk(&buf, aead2, nonce2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q", got)
	}

	// zero chunk = EOF
	var zero bytes.Buffer
	nonce3 := make([]byte, 12)
	if err := snellLegacyWrite(&zero, aead, nonce3, nil); err != nil {
		t.Fatal(err)
	}
	nonce4 := make([]byte, 12)
	if _, err := snellLegacyReadChunk(&zero, aead2, nonce4); err == nil {
		t.Fatal("zero chunk should be EOF")
	}
}
