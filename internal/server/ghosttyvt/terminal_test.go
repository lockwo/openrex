package ghosttyvt

import (
	"bytes"
	"os"
	"testing"
)

// This is the snapshot preceding the first rex1 resize APC on an isolated
// Rex 1.0.1 revision-31 stream after printf 'marker\033[31mred\033[0m\n'.
// No handshake bytes, reconnect token, nonce, prompts or environment data.
func TestStockSnapshotRoundTrip(t *testing.T) {
	b, err := os.ReadFile("testdata/rex-1.0.1.snapshot")
	if err != nil {
		t.Fatal(err)
	}
	vt, err := New(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer vt.Close()
	if err := vt.restore(b); err != nil {
		t.Fatal(err)
	}
	out, err := vt.Snapshot()
	if err != nil || !bytes.Equal(b, out) {
		t.Fatalf("stock snapshot re-encode: %d bytes, error %v", len(out), err)
	}
}
func TestSplitEscapeBoundary(t *testing.T) {
	vt, err := New(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer vt.Close()
	if err := vt.Write([]byte("ha\x1b[3")); err != nil {
		t.Fatal(err)
	}
	_, ground, err := vt.Ground(nil)
	if err != nil || ground {
		t.Fatalf("mid-CSI: ground %v, %v", ground, err)
	}
	n, ground, err := vt.Ground([]byte("1mred"))
	if err != nil || !ground || n != 2 {
		t.Fatalf("CSI boundary: %d, %v, %v", n, ground, err)
	}
}
