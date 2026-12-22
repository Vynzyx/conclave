package sep

import (
	"os"
	"sync/atomic"
	"testing"
)

// TestSEPAdvertises is the proof that the SEP advertise wall is cracked: with
// the SEP crypto/security peripheral (0x20d200000) modeled in NewMachine, the root task EPControl
// completes endpoint bringup and emits its ep=0xFD endpoint ADVERTISE frames out the AKF mailbox
// (outbox data reg 0x4030, byte0 = 0xFD, with the endpoint name in the high word, e.g. "cntl"/
// "xars"). Before the peripheral model it polled a never-ready done-bit forever and never got here.
// Gated by SEP_ADVPROBE=1 (boots the real SEP for a while).
func TestSEPAdvertises(t *testing.T) {
	if os.Getenv("SEP_ADVPROBE") == "" || testing.Short() {
		t.Skip("set SEP_ADVPROBE=1 (not -short) to run the advertise proof")
	}
	img := os.Getenv("SEP_IMAGE")
	if img == "" {
		img = defaultTestImage
	}
	if _, err := os.Stat(img); err != nil {
		t.Skipf("SEP image not present: %v", err)
	}
	m, err := NewMachine(Config{Image: img, FixedRNG: true, Logf: func(string, ...interface{}) {}})
	if err != nil {
		t.Fatalf("NewMachine: %v", err)
	}
	defer m.U.Close()

	const mbox = 0x20DA00000
	var advertises int32
	var firstName uint64
	orig := m.U.OnMMIOWrite // = m.mmioWrite (set by NewMachine)
	m.U.OnMMIOWrite = func(addr uint64, sz int, v uint64) {
		// SEP->AP outbox data low word at mbox+0x4030; byte0 == 0xFD is the discovery/advertise ep.
		if addr == mbox+0x4030 && v&0xff == 0xFD {
			if atomic.AddInt32(&advertises, 1) == 1 {
				firstName = 0
			}
		}
		if addr == mbox+0x4034 && firstName == 0 {
			firstName = v // the endpoint-name word accompanying the advertise frame
		}
		orig(addr, sz, v)
	}

	// EPControl reaches advertise well within this bound once the peripheral is modeled.
	if err := m.Run(200_000_000); err != nil {
		t.Logf("run ended: %v", err)
	}
	n := atomic.LoadInt32(&advertises)
	if n == 0 {
		t.Fatalf("SEP never emitted an ep=0xFD advertise frame (advertise wall NOT cracked)")
	}
	t.Logf("OK: SEP emitted %d ep=0xFD ADVERTISE frame(s); first endpoint-name word=0x%08x", n, firstName)
}
