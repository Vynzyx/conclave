package sep

import (
	"os"
	"sync/atomic"
	"testing"
)

// defaultTestImage is the decrypted SEP firmware septest boots; override with SEP_IMAGE.
var defaultTestImage = DefaultImage()

// TestMachineBootReachesMailboxInit proves the reusable Machine bring-up boots the REAL SEP all
// the way through the SEPROM handoff, MMU enable, exception vectoring, and the kernel/driver init
// to where the SEP rings its outbox doorbell during AKF mailbox setup — the same "inits its
// mailbox then idles" result the standalone P0 probe established. A doorbell
// within the bound means the entire bring-up chain wired up correctly; a fault would stop early
// with a non-nil error. This is the P1 regression anchor for the co-exec bridge work.
func TestMachineBootReachesMailboxInit(t *testing.T) {
	if testing.Short() {
		t.Skip("boots the real SEP for a few million instructions; skipped in -short")
	}
	img := os.Getenv("SEP_IMAGE")
	if img == "" {
		img = defaultTestImage
	}
	if _, err := os.Stat(img); err != nil {
		t.Skipf("SEP image not present (%s); set SEP_IMAGE to run: %v", img, err)
	}

	var doorbells int32
	var lastOff uint64
	// Keep the handoff/boot-info/fault diagnostics but drop the per-write MBOX-W spam (the idle
	// mailbox-poll spin emits tens of thousands of those), so a failure dump stays readable.
	quietLogf := func(format string, args ...interface{}) {
		if len(format) >= len("sep: MBOX-W") && format[:len("sep: MBOX-W")] == "sep: MBOX-W" {
			return
		}
		t.Logf(format, args...)
	}
	m, err := NewMachine(Config{
		Image:    img,
		FixedRNG: true, // deterministic ASLR slide for a repeatable boot
		Logf:     quietLogf,
	})
	if err != nil {
		t.Fatalf("NewMachine: %v", err)
	}
	defer m.U.Close()
	m.OnDoorbell = func(_ *Machine, off, _ uint64) {
		atomic.AddInt32(&doorbells, 1)
		lastOff = off
	}

	// The P0 probe saw the first doorbell ~1s in; 8M instructions covers it with wide margin while
	// the SEP then idles in its mailbox-poll spin until the bound. A clean count-bounded stop is nil.
	if err := m.Run(8_000_000); err != nil {
		t.Fatalf("Run faulted before the bound (bring-up regression): %v", err)
	}
	if n := atomic.LoadInt32(&doorbells); n == 0 {
		t.Fatalf("SEP never rang its outbox doorbell within 8M instrs — mailbox init not reached")
	} else {
		t.Logf("OK: SEP reached mailbox init — %d doorbell(s), last off=0x%x", n, lastOff)
	}
}
