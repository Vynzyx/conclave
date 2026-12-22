package sep

import (
	"os"
	"testing"
	"time"
)

// TestBrokerDeliversAdvertise proves the co-exec transport end-to-end on the SEP side: the Broker
// runs the real SEP on its own OS thread, and the SEP's genuine ep=0xFD endpoint ADVERTISE frames
// (written to the outbox data regs 0x4030/0x4034) are captured and handed to the AP-side consumer
// via DrainToAP. This is what the VMM's run loop forwards to AppleSEPManager. Gated/skipped in
// -short or when the SEP image is absent.
func TestBrokerDeliversAdvertise(t *testing.T) {
	if testing.Short() {
		t.Skip("boots the real SEP on a dedicated thread; skipped in -short")
	}
	img := os.Getenv("SEP_IMAGE")
	if img == "" {
		img = defaultTestImage
	}
	if _, err := os.Stat(img); err != nil {
		t.Skipf("SEP image not present (%s): %v", img, err)
	}

	m, err := NewMachine(Config{Image: img, FixedRNG: true, Logf: func(string, ...interface{}) {}})
	if err != nil {
		t.Fatalf("NewMachine: %v", err)
	}
	defer m.U.Close()
	b := NewBroker(m, 4_000_000)

	runErr := make(chan error, 1)
	go func() { runErr <- b.RunLoop() }()

	// Poll the AP-side drain until a SEP->AP frame with ep=0xFD (advertise) surfaces.
	var sawAdvertise bool
	var total int
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && !sawAdvertise {
		for _, f := range b.DrainToAP() {
			total++
			if uint8(f.W0) == 0xFD {
				sawAdvertise = true
			}
		}
		if !sawAdvertise {
			time.Sleep(10 * time.Millisecond)
		}
	}

	b.Stop()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("RunLoop faulted: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("RunLoop did not stop within 5s of Stop()")
	}

	if !sawAdvertise {
		t.Fatalf("no ep=0xFD advertise frame reached the AP-side DrainToAP (saw %d frames)", total)
	}
	t.Logf("OK: broker delivered the SEP's ep=0xFD advertise to the AP side (%d frames total)", total)
}
