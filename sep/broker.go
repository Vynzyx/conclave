// broker.go — the SEP-side half of the co-execution bridge. The VMM runs its AP on Apple's
// Hypervisor on one OS thread; the SEP runs on Unicorn on another. The Broker owns the SEP thread
// and two mutex-guarded frame queues so the two worlds exchange AKF mailbox frames safely:
//
//	AP -> SEP:  the VMM's AppleSEPManager writes an inbox frame (vcpu thread) -> PostToSEP enqueues
//	            it -> the SEP thread stages it into the mailbox between run slices (StageInbox).
//	SEP -> AP:  the SEP rings its outbox doorbell (SEP thread) -> OnDoorbell snapshots the outbound
//	            DRAM ring -> DrainToAP hands those snapshots to the vcpu thread, which decodes the
//	            frame and raises the AP's outbox IRQ (that AIC raise stays on the vcpu thread).
//
// The Unicorn engine is only ever touched by the SEP thread (RunLoop: StageInbox, Run, the
// doorbell MemReads). The queues are the only cross-thread state, and the mutex guards them.
// Semantic decode of the outbound ring (the one hard SEP<->AP gap) is deliberately NOT done here:
// the Broker captures the raw ring bytes the P0 probe pinned down, and the VMM/in-VM step refines
// the decode against a live boot. See docs/architecture.md.
package sep

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// InFrame is an AP->SEP mailbox frame: the lo/hi 32-bit halves of the 8-byte AKF frame.
type InFrame struct{ W0, W1 uint32 }

// OutFrame is a SEP->AP mailbox frame the SEP wrote to its outbox data regs (0x4030 lo / 0x4034
// hi) — the real endpoint channel (ep=0xFD ADVERTISE etc.). W0/W1 are the
// lo/hi 32-bit halves of the 8-byte AKF frame.
type OutFrame struct{ W0, W1 uint32 }

// Broker drives one SEP Machine on a dedicated OS thread and bridges its mailbox to the AP.
type Broker struct {
	M *Machine

	mu    sync.Mutex
	toSEP []InFrame  // AP->SEP frames waiting to be staged (producer: vcpu thread)
	toAP  []OutFrame // SEP->AP frames captured at doorbells (consumer: vcpu thread)

	sliceInstrs uint64 // instructions per run slice between queue servicing
	stop        int32  // atomic: set by Stop(), checked between slices
	slices      uint64 // run slices completed (SEP thread only)
	running     int32  // atomic: 1 while RunLoop is executing
}

// NewBroker wraps a Machine and installs the outbox-doorbell capture. The Machine must not have
// been Run yet. sliceInstrs is how many instructions the SEP runs between servicing the inbox
// queue (0 picks a sensible default).
func NewBroker(m *Machine, sliceInstrs uint64) *Broker {
	if sliceInstrs == 0 {
		sliceInstrs = 2_000_000
	}
	b := &Broker{M: m, sliceInstrs: sliceInstrs}
	m.OnOutbox = b.captureFrame
	return b
}

// PostToSEP enqueues an AP->SEP frame. Safe to call from the vcpu thread; the SEP thread stages it
// between run slices, one at a time, respecting the mailbox's single-entry inbox.
func (b *Broker) PostToSEP(w0, w1 uint32) {
	b.mu.Lock()
	b.toSEP = append(b.toSEP, InFrame{w0, w1})
	b.mu.Unlock()
}

// DrainToAP returns and clears the SEP->AP frames captured since the last call. Safe to call from
// the vcpu thread. Returns nil when nothing is pending.
func (b *Broker) DrainToAP() []OutFrame {
	b.mu.Lock()
	out := b.toAP
	b.toAP = nil
	b.mu.Unlock()
	return out
}

// captureFrame runs on the SEP thread (inside Run) when the SEP completes an outbox frame (writes
// the high word to 0x4034). It enqueues the 8-byte frame for the AP-side consumer (DrainToAP).
func (b *Broker) captureFrame(w0, w1 uint32) {
	b.mu.Lock()
	b.toAP = append(b.toAP, OutFrame{w0, w1})
	b.mu.Unlock()
}

// RunLoop pins the current goroutine to its OS thread (Unicorn + the vcpu-pinning model require a
// stable thread) and runs the SEP in slices, staging one queued AP->SEP frame before each slice
// whenever the inbox is free. It returns when Stop is called or the SEP faults; the error is the
// SEP's final run error (nil on a clean stop).
func (b *Broker) RunLoop() error {
	// Pin to this OS thread for the SEP's lifetime; not unlocking means Go retires the thread when
	// the goroutine exits, which is what we want for a dedicated SEP thread.
	runtime.LockOSThread()
	atomic.StoreInt32(&b.running, 1)
	defer atomic.StoreInt32(&b.running, 0)
	for atomic.LoadInt32(&b.stop) == 0 {
		// Stage the next inbound frame if the single-entry inbox is free.
		if !b.M.InboxReady() {
			b.mu.Lock()
			if len(b.toSEP) > 0 {
				f := b.toSEP[0]
				b.toSEP = b.toSEP[1:]
				b.mu.Unlock()
				b.M.StageInbox(f.W0, f.W1)
			} else {
				b.mu.Unlock()
			}
		}
		// Deliver pending AKF interrupts (timer for preemptive scheduling, inbox doorbell to wake
		// the mailbox receiver) at this slice boundary, before running the next slice. The timer
		// counter advances by one slice's instructions so the L4's relative deadlines elapse.
		b.M.ServiceIRQs(b.sliceInstrs / 16) // timer counter advances ~1/16 slice so its ~0x3a980-tick deadlines leave slices for the inbox doorbell + normal run
		if spc := b.M.U.PC(); spc >= 0x80000000 {
			b.M.KernHits++
		} else {
			b.M.MaybeHookSks(spc)
		}
		if err := b.M.Run(b.sliceInstrs); err != nil {
			return err
		}
		// Liveness sample (bring-up): where the SEP is, whether it is polling its inbox, and how
		// many AP->SEP frames are queued behind an unconsumed one.
		if b.slices++; b.slices%40 == 0 {
			b.M.FlushConsole() // surface any pending SEP debug-console line (e.g. an unterminated panic string before a halt)
			b.mu.Lock()
			q := len(b.toSEP)
			b.mu.Unlock()
			pc := b.M.U.PC()
			kern := "U"
			if pc >= 0x80000000 {
				kern = "K"
			}
			b.M.log("sep: SAMPLE slice=%d pc=%#x[%s] gate480=%#x svcs=%d inboxReady=%v queued=%d polls=%d taken=%d irqs=%d",
				b.slices, pc, kern, b.M.Gate480(), b.M.SvcCount(), b.M.InboxReady(), q, b.M.InboxPolls, b.M.InboxTaken, b.M.IRQs)
		}
	}
	return nil
}

// Stop signals RunLoop to return after the current slice.
func (b *Broker) Stop() { atomic.StoreInt32(&b.stop, 1) }

// Running reports whether RunLoop is currently executing.
func (b *Broker) Running() bool { return atomic.LoadInt32(&b.running) == 1 }
