// machine.go — the reusable faithful SEP machine: everything cmd/septest proved out as the
// standalone SEP bring-up (DRAM + aliases, SEPROM handoff, TRNG, the AKF mailbox aperture,
// lazy-map fault handling, ARMv7 exception vectoring) lifted out of the RE harness into one
// embeddable object. septest keeps its deep per-instruction tracing; Machine is the lean
// production bring-up the VMM co-executes (P2) and bridges to the AP's AppleSEPManager.
//
// What is faithful vs modeled: the SEP core is 32-bit ARM run on Unicorn (instruction set only).
// Everything else here is the SEP's real hardware behavior — the DRAM carveout and its cached/
// uncached 36-bit aliases, the on-chip SEPROM handoff the ROM leaves for the Boot Monitor, the
// TRNG, and the AKF mailbox register semantics. The SEPOS code is unmodified; the AES engine output is a stand-in.
package sep

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unsafe"
)

// Fixed SEP physical geography (AP-physical addresses; see docs/architecture.md). These match cmd/septest exactly so Machine boots the SEP identically.
const (
	// DRAM carveout: one host buffer, mapped at the low 32-bit alias (PA 0, the MMU-off view)
	// and at the canonical 36-bit base (MMU-on view), in both cached and uncached forms.
	dramBase   = 0x800000000  // cached view  (bit 39 clear)
	dramBaseUC = 0x8800000000 // uncached view (bit 39 set) — SEPROM hands off the base in this form

	// AKF mailbox aperture (AppleA7IOP) — AP-phys; base = *(0x80010410) in SEP space.
	mboxBase = 0x20DA00000
	mboxSize = 0x1C000

	// TRNG peripheral — AP-phys 0x2_0d500000 (SEP-local 0xd500000).
	trngBase = 0x20d500000
	trngSize = 0x4000

	// SEP security/crypto peripheral — AP-phys 0x2_0d200000 (SEP-local 0xd200000). EPControl's
	// endpoint bringup drives it (command/status) before it can advertise endpoints.
	sepCryptoBase = 0x20d200000
	sepCryptoSize = 0x1000

	// SEP AES engine — AP-phys 0x2_0d300000. The AESS app (Mach-O @file 0xac000, service id
	// "AESS"=0x41455353) drives it as a streaming cipher (RE: AESS FUN_00014d80):
	//   - reg[0x08] = status gate; must read 0 or AESS bails to its error path (0x14e88).
	//   - reg[0x14] = command/status: write 0xa200000 to start/config, then poll bits — while
	//     (status & mask)==0x20000 the engine is BUSY; write 0x2200000 to finalize.
	//   - reg[0x00] = data port: input bytes are written here one at a time (data-in FIFO); the
	//     result (the key material skg reads back over IPC) is read out of the engine here too.
	// skg's key-generation (Mach-O @file 0xd0000) opens "AESS" over IPC (cmd 0x4259/0x425f) and
	// depends on a non-degenerate result; unmodeled this aperture lazy-maps to zero, the key is
	// degenerate, and skg's init path cannot complete -> SEP halts. COMPUTATION is a functional
	// stand-in (like the TRNG): status/transport is modeled exactly, data-out is non-degenerate.
	// If a downstream consumer needs round-trip-consistent key output, that is a later refinement.
	sepAesBase = 0x20d300000
	sepAesSize = 0x4000

	// XPRT peripheral aperture (AP-phys 0x210200000): the SEP's secure-fuse / security-config +
	// power/misc sub-blocks. The L4 kernel (secfuse probe @0x80007554) maps 0xbd000 of it and the
	// apps map more; the enumeration reads PRESENCE/STATUS/id gates here (base/len for each block
	// come from EPControl's STATIC __phys_range table, NOT these registers). Unmodeled -> reads 0 ->
	// an app busy-polls a never-ready status forever (the home-screen wall). Return stable, small, non-zero present/valid values; NEVER 0 or 0xffffffff.
	xprtBase = 0x210200000
	xprtSize = 0x00100000 // 1MB; covers FUSE(+0xbc000), PMSC(+0xd0000), MISC(+0xe8000)
	xprtFuse = 0xbc000    // XPRT/FUSE (secure fuses), size 0x4000
	xprtPmsc = 0xd0000    // XPRT/PMSC (power/misc status), size 0x1000
	xprtMisc = 0xe8000    // XPRT/MISC (misc/chip-id), size 0x1000

	// KEY_FCFG aperture (SEP_MMIO_INDEX_KEY_FCFG; SEPD table phys 0x20de60000, size 0x4000): the
	// key-block feature-config registers. skg's keystore init reads property KEY[0x44c4] from reg
	// 0x18; unmodeled it lazy-reads 0 => skg sees "not provisioned" => SEPOS/panic.c:339. Faithful
	// values re-implemented (clean-room) from Inferno's sep.c register contract.
	keyFcfgBase   = 0x20de60000
	keyFcfgSize   = 0x4000
	keyBaseBase   = 0x20d680000 // SEP_MMIO_INDEX_KEY (KEY/BASE), size 0x4000
	keyBaseSize   = 0x4000
	keyFkeyBase   = 0x20de50000 // SEP_MMIO_INDEX_KEY_FKEY (KEY/FKEY), size 0x1000
	keyFkeySize   = 0x1000
	sepCryptoDone = 0x40 // reg[0x04] status with bits[7:4]=4 ("done")

	// Boot-info: the first AP->SEP frame. W0 carries type 0xFE / 0x10-page size; W1 carries the
	// PFN of a region-descriptor block staged `biOff` into DRAM (above the ~3MB image). biOff MUST
	// equal seprom.go's sepDramSize (region[2].start = DRAM_base + sepDramSize).
	biOff = 0x01000000
	biW0  = 0x001000FE

	// Mailbox register offsets within the aperture (SEP side of the AKF transport).
	mboxInboxStatus = 0xB88  // bit 0x20000 SET = empty, CLEAR = a frame is ready to read
	mboxInboxW0     = 0xB98  // inbox frame low word
	mboxInboxW1     = 0xB9C  // inbox frame high word (reading it consumes the frame)
	mboxDoorbellA   = 0xc028 // power/timer doorbell (value 2) — NOT the endpoint channel
	mboxDoorbellB   = 0xc020 // alternate power doorbell offset observed during init
	mboxOutboxLo    = 0x4030 // SEP->AP outbox frame low word (written first)
	mboxOutboxHi    = 0x4034 // SEP->AP outbox frame high word (written last = frame complete)

	mboxInboxEmpty = 0x20000 // the "empty" bit returned on mboxInboxStatus

	// AKF interrupt controller (SEP side), reverse-engineered:
	// the L4 IRQ dispatcher (0x80004b7c) reads the IACK/cause word at mbox+0x81c ONCE per IRQ,
	// type=bits[18:16], and dispatches: type 7 (the AKF/timer super-channel) with bit0 set is an
	// AKF event — bit3 CLEAR = timer tick (reschedule), bit3 SET = irq 0x65 = the mailbox doorbell
	// (signals the inbox-receiver notification via 0x800082a0). The timer live counter is a 64-bit
	// up-counter at 0xc030(lo)/0xc038(hi); 0xc008 = relative deadline (ticks from now); 0xc000 bit0
	// = arm; 0xc018/0xc028 = acks. The SEP unmasks all sources at init (0xa00/0xa04/0xa08=0xffffffff).
	mboxCauseReg  = 0x81c  // AIC-v2 IACK/cause: (type<<16)|num; read once per IRQ by the dispatcher
	mboxTimerLo   = 0xc030 // timer live counter low 32
	mboxTimerHi   = 0xc038 // timer live counter high 32
	mboxTimerDdl  = 0xc008 // timer deadline (relative ticks), written by set-deadline 0x80004258
	mboxTimerCtl  = 0xc000 // bit0 = arm
	mboxTimerAckA = 0xc018 // timer-tick ack (dispatcher, bit3-clear path)
	mboxIrqEnA    = 0xa00  // AKF per-source enable bank 0 (init writes 0xffffffff)
	mboxIrqEnC    = 0xa08  // AKF per-source enable bank 2

	causeTimer = 0x70001 // type 7, bit0=1, bit3=0 -> timer tick
	causeInbox = 0x70009 // type 7, bit0=1, bit3=1 -> irq 0x65, mailbox-inbox doorbell

	defaultRAMTop = 0x1800000  // 24MB: backs region[0] (<sepDramSize) AND region[2]/app-code
	vbar          = 0x80002000 // L4 vector base (the monitor programs VBAR here)
)

// Config parameters a SEP Machine. The zero value is usable except for Image (or ImageBytes).
type Config struct {
	Image      string                                   // path to the decrypted SEP firmware (sepos.n69u.decrypted.bin)
	ImageBytes []byte                                   // alternatively, the firmware bytes directly (takes precedence over Image)
	RAMTop     uint64                                   // DRAM size mapped at PA 0 (default 0x1800000)
	NoHandoff  bool                                     // skip the SEPROM handoff install (default: install it)
	NoBootInfo bool                                     // skip staging the boot-info inbox frame (default: stage it)
	FixedRNG   bool                                     // TRNG returns zero (deterministic ASLR slide for repeatable traces)
	Logf       func(format string, args ...interface{}) // optional log sink (nil = silent)
}

// Machine is a running (or runnable) faithful SEP. The embedder sets OnDoorbell to observe or
// bridge SEP->AP frames, and calls StageInbox to deliver AP->SEP frames (both P2); for the
// standalone bring-up neither is required and the SEP boots to its mailbox-init idle.
type Machine struct {
	U      *Uc
	ramTop uint64
	dram   unsafe.Pointer
	logf   func(format string, args ...interface{})
	fixRNG bool
	drbg   cipher.Stream // deterministic CTR-DRBG-AES256 entropy stream (faithful TRNG model, vs raw CSPRNG)

	// SEP crypto/security peripheral (0x20d200000) command/status register file.
	cryptoRegs map[uint64]uint64

	// mailbox transport state (SEP side).
	mboxRegs map[uint64]uint64 // RAM-like read-back for the SEP's own config/cursor regs
	inW0     uint32            // currently staged AP->SEP frame low word
	inW1     uint32            // currently staged AP->SEP frame high word
	inReady  bool              // a frame is staged and not yet consumed by the SEP

	InboxPolls uint64 // reads of the inbox status reg (0xB88) — polling vs IRQ-driven evidence
	InboxTaken uint64 // AP->SEP frames the SEP consumed (read of 0xB9C)

	// AKF interrupt controller + timer. The SEP takes no IRQs from Unicorn on its own;
	// the embedder (broker) advances the timer and asserts the inbox doorbell between run slices
	// via ServiceIRQs, which vectors an ARMv7 IRQ (vectorException(5)) when the CPU is unmasked.
	timerCounter  uint64 // free-running 64-bit up-counter (0xc030/0xc038)
	timerDeadline uint64 // absolute counter value at which the timer fires (0 = not set)
	timerArmed    bool   // 0xc000 bit0
	aesOpActive   bool   // AES engine op in progress (reg[0x14] start written) — gates reg[0x04]'s role
	irqEnabled    bool   // the SEP unmasked AKF sources (wrote 0xa00/0xa08)
	causeReg      uint64 // pending IACK word presented at mbox+0x81c (read-to-ack)
	inboxIrqPend  bool   // a staged inbox frame needs a doorbell IRQ (edge per frame)
	timerIrqPend  bool   // the timer crossed its deadline and owes an IRQ
	IRQs          uint64 // IRQs vectored (diagnostics)
	KernHits      uint64 // run slices whose boundary PC was in kernel (>=0x80000000)
	lazyPages     map[uint64]int
	mmioSeen      map[uint64]bool // VMM_SEP_MMIOTRACE dedup: distinct (addr,pc) MMIO reads logged once
	probeHit      map[uint64]int
	svcN          uint64
	svcLastThread uint64
	sksBase       uint64
	sksHooked     bool
	uSamp         uint64            // userspace slice-boundary samples seen (EPControl spin localizer)
	uPage         map[uint64]uint64 // histogram of userspace pc&^0xfff (hot page = spin backbone)
	uPC           map[uint64]uint64 // histogram of exact userspace pc
	pollSeen      uint64            // slice boundaries landing on the EPControl PS-poll load (FUN_00005808 +0x816)
	sepConT       map[uint64][]byte // per-L4-thread SEP debug console (putchar r0=0x12,char=r2); per-thread so an interleaved panic message stays contiguous
	pcapN         int               // one-shot counter for the root-task panic caller capture (RTPANIC)
	img           []byte            // the loaded SEP image bytes (for runtime base detection by byte-match)
	appBases      map[int]uint64    // detected app load bases keyed by Mach-O file offset
	appScan       int               // byte-match scan budget for app detection
	rtBase        uint64            // detected root-task load base (runtime addr of module-VA 0; 0=undetected)
	rtHooked      bool              // grant-loop hook installed
	grantHits     int               // GRANTDUMP hit counter (the SEPOS_CAP_GRANT_SEGMENT loop @ root-task VA 0xb5c0)
	dispN         int               // RTDISP message-dispatch counter (root-task dispatcher @ VA 0xe6e4)
	abortHits     int               // RTABORTW counter (abort-wrapper @ VA 0xe854)
	faultN        int               // SEPFAULT counter (userspace CPU aborts seen in vectorException)
	delivN        int               // IPC-deliver (FUN_0x8000845c) capture counter
	aessN         int               // AESSCRASH hook hit counter (budget the trace)
	p7d0          int               // SEND7D0 capture counter (budget)
	faulthN       int               // AESS fault-handler (TLS-read) capture counter
	ddeNF         int               // resolver not-found (0xe55a) capture counter
	rtRing        [][4]uint64       // ring of last N root-task (tid=0) syscalls {r0,r1,r2,lr}; dumped at halt
	skgRing       [][5]uint64       // ring of last N skg (Mach-O 0xd0000) syscalls {tid,r0,r1,r2,lr-off}; dumped at halt
	abortSiteN    int               // ABORT-SITE generic panic-localizer budget
	noTimer       bool
	noInboxIRQ    bool
	causeInboxV   uint64 // configurable inbox cause (calibration)
	causeTimerV   uint64
	sweep         bool   // VMM_SEP_INBOX_SWEEP: auto-find the inbox IRQ (type==1) num
	sweepNum      uint64 // current candidate HW-line num being tried
	sweepTries    uint64 // doorbell deliveries at the current num
	sweepBase     uint64 // InboxTaken baseline (success = it advances past this)
	sweepDone     bool   // latched the working cause
	dumpedIrqTbl  bool
	dumpCount     int
	inboxCands    []uint64 // registered HW-line nums (candidates for the inbox IRQ)
	candIdx       int
	candWait      int

	// OnDoorbell fires when the SEP rings its power/timer doorbell (writes 2 to mboxDoorbellA/B).
	// Retained for diagnostics; it is NOT the endpoint channel (see OnOutbox).
	OnDoorbell func(m *Machine, off uint64, val uint64)

	// OnOutbox fires when the SEP completes a SEP->AP mailbox frame — it writes the low word to the
	// outbox data reg (mboxOutboxLo) then the high word to mboxOutboxHi; on the high-word write we
	// deliver the assembled 8-byte frame (w0=lo, w1=hi) to the embedder (P2 broker), which forwards
	// it to the AP. This is the REAL endpoint channel (ep=0xFD ADVERTISE etc.), read from the outbox.
	// Called on the SEP's own (vcpu-pinned) execution thread.
	OnOutbox func(w0, w1 uint32)
}

func (m *Machine) log(format string, args ...interface{}) {
	if m.logf != nil {
		m.logf(format, args...)
	}
}

// NewMachine builds the SEP: maps DRAM and its aliases, loads the firmware, installs the SEPROM
// handoff, maps and models the TRNG and AKF mailbox, stages boot-info, and arms lazy-map fault
// handling and ARMv7 exception vectoring. It does not start execution; call Run.
func NewMachine(cfg Config) (*Machine, error) {
	data := cfg.ImageBytes
	if data == nil {
		b, err := os.ReadFile(cfg.Image)
		if err != nil {
			return nil, fmt.Errorf("sep: read image: %w", err)
		}
		data = b
	}
	ramTop := cfg.RAMTop
	if ramTop == 0 {
		ramTop = defaultRAMTop
	}
	if uint64(len(data)) > ramTop {
		return nil, fmt.Errorf("sep: image (0x%x) larger than ram map (0x%x)", len(data), ramTop)
	}

	u, err := NewARM()
	if err != nil {
		return nil, fmt.Errorf("sep: uc open: %w", err)
	}
	m := &Machine{U: u, ramTop: ramTop, logf: cfg.Logf, fixRNG: cfg.FixedRNG, mboxRegs: map[uint64]uint64{}, img: data}
	{
		// The SEP TRNG is a deterministic DRBG-CTR-AES256 (per Inferno sep.h AppleTRNGState), NOT a raw
		// CSPRNG. Model it as a fixed-keyed AES-256-CTR keystream so entropy/crypto reads are reproducible
		// across boots (raw CSPRNG caused non-deterministic skg/ccrng crash paths).
		dk := make([]byte, 32)
		copy(dk, []byte("ipswlab-sep-trng-drbg-ctr-aes256"))
		if blk, err := aes.NewCipher(dk); err == nil {
			m.drbg = cipher.NewCTR(blk, make([]byte, aes.BlockSize))
		}
	}
	m.causeInboxV, m.causeTimerV = causeInbox, causeTimer
	m.noTimer = os.Getenv("VMM_SEP_NO_TIMER") != ""
	if os.Getenv("VMM_SEP_MMIOTRACE") != "" {
		m.mmioSeen = map[uint64]bool{}
	}
	m.noInboxIRQ = os.Getenv("VMM_SEP_NO_INBOX_IRQ") != ""
	m.sweep = os.Getenv("VMM_SEP_INBOX_SWEEP") != ""
	if os.Getenv("VMM_SEP_INBOX_IRQ") == "" && !m.sweep && os.Getenv("VMM_SEP_INBOX_CAUSE") == "" {
		m.noInboxIRQ = true // inbox doorbell IRQ (type,num) not yet pinned; keep default boot stable (timer-only)
	}
	m.sweepBase = 1 // InboxTaken after the single boot-info frame; success = it climbs past this
	if v := os.Getenv("VMM_SEP_INBOX_CAUSE"); v != "" {
		if n, e := strconv.ParseUint(v, 0, 64); e == nil {
			m.causeInboxV = n
		}
	}
	if v := os.Getenv("VMM_SEP_TIMER_CAUSE"); v != "" {
		if n, e := strconv.ParseUint(v, 0, 64); e == nil {
			m.causeTimerV = n
		}
	}

	// SEP DRAM: one host-backed buffer at the low 32-bit alias (PA 0, MMU-off execution view).
	dram, err := u.MapHostRAM(0, ramTop)
	if err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map ram: %w", err)
	}
	m.dram = dram
	if err := u.MemWrite(0, data); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: load image: %w", err)
	}

	// Pre-MMU identity windows for the 0x80000000 / 0xC0000000 ranges the monitor touches before
	// its LPAE tables alias them to DRAM (mailbox-in-DRAM scratch, PMGR). RAM-backed catch regions.
	for _, w := range []struct {
		base, size uint64
	}{
		{0x80000000, 0x00100000}, // regs80: mailbox/AKF scratch, status, regs
		{0xC0000000, 0x00100000}, // pmgrC0: PMGR/power
		{0x10200000, 0x00001000}, // win102: a region base passed to a map routine
	} {
		if err := u.MapRWX(w.base, w.size); err != nil {
			u.Close()
			return nil, fmt.Errorf("sep: map window 0x%x: %w", w.base, err)
		}
	}

	if !cfg.NoHandoff {
		a, err := SepromHandoff(u)
		if err != nil {
			u.Close()
			return nil, fmt.Errorf("sep: seprom handoff: %w", err)
		}
		// The on-chip SEPROM passes the boot-handoff struct pointer in r0 at cold reset; a non-zero
		// r0 makes 0x80001000 take the real cold-init path instead of the warm fallback (which panics).
		if err := u.SetReg("r0", a); err != nil {
			u.Close()
			return nil, fmt.Errorf("sep: set r0: %w", err)
		}
		m.log("sep: SEPROM handoff installed: LPAE tables @0x400000, boot-args @0x10000, SEPB @0x%x -> r0", a)
	}

	// Alias the SAME DRAM backing at the canonical 36-bit base, cached and uncached. The kernel's
	// page-table writes via low pointers (TTBR=0x8_00013000, built at low 0x13000) must be visible
	// to the LPAE walker at the canonical base, and the image at low 0 visible at 0x8_00000000.
	if err := u.MapHostRAMAlias(dramBase, ramTop, dram); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: alias dram @0x%x: %w", uint64(dramBase), err)
	}
	if err := u.MapHostRAMAlias(dramBaseUC, ramTop, dram); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: alias dram (uncached) @0x%x: %w", uint64(dramBaseUC), err)
	}

	// AKF mailbox aperture: RAM-like read-back for the SEP's own config/cursor regs (mboxRegs),
	// boot-info inbox served live, outbox doorbell surfaced via OnDoorbell.
	if err := u.MapMMIO(mboxBase, mboxSize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map mbox mmio: %w", err)
	}
	if !cfg.NoBootInfo {
		pfn := uint32((uint64(dramBase) + biOff) >> 12)
		// The root task re-reads this block as its segment-grant list {key,size,base_lo,base_hi};
		// its inline CINP handler requires size==0x8000 (the root task's real self-size).
		region := []byte{
			0x43, 0x49, 0x4E, 0x50, 0x00, 0x80, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // CINP sz=0x8000 base=0x1000 (self)
			0x45, 0x52, 0x4F, 0x43, 0x00, 0x10, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // CORE sz=0x1000 base=0x2000
		}
		if err := u.MemWrite(uint64(dramBase)+biOff, region); err != nil {
			u.Close()
			return nil, fmt.Errorf("sep: write region: %w", err)
		}
		m.StageInbox(biW0, pfn)
		m.log("sep: boot-info staged (MMIO-served): W0=0x%x W1=0x%x block@0x%x", uint32(biW0), pfn, uint64(dramBase)+biOff)
	}

	// TRNG peripheral — a working RNG is the faithful model (host CSPRNG as the entropy source).
	if err := u.MapMMIO(trngBase, trngSize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map trng mmio: %w", err)
	}

	// SEP security/crypto peripheral (0x20d200000) that the root task (EPControl) drives during
	// endpoint bringup: it writes a command (reg[0]=mode, reg[0x38]=key-slot, reg[0x04]=start) and
	// polls reg[0x04] bits[7:4] for the "done" state (==4). Modeled as a command/status register
	// file whose status register reports done; without it the done-field never sets, EPControl
	// never finishes bringup, and the SEP never emits its ep=0xFD endpoint ADVERTISE. (The crypto
	// COMPUTATION is a functional stand-in — like the TRNG, the transport/status is modeled; if a
	// downstream consumer needs real key output, that is a later faithfulness refinement.)
	if err := u.MapMMIO(sepCryptoBase, sepCryptoSize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map crypto mmio: %w", err)
	}
	if err := u.MapMMIO(sepAesBase, sepAesSize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map aes engine mmio: %w", err)
	}
	if err := u.MapMMIO(xprtBase, xprtSize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map xprt aperture: %w", err)
	}
	if err := u.MapMMIO(keyFcfgBase, keyFcfgSize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map key_fcfg aperture: %w", err)
	}
	if err := u.MapMMIO(keyBaseBase, keyBaseSize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map key_base aperture: %w", err)
	}
	if err := u.MapMMIO(keyFkeyBase, keyFkeySize); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: map key_fkey aperture: %w", err)
	}
	m.cryptoRegs = map[uint64]uint64{}

	u.OnMMIORead = m.mmioRead
	u.OnMMIOWrite = m.mmioWrite
	u.OnMemInvalid = m.memInvalid
	u.OnIntr = m.vectorException

	if err := u.HookIntr(); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: hook intr: %w", err)
	}
	if err := u.HookMemInvalid(); err != nil {
		u.Close()
		return nil, fmt.Errorf("sep: hook mem-invalid: %w", err)
	}
	if os.Getenv("VMM_SEP_PROBE") != "" {
		m.probeHit = map[uint64]int{}
		u.OnCode = m.onProbe
		for _, pr := range []uint64{0x80002070, 0x80004544, 0x800065a4, 0x800065c4, 0x80006560, 0x800081cc, 0x800081f8, 0x80008214, 0x800044e8, 0x80007554, 0x8000513c, 0x8000505c, 0x80006724, 0x8000845c} {
			_ = u.HookCode(pr, pr+3)
		}
	}

	// SEP boots in ARM state, SVC mode, IRQ/FIQ masked (CPSR=0x1d3), MMU off.
	u.SetCPSR(0x1d3)
	u.SetSP(ramTop - 0x100) // provisional; the monitor sets its own stack
	return m, nil
}

// Run executes the SEP for up to `count` instructions (0 = until it stops or faults), RESUMING from
// the current PC. The first call runs from the reset vector (PC 0); subsequent calls (the broker's
// run slices) continue where the previous slice stopped — crucial, else each slice would re-boot
// the SEP from reset and it would never progress past init. It must run on a thread the embedder
// keeps for the SEP's lifetime (P2 pins it via LockOSThread).
func (m *Machine) Run(count uint64) error {
	// until=0xFFFFFFFF is never a real instruction boundary, so the run is bounded by count.
	// Carry the Thumb bit (CPSR.T, bit 5) into the start address so resumption decodes in the
	// correct ISA state (Unicorn takes the Thumb bit from bit0 of the start address).
	pc := uint64(m.U.PC())
	if m.U.Reg("cpsr")&(1<<5) != 0 {
		pc |= 1
	}
	return m.U.Start(pc, 0xFFFFFFFF, 0, count)
}

// Stop halts a running SEP (callable from the doorbell hook or another goroutine).
func (m *Machine) Stop() { m.U.Stop() }

// rd64 reads a little-endian 64-bit word at physical address pa (0 on error).
func (m *Machine) rd64(pa uint64) uint64 {
	b, err := m.U.MemRead(pa, 8)
	if err != nil || len(b) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}

// Translate walks the CURRENT context's LPAE page tables (ARMv7 long-descriptor, as the SEP uses:
// TTBCR.EAE=1, T0SZ=T1SZ=1, so TTBR0 covers VA 0..0x7FFFFFFF via a 2-entry L1, then 512-entry L2
// (2MB) and L3 (4KB)) and returns the PA backing virtual address va. ok=false if unmapped. It reads
// the live TTBR, so it reflects whichever task is scheduled — call it while that task is running.
// This is the ground-truth tool for reading a task's real code (uc_mem_read is physical-only).
func (m *Machine) Translate(va uint64) (uint64, bool) {
	const outMask = 0xFFFFFFF000 // output-address bits [39:12]
	var ttbr uint64
	if va < 0x80000000 {
		ttbr, _ = m.U.ReadCPReg(15, 1, 0, 0, 2, 0, 0) // TTBR0 (MRRC p15,0,Rt,Rt2,c2)
	} else {
		ttbr, _ = m.U.ReadCPReg(15, 1, 0, 0, 2, 1, 0) // TTBR1 (MRRC p15,1,Rt,Rt2,c2)
	}
	// The reduced 2-entry L1 (SEP TTBCR T0SZ=1) is only 16-byte aligned, so its base is TTBR[39:4]
	// (not 4KB-aligned). The L2/L3 table bases from table descriptors are 4KB-aligned (outMask).
	base := ttbr & 0xFFFFFFFFF0
	// L1: 2 entries selected by VA bit 30 (1GB each).
	d := m.rd64(base + ((va>>30)&1)*8)
	switch d & 3 {
	case 1: // 1GB block
		return (d & 0xFFC0000000) | (va & 0x3FFFFFFF), true
	case 3: // table pointer
		base = d & outMask
	default:
		return 0, false
	}
	// L2: 512 entries, VA[29:21] (2MB each).
	d = m.rd64(base + ((va>>21)&0x1ff)*8)
	switch d & 3 {
	case 1: // 2MB block
		return (d & 0xFFFFE00000) | (va & 0x1FFFFF), true
	case 3:
		base = d & outMask
	default:
		return 0, false
	}
	// L3: 512 entries, VA[20:12] -> 4KB page (descriptor type 0b11).
	d = m.rd64(base + ((va>>12)&0x1ff)*8)
	if d&3 != 3 {
		return 0, false
	}
	return (d & outMask) | (va & 0xFFF), true
}

// ReadVA reads n bytes from virtual address va of the current context (translating page by page).
func (m *Machine) ReadVA(va uint64, n int) ([]byte, bool) {
	out := make([]byte, 0, n)
	for len(out) < n {
		pa, ok := m.Translate(va)
		if !ok {
			return out, false
		}
		chunk := 0x1000 - int(va&0xFFF) // bytes left in this page
		if chunk > n-len(out) {
			chunk = n - len(out)
		}
		b, err := m.U.MemRead(pa, chunk)
		if err != nil {
			return out, false
		}
		out = append(out, b...)
		va += uint64(chunk)
	}
	return out, true
}

// StageInbox delivers an AP->SEP mailbox frame: W0/W1 are the lo/hi 32-bit halves of the 8-byte
// AKF frame. The SEP's next read of the inbox status sees "ready"; reading W1 consumes it. Called
// by the broker (P2) on the SEP's own execution thread (between Run slices), never concurrently.
func (m *Machine) StageInbox(w0, w1 uint32) {
	m.inW0, m.inW1, m.inReady = w0, w1, true
	m.inboxIrqPend = true // the AP wrote the inbox -> AKF asserts the inbox doorbell IRQ
}

// InboxReady reports whether a staged AP->SEP frame is still waiting to be consumed.
func (m *Machine) InboxReady() bool { return m.inReady }

// mmioRead wraps mmioReadImpl with a one-line-per-(addr,pc) trace (VMM_SEP_MMIOTRACE): one boot then
// shows the COMPLETE hardware contract every SEP thread reads + the value my model returns, so wrong
// values surface in bulk instead of one assert per 60 boots. Maps the whole maze per boot.
func (m *Machine) mmioRead(addr uint64, size int) uint64 {
	v := m.mmioReadImpl(addr, size)
	if m.mmioSeen != nil {
		pc := uint64(m.U.PC())
		key := (addr&^3)<<20 ^ (pc & 0xfffff)
		if !m.mmioSeen[key] && len(m.mmioSeen) < 4000 {
			m.mmioSeen[key] = true
			tp, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
			tid, _ := m.readUserWord(uint64(tp) + 0x15c)
			ap := "?"
			for f, b := range m.appBases {
				if pc&^1 >= b && pc&^1 < b+0x100000 {
					ap = fmt.Sprintf("macho%#x+%#x", f, (pc&^1)-b)
					break
				}
			}
			m.log("sep: MMIO-R addr=%#x val=%#x sz=%d tid=%#x pc=%#x[%s]", addr, v, size, tid, pc, ap)
		}
	}
	return v
}

func (m *Machine) mmioReadImpl(addr uint64, size int) uint64 {
	if addr >= mboxBase && addr < mboxBase+mboxSize {
		switch addr - mboxBase {
		case mboxInboxStatus:
			m.InboxPolls++
			if m.inReady {
				return 0 // a frame is ready to read
			}
			return mboxInboxEmpty
		case mboxInboxW0:
			return uint64(m.inW0)
		case mboxInboxW1:
			m.inReady = false // frame consumed once the high word is read
			m.InboxTaken++
			if m.InboxTaken <= 40 || m.InboxTaken%100 == 0 {
				m.log("sep: INBOX consumed #%d w0=%#x w1=%#x pc=%#x", m.InboxTaken, m.inW0, m.inW1, m.U.PC())
			}
			return uint64(m.inW1)
		case mboxCauseReg: // AIC-v2 IACK: read-to-ack (dispatcher reads once per IRQ)
			c := m.causeReg
			m.causeReg = 0
			return c
		case mboxTimerLo:
			return m.timerCounter & 0xffffffff
		case mboxTimerHi:
			return m.timerCounter >> 32
		default:
			return m.mboxRegs[addr-mboxBase]
		}
	}
	if addr >= sepCryptoBase && addr < sepCryptoBase+sepCryptoSize {
		// Faithful SEP PMGR (resource table PMGR/BASE @0x20d200000): this aperture is a
		// power/clock-domain power-state (PS) register file, driven by SEPOS's EPControl (the SEP
		// resource/power controller). Each PS register holds the software-written TARGET power-state
		// in bits[3:0]; the hardware powers the domain up/down and reflects the ACTUAL power-state
		// into bits[7:4]. EPControl's set-power-state (FUN_00005e6c) writes a target then spins
		// reading the SAME register until bits[7:4]==target (confirmed live: it writes PS=0xf to
		// off 0x14 and polls 0x20d200014). With no modeled clock latency the domain settles at once,
		// so the actual field tracks the target — exactly what real PMGR returns once the transition
		// completes. (This subsumes the earlier offset-0x4 "done==4" ack, which was this same
		// write-target-then-poll-actual pattern with target 4.) Returning the raw written value, as
		// before, left bits[7:4]=0 forever and busy-spun EPControl, blocking the mailbox/keystore.
		off := addr - sepCryptoBase
		v := m.cryptoRegs[off]
		return (v &^ 0xf0) | ((v & 0x0f) << 4)
	}
	if addr >= sepAesBase && addr < sepAesBase+sepAesSize {
		// SEP AES engine (RE: AESS FUN_00014d80). Faithful transport: status gate reg[8] reads 0
		// (non-zero would send AESS to its error path); command/status reg[0x14] reads with the
		// 0x20000 BUSY bit CLEAR so the driver's poll completes (no modeled latency -> ready at
		// once, like the PMGR/crypto done-state). The data port (reg[0]/reg[4]) yields a
		// non-degenerate result so AESS's IPC reply to skg is not a degenerate/zero key; a zero
		// result is what blocks skg's init. Functional stand-in, per the aperture comment above.
		switch addr - sepAesBase {
		case 0x08: // status gate: must read 0 (non-zero => AESS bails to its error path 0x14e88)
			return 0
		case 0x14:
			// command/status. AESS's per-chunk op (FUN_000150f8) polls (status & 0x2280000):
			//   == 0x80000 => an output byte is ready to read at reg[0x04];
			//   other nonzero bit => the transfer is done;
			//   == 0 => BUSY, so it re-polls until a cycle-counter deadline and then aborts.
			// Returning 0 (as the first cut did) is "busy forever" => timeout => AESS abort. A
			// zero-latency engine always has the next output byte ready, so report 0x80000 and let
			// AESS's own byte counter (sl) terminate the drain loop. (Same no-latency done-state
			// modeling as the PMGR/sepCrypto apertures.)
			return 0x80000
		case 0x04:
			// Offset 4 is dual-use: the drain path reads it as a data-out byte (bits[7:0]; bit8 is an
			// error flag AESS checks at 0x15234, kept clear), while AESS-0x20001's crypto-capability
			// validator reads bit1 as a BUSY/not-ready status (0xce74 @0xceaa routes on it, 0xd37c polls
			// it for clear). A zero-latency engine is never busy, so bit1 must read CLEAR deterministically
			// (same no-latency done-state as reg[0x14]); the other data bits stay non-degenerate for skg's
			// key. Without this, bit1 is random and the capability validation fails on a random code -> AESS
			// panics -> SEP halt.
			if m.fixRNG {
				return 0xa5
			}
			b := m.drbgRead(1)
			// Offset 4 is dual-role. While an AES op is active (command written to reg[0x14]) it is the
			// data-out byte (skg's key / AESS's drain) — full non-degenerate byte (bit8 clear). While the
			// engine is idle it reads as the status register whose BUSY bit1 must be clear (zero-latency
			// "done") for AESS-0x20001's crypto-capability validation. This is PC-independent
			// so it holds in default boots too (AESS's validation never writes the reg[0x14] start).
			if m.aesOpActive {
				return uint64(b[0])
			}
			return uint64(b[0]) &^ 0x02
		default: // reg[0] data-in/command port and other offsets: reads 0
			return 0
		}
	}
	if addr >= xprtBase && addr < xprtBase+xprtSize {
		if m.probeHit != nil && m.probeHit[addr] < 4 { // DIAGNOSTIC: which XPRT offset serves skg's XPRT[0x438b]?
			m.probeHit[addr]++
			m.log("sep: XPRT-MMIO +%#x pc=%#x", addr-xprtBase, m.U.PC())
		}
		switch addr - xprtBase {
		case xprtFuse + 0x00: // CFG_FUSE0 (clean-room per Inferno s8000 pmgr_unk_reg_read @0x102BC000):
			// prod(1) | secure_mode(1)<<1 | security_domain(1)<<2 | board_id(0)<<4 | security_epoch(1)<<9
			// = 0x207. The old 0x3 set only prod+secure and left security_domain/epoch = 0, so the
			// config/fuse service computed skg's XPRT[0x438b] as "not provisioned" (0) -> panic.c:339.
			return 0x207
		case xprtFuse + 0x104: // "is fresh boot" bits 24,25 (Inferno 0x102BC104)
			return (1 << 24) | (1 << 25)
		case xprtFuse + 0x200: // CFG_FUSE0_RAW (Inferno 0x102BC200): raw_prod(1) | raw_secure(1)<<1 = 0x3 (was 0x0)
			return 0x3
		case xprtPmsc + 0x00: // PMSC present/status
			return 0x1
		case xprtPmsc + 0x30: // PMSC id/health: non-zero, stable, NOT -1 (0 here is the busy-poll hang)
			return 0x1
		case xprtMisc + 0x00: // MISC (Inferno 0x102E8000 returns 0x4)
			return 0x4
		default:
			return 0x0 // every other aperture offset: 0 (never 0xffffffff)
		}
	}
	if (addr >= keyBaseBase && addr < keyBaseBase+keyBaseSize) ||
		(addr >= keyFkeyBase && addr < keyFkeyBase+keyFkeySize) ||
		(addr >= keyFcfgBase && addr < keyFcfgBase+keyFcfgSize) {
		// KEY-block apertures (clean-room per Inferno's sep.c). DIAGNOSTIC: KEY_FCFG[0x18]=0x5 did NOT change
		// skg's KEY[0x44c4] (still 0), so trace which KEY register the service actually reads.
		var name string
		var off uint64
		switch {
		case addr >= keyFcfgBase:
			name, off = "FCFG", addr-keyFcfgBase
		case addr >= keyFkeyBase:
			name, off = "FKEY", addr-keyFkeyBase
		default:
			name, off = "BASE", addr-keyBaseBase
		}
		var ret uint64
		if name == "FCFG" { // faithful values from Inferno's key_fcfg_reg_read
			switch off {
			case 0x18:
				ret = 0x5
			case 0x20, 0x24:
				ret = 0x4
			}
		}
		if m.probeHit != nil && m.probeHit[addr] < 4 {
			m.probeHit[addr]++
			m.log("sep: KEY-MMIO %s+%#x -> %#x pc=%#x", name, off, ret, m.U.PC())
		}
		return ret
	}
	if addr >= trngBase && addr < trngBase+trngSize {
		switch addr - trngBase {
		case 0x10: // status: bit0 = data ready, bit1 = reseed-needed (keep ready, no reseed)
			return 1
		case 0x14: // config/FIFO-depth: bits[20:31] must be nonzero or the driver panics trng.c:105
			return 0x00100000
		case 0x74: // revision/config (cold main reads >>4 into a flag)
			return 0x20
		case 0x00, 0x04, 0x08, 0x0c: // data FIFO: fresh random each read
			if m.fixRNG {
				return 0
			}
			return binary.LittleEndian.Uint64(m.drbgRead(8))
		}
	}
	return 0
}

// drbgRead returns n deterministic bytes from the CTR-DRBG-AES256 keystream (faithful stand-in for the
// SEP TRNG, which sep.h models as drbg_ctr_aes256). Deterministic across boots so SEP crypto/entropy
// paths are reproducible; falls back to the host CSPRNG only if the DRBG failed to initialize.
func (m *Machine) drbgRead(n int) []byte {
	b := make([]byte, n)
	if m.drbg != nil {
		m.drbg.XORKeyStream(b, b)
	} else {
		_, _ = crand.Read(b)
	}
	return b
}

func (m *Machine) mmioWrite(addr uint64, size int, val uint64) {
	if addr >= mboxBase && addr < mboxBase+mboxSize {
		off := addr - mboxBase
		m.mboxRegs[off] = val
		m.log("sep: MBOX-W off=0x%x val=0x%x sz=%d pc=0x%x", off, val, size, m.U.PC())
		switch off {
		case mboxTimerDdl: // relative deadline in ticks from "now"
			m.timerDeadline = m.timerCounter + (val & 0xffffffff)
		case mboxTimerCtl:
			m.timerArmed = val&1 != 0
		case mboxTimerAckA, mboxDoorbellA: // timer-tick / power ack: clear the owed timer IRQ
			m.timerIrqPend = false
		case mboxIrqEnA, mboxIrqEnC:
			if val != 0 {
				m.irqEnabled = true
			}
		}
		if off == mboxOutboxHi && m.OnOutbox != nil {
			// SEP->AP frame complete: w0 = previously-written low word, w1 = this high word.
			m.OnOutbox(uint32(m.mboxRegs[mboxOutboxLo]), uint32(val))
		}
		if (off == mboxDoorbellA || off == mboxDoorbellB) && val == 2 {
			if m.OnDoorbell != nil {
				m.OnDoorbell(m, off, val)
			}
		}
		return
	}
	if addr >= sepCryptoBase && addr < sepCryptoBase+sepCryptoSize {
		m.cryptoRegs[addr-sepCryptoBase] = val
		return
	}
	if addr >= sepAesBase && addr < sepAesBase+sepAesSize {
		// Track AES engine op-state from the command register (reg[0x14]): the start command
		// (0xa200000) sets bit27 (0x8000000); finalize (0x2200000) clears it. While an op is active the
		// data-out port (reg[0x04]) yields crypto bytes (skg's key); while idle it reads as a status
		// register whose BUSY bit1 must be clear (AESS-0x20001's capability validation). See mmioRead.
		if addr-sepAesBase == 0x14 {
			m.aesOpActive = val&0x8000000 != 0
		}
		return
	}
	// TRNG + other MMIO writes: accept and ignore.
}

// memInvalid handles faults on unmapped data accesses by lazy-mapping a zero page and retrying.
// A bad instruction fetch is fatal (we jumped somewhere invalid) and stops the run.
func (m *Machine) memInvalid(typ int, addr uint64, size int, val int64) bool {
	if typ == MemFetchUnmap || typ == MemFetchProt {
		m.log("sep: FETCH-FAULT @0x%08x pc=0x%x — invalid code fetch; STOP", addr, m.U.PC())
		return false
	}
	page := addr &^ 0xfff
	if err := m.U.MapRWX(page, 0x1000); err != nil {
		m.log("sep: lazy-map 0x%x failed: %v — stopping", page, err)
		return false
	}
	if m.lazyPages == nil {
		m.lazyPages = map[uint64]int{}
	}
	if m.lazyPages[page]++; m.lazyPages[page] == 1 {
		m.log("sep: LAZY-MAP unmodeled region 0x%x (access @0x%x sz=%d pc=0x%x) -> zero page", page, addr, size, m.U.PC())
	}
	return true // handled; retry the access against the now-mapped zero page
}

// vectorException delivers a CPU exception to the guest's own ARMv7 handlers exactly as the
// hardware would: SPSR_<mode>=CPSR, LR_<mode>=return addr, switch mode (mask IRQ), jump to
// VBAR+offset. Required to run a real OS (SVC syscalls, IRQ, aborts).
func (m *Machine) vectorException(intno uint32) {
	pc := uint64(m.U.PC())
	cpsr := uint64(m.U.Reg("cpsr"))
	// Capture SEP userspace CPU aborts (UNDEF/PREFETCH/DATA) with the exact faulting PC mapped to
	// its app. This fires the instant a thread faults — before the L4 kernel builds the 0x7d0 fault
	// IPC to the root task — so it pins which app faulted and where, with no app-detection race.
	if m.logf != nil && pc < 0x80000000 && (intno == 1 || intno == 3 || intno == 4) {
		if m.faultN++; m.faultN <= 16 {
			tag := ""
			for f, base := range m.appBases {
				if pc >= base && pc < base+0x100000 {
					tag = fmt.Sprintf(" macho@%#x+%#x", f, pc-base)
					break
				}
			}
			if tag == "" && m.rtBase != 0 && pc >= m.rtBase && pc < m.rtBase+0x100000 {
				tag = fmt.Sprintf(" RT+%#x", pc-m.rtBase)
			}
			kind := map[uint32]string{1: "UNDEF", 3: "PREFETCH_ABORT", 4: "DATA_ABORT"}[intno]
			m.log("sep: SEPFAULT #%d %s pc=%#x%s r0=%#x r1=%#x r2=%#x r4=%#x lr=%#x sp=%#x", m.faultN, kind, pc, tag,
				m.U.Reg("r0"), m.U.Reg("r1"), m.U.Reg("r2"), m.U.Reg("r4"), m.U.Reg("lr"), m.U.Reg("sp"))
		}
	}
	var offset, mode, lr uint64
	switch intno {
	case 1: // UNDEF
		offset, mode, lr = 0x04, 0x1b, pc+4
	case 2: // SVC (pc already points past the svc)
		offset, mode, lr = 0x08, 0x13, pc
	case 3: // PREFETCH_ABORT
		offset, mode, lr = 0x0c, 0x17, pc+4
	case 4: // DATA_ABORT
		offset, mode, lr = 0x10, 0x17, pc+8
	case 5: // IRQ
		offset, mode, lr = 0x18, 0x12, pc+4
	case 6: // FIQ
		offset, mode, lr = 0x1c, 0x11, pc+4
	default:
		m.log("sep: EXC intno=%d pc=0x%x — unhandled, STOP", intno, pc)
		m.U.Stop()
		return
	}
	newCPSR := (cpsr &^ 0x3f) | mode | (1 << 7) // set mode, I=1 (mask IRQ), T=0 (ARM state)
	m.U.SetCPSR(newCPSR)
	m.U.SetLR(lr)
	m.U.SetSPSR(cpsr)
	m.U.SetPC(uint64(vbar) + offset)
}

// dumpIrqTable dumps the L4 IRQ dispatcher's num->notification-index table (0x800107ac, 0x60 u32);
// nums with a value != -1 are registered HW lines. The AKF inbox line is among them, turning the
// 96-way inbox-IRQ guess into a short candidate list.
func (m *Machine) dumpIrqTable() bool {
	// 0x800107ac is KERNEL data: MemRead(0x800107ac) would hit the read-only firmware alias (static
	// zeros). Translate via TTBR1 (the kernel/global map, valid even while userspace runs) to the
	// runtime physical, then read. The 0x60 u32 entries are within one page, so one translate.
	pa, ok := m.Translate(0x800107ac)
	if !ok {
		return false
	}
	b, err := m.U.MemRead(pa, 0x70*4) // through num 0x6f (covers type4 IPI 0x60-0x63 + type7 0x65)
	if err != nil {
		return false
	}
	var reg []string
	nonzero := false
	for i := 0; i < 0x70; i++ {
		v := binary.LittleEndian.Uint32(b[i*4:])
		if v != 0xffffffff {
			reg = append(reg, fmt.Sprintf("num%#x->idx%#x", i, v))
		}
		if v != 0 && v != 0xffffffff {
			nonzero = true
		}
	}
	if !nonzero && len(reg) == 0 {
		return false
	}
	if len(m.inboxCands) == 0 {
		for i := 0; i < 0x70; i++ {
			if binary.LittleEndian.Uint32(b[i*4:]) != 0xffffffff {
				m.inboxCands = append(m.inboxCands, uint64(i))
			}
		}
	}
	m.log("sep: IRQTBL @pa=%#x nums: %v", pa, reg)
	// notification table 0x80010c10: 8-byte entries {obj-ptr-low32, signal-bits}. Dump idx 0..8.
	if npa, ok := m.Translate(0x80010c10); ok {
		if nb, err := m.U.MemRead(npa, 0x10*8); err == nil {
			var nt []string
			for i := 0; i < 0x10; i++ {
				obj := binary.LittleEndian.Uint64(nb[i*8:])
				if obj != 0 {
					nt = append(nt, fmt.Sprintf("idx%#x={obj=%#x}", i, obj))
				}
			}
			m.log("sep: IRQTBL notif-table @pa=%#x: %v", npa, nt)
		}
	}
	return true
}

// MaybeHookSks is the per-slice userspace PC localizer. The broker calls it once per
// run slice with the slice-boundary PC whenever that PC is in userspace (<0x80000000); kernel
// boundaries bump KernHits instead. A tight userspace spin lands every slice boundary inside the
// loop, so the histogram concentrates on the spin backbone: the hottest page is the spinning
// EPControl function, the hottest PCs are its loop body, and the stack walk recovers the intra-
// module call chain. We dump 16 bytes at the hot PC so the exact EPControl offset can be matched
// against /tmp/epctl.macho offline (the module is ~48KB, so the whole call chain sits within a
// 64KB window of the hot PC). The name is retained because broker.go calls it; the old sks
// base-detection (page 0x15xxx heuristic) is gone — it was the wrong-binary assumption (66q).
func (m *Machine) MaybeHookSks(pc uint64) {
	if m.logf == nil || pc < 0x1000 {
		return
	}
	if m.uPage == nil {
		m.uPage = map[uint64]uint64{}
		m.uPC = map[uint64]uint64{}
	}
	m.uSamp++
	m.uPage[pc&^0xfff]++
	m.uPC[pc&^1]++
	m.tryDetectRT(pc)
	m.detectApp(pc)
	// AESS (0xac000) userspace PC at slice boundaries: thread 0x20001 never reaches its Recv loop;
	// if it SPINS post-init, its hang PC shows here repeatedly (tid identifies the thread).
	if ab := m.appBases[0xac000]; ab != 0 && (pc&^1) >= ab && (pc&^1) < ab+0x100000 && m.ddeNF < 40 {
		m.ddeNF++
		tp, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
		aid, _ := m.readUserWord(uint64(tp) + 0x15c)
		m.log("sep: AESSPC #%d tid=%#x pc=AESS+%#x", m.ddeNF, aid, (pc&^1)-ab)
	}
	// Capture the EPControl PS-poll register access: the hot load is FUN_00005808 +0x816
	// (LDR r0,[r1,r0] with r1=aperture base, r0=masked offset). Translating r1+r0 to SEP-phys
	// names which resource aperture (PMGR/BASE 0x20d200000? XPRT 0x2102xxxxx?) EPControl polls,
	// and the value we return shows why the status field never reaches the commanded PS. 66r.
	if pc&0xfff == 0x816 {
		m.pollSeen++
		if m.pollSeen <= 24 || m.pollSeen%1000 == 0 {
			r0 := uint64(m.U.Reg("r0"))
			r1 := uint64(m.U.Reg("r1"))
			va := r1 + r0
			pas, val := "unmapped", uint64(0)
			if pa, ok := m.Translate(va); ok {
				pas = fmt.Sprintf("%#x", pa)
				if b, err := m.U.MemRead(pa, 4); err == nil {
					val = uint64(binary.LittleEndian.Uint32(b))
				}
			}
			m.log("sep: POLLRD #%d va=%#x (r1=%#x + r0=%#x) pa=%s val=%#x [7:4]=%#x", m.pollSeen, va, r1, r0, pas, val, (val&0xff)>>4)
		}
	}
	if !(m.uSamp == 50 || m.uSamp == 200 || m.uSamp == 1000 || m.uSamp%2000 == 0) {
		return
	}
	type kv struct{ k, v uint64 }
	var pages, pcs []kv
	for k, v := range m.uPage {
		pages = append(pages, kv{k, v})
	}
	for k, v := range m.uPC {
		pcs = append(pcs, kv{k, v})
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].v > pages[j].v })
	sort.Slice(pcs, func(i, j int) bool { return pcs[i].v > pcs[j].v })
	var pb, cb strings.Builder
	for i := 0; i < len(pages) && i < 5; i++ {
		fmt.Fprintf(&pb, " %#x=%d", pages[i].k, pages[i].v)
	}
	for i := 0; i < len(pcs) && i < 6; i++ {
		fmt.Fprintf(&cb, " %#x=%d", pcs[i].k, pcs[i].v)
	}
	m.log("sep: UHIST samp=%d kern=%d pages:%s pcs:%s", m.uSamp, m.KernHits, pb.String(), cb.String())
	if len(pcs) == 0 {
		return
	}
	hot := pcs[0].k
	if pa, ok := m.Translate(hot); ok {
		if b, err := m.U.MemRead(pa, 16); err == nil {
			m.log("sep: UHIST hot=%#x pa=%#x bytes=% x", hot, pa, b)
		}
	}
	// Shallow stack walk: userspace return addresses within +-0x20000 of the hot PC (intra-module
	// call chain for a ~48KB module). Thumb returns have bit0 set.
	sp := uint64(m.U.Reg("sp"))
	var ret []string
	for off := uint64(0); off < 0x140 && len(ret) < 12; off += 4 {
		w, ok := m.readUserWord(sp + off)
		if !ok {
			continue
		}
		wv := uint64(w)
		if wv&1 == 1 && wv > hot-0x20000 && wv < hot+0x20000 {
			ret = append(ret, fmt.Sprintf("%#x", wv&^1))
		}
	}
	m.log("sep: UHIST stack sp=%#x hotbase~%#x rets=[%s]", sp, hot&^0xffff, strings.Join(ret, " "))
}

// tryDetectRT detects the root-task load base by byte-matching a userspace VA against the root-task
// Mach-O in the image (file 0x23a000, __TEXT vmaddr 0x8000) and, once found, installs read-only
// hooks on its app-bringup SEPOS_CAP_GRANT_SEGMENT loop (module-VA 0xb5c0), the init function
// (0xaa1c), and the abort/panic function (0xe968). Called from the per-slice sampler AND the SVC
// handler (the latter fires on the root task's early page-map syscalls, well before app bringup, so
// the grant-loop hook is in place before the loop runs).
func (m *Machine) tryDetectRT(uva uint64) {
	if m.rtHooked || m.img == nil || len(m.img) < 0x23e000 || uva < 0x1000 {
		return
	}
	uva &^= 1
	pa, ok := m.Translate(uva)
	if !ok {
		return
	}
	b, err := m.U.MemRead(pa, 16)
	if err != nil {
		return
	}
	const rtFileLo, rtFileHi = 0x23a000, 0x23e000
	hay := m.img[rtFileLo:rtFileHi]
	first, cnt := -1, 0
	for i := 0; i+16 <= len(hay); i++ {
		if string(hay[i:i+16]) == string(b) {
			if cnt == 0 {
				first = i
			}
			if cnt++; cnt > 1 {
				break
			}
		}
	}
	if cnt != 1 { // require a unique match for a reliable base
		return
	}
	moduleVA := uint64(0x8000 + first) // __TEXT vmaddr 0x8000, fileoff 0
	m.rtBase = uva - moduleVA          // runtime(module-VA V) = rtBase + V
	for _, off := range []uint64{0xb5c0, 0xaa1c, 0xa304, 0xe6e4, 0xe854, 0xd536, 0xe55a} {
		_ = m.U.HookCode(m.rtBase+off, m.rtBase+off+3)
	}
	_ = m.U.FlushTB() // the resolver (0xe540/0xe55a) runs early+often, so flush so the hook fires
	m.rtHooked = true
	m.log("sep: RT base detected=%#x (uva=%#x moduleVA=%#x); hooks grant@%#x halt@%#x dispatch@%#x", m.rtBase, uva, moduleVA, m.rtBase+0xb5c0, m.rtBase+0xa304, m.rtBase+0xe6e4)
}

// sepAppMachos lists the concatenated SEP-app Mach-O file offsets in the image and their __TEXT
// vmaddr (apps below 0xf5000 load __TEXT at 0x8000; the larger components at 0x0).
var sepAppMachos = []struct {
	file  int
	vmadr uint64
}{
	{0xa0000, 0x8000}, {0xac000, 0x8000}, {0xb4000, 0x8000}, {0xbb000, 0x8000},
	{0xd0000, 0x8000}, {0xd9000, 0x8000}, {0xe2000, 0x8000}, {0xe8000, 0x8000},
	{0xf5000, 0x0}, {0x10d000, 0x0}, {0x116000, 0x0}, {0x194000, 0x0}, {0x20d000, 0x0},
}

// detectApp byte-matches a sampled userspace PC against each SEP-app Mach-O to recover that app's
// runtime load base, logging each app once. This lets crash backtrace PCs (e.g. skg's) be mapped
// to a specific app + code offset. Budgeted so the scan does not perturb boot timing.
func (m *Machine) detectApp(pc uint64) {
	if m.logf == nil || m.img == nil || m.appScan > 4000 || pc < 0x1000 || pc >= 0x80000000 {
		return
	}
	if m.appBases == nil {
		m.appBases = map[int]uint64{}
	}
	// skip PCs already inside a detected app's span (focus the budget on NEW code ranges like skg)
	for _, base := range m.appBases {
		if (pc&^1) >= base && (pc&^1) < base+0x100000 {
			return
		}
	}
	if m.rtBase != 0 && (pc&^1) >= m.rtBase && (pc&^1) < m.rtBase+0x100000 {
		return
	}
	pa, ok := m.Translate(pc &^ 1)
	if !ok {
		return
	}
	b, err := m.U.MemRead(pa, 16)
	if err != nil {
		return
	}
	m.appScan++
	for i, mo := range sepAppMachos {
		if _, seen := m.appBases[mo.file]; seen {
			continue
		}
		end := len(m.img)
		if i+1 < len(sepAppMachos) {
			end = sepAppMachos[i+1].file
		}
		if end > len(m.img) {
			end = len(m.img)
		}
		hay := m.img[mo.file:end]
		idx := bytes.Index(hay, b)
		if idx < 0 || bytes.Index(hay[idx+1:], b) >= 0 { // require unique within this Mach-O
			continue
		}
		moduleVA := mo.vmadr + uint64(idx)
		base := (pc &^ 1) - moduleVA
		m.appBases[mo.file] = base
		m.log("sep: APPBASE macho@file=%#x vmaddr=%#x base=%#x (pc=%#x off=%#x)", mo.file, mo.vmadr, base, pc, moduleVA)
		if mo.file == 0xd0000 && m.probeHit != nil {
			// skg's real assert path (via ABORT-SITE): 0x86c0 does a type-0x64 IPC request (0xccc8 svc#2)
			// to a service; a missing property -> panic. Hook post-Call 0xcd04 to log the IPC status r0
			// (!=0 => SEPD errored the request) + the request obj, and 0x86c0 entry for the property key.
			_ = m.U.HookCode(base+0xcd04, base+0xcd04+3)
			_ = m.U.HookCode(base+0x10980, base+0x10980+3) // skg panic fn — dump msg args (file:line/condition)
			// Trace the two panic-relevant property/register reads.
			// 0x86c0(obj=r0,key=r1,size=r2) is the read primitive; 0x1046a / 0x1050a are the post-read
			// sites where XPRT[0x438b] / KEY[0x44c4] land at [sp+0xc0]. Pins target handle + value.
			_ = m.U.HookCode(base+0x86c0, base+0x86c0+3)
			_ = m.U.HookCode(base+0x1046a, base+0x1046a+3)
			_ = m.U.HookCode(base+0x1050a, base+0x1050a+3)
			_ = m.U.FlushTB()
		}
		if mo.file == 0xac000 && m.probeHit != nil {
			// Diagnostic hooks for AESS's crypto-capability validation. Probe-only (these
			// require OnCode=onProbe, set under VMM_SEP_PROBE); default boots never install them.
			_ = m.U.HookCode(base+0xce74, base+0xce74+3)
			_ = m.U.HookCode(base+0xfa78, base+0xfa78+3)
			_ = m.U.HookCode(base+0xd37c, base+0xd37c+3) // the reg4-bit1 poll validator
			_ = m.U.HookCode(base+0xd204, base+0xd204+3) // the error-exit (-3) in the code handler
			_ = m.U.FlushTB()
		}
		return
	}
}

// readUserWord reads a 32-bit word at a (possibly user) VA by translating via the current page
// tables, best-effort (tries the Translate boundary; returns 0,false on miss).
func (m *Machine) readUserWord(va uint64) (uint32, bool) {
	pa, ok := m.Translate(va)
	if !ok {
		return 0, false
	}
	b, err := m.U.MemRead(pa, 4)
	if err != nil || len(b) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

// onProbe logs the first few hits of each probed L4 address with the current L4 thread id
// (TPIDRPRW, mrc p15,0,Rt,c13,c0,4) so we can see WHICH threads run and whether the mailbox
// enable FSM / drain thread ever execute. Enabled by VMM_SEP_PROBE.
func (m *Machine) onProbe(addr uint64, size uint32) {
	if m.probeHit == nil {
		return
	}
	if ab := m.appBases[0xd0000]; ab != 0 && (addr == ab+0xcd04 || addr == ab+0x10980) && m.grantHits < 50 {
		off := addr - ab
		if off == 0x10980 {
			m.grantHits++
			// skg panic fn 0x10980(r0..r3 = panic args: typically format/condition/file ptrs + line).
			// Read each arg as a possible string -> the panic NAMES the failing condition.
			rd := func(reg string) string {
				p := uint64(m.U.Reg(reg))
				if p < 0x1000 {
					return fmt.Sprintf("%#x", p)
				}
				var b []byte
				for i := uint64(0); i < 80; i++ {
					w, ok := m.readUserWord(p + i)
					if !ok {
						break
					}
					c := byte(w)
					if c == 0 {
						break
					}
					if c >= 0x20 && c < 0x7f {
						b = append(b, c)
					} else {
						b = append(b, '.')
					}
				}
				if len(b) == 0 {
					return fmt.Sprintf("%#x", p)
				}
				return fmt.Sprintf("%#x=%q", p, string(b))
			}
			lr := uint64(m.U.Reg("lr")) &^ 1
			m.log("sep: SKG-PANIC caller=skg+%#x r0=%s r1=%s r2=%s r3=%#x", lr-ab, rd("r0"), rd("r1"), rd("r2"), m.U.Reg("r3"))
		} else {
			// 0xcd04: just after svc#2 Call; r0 = IPC status (!=0 => the Call/request failed at SEPD).
			// Skip reqid==0 spam so the panic hook keeps budget.
			r4 := uint64(m.U.Reg("r4"))
			id, _ := m.readUserWord(r4 + 0xc)
			if id == 0 {
				return
			}
			m.grantHits++
			tgt, _ := m.readUserWord(r4 + 0x0)
			m.log("sep: SKG-CALL status=%#x target=%#x reqid=%#x", m.U.Reg("r0"), tgt, id)
		}
		return
	}
	// skg property/register-read trace. Separate from the
	// grantHits-budgeted block above so it never starves the panic hook.
	if ab := m.appBases[0xd0000]; ab != 0 {
		switch addr - ab {
		case 0x86c0: // read primitive entry: obj handle (which service/aperture) + key + size
			if m.probeHit[addr]++; m.probeHit[addr] <= 40 {
				m.log("sep: SKG-READ 0x86c0 obj=%#x key=%#x size=%#x", m.U.Reg("r0"), m.U.Reg("r1"), m.U.Reg("r2"))
			}
			return
		case 0x1046a: // after XPRT[0x438b] read: value latched to r5 from [sp+0xc0]
			sp := uint64(m.U.Reg("sp"))
			v, _ := m.readUserWord(sp + 0xc0)
			m.log("sep: SKG-READ XPRT[0x438b] value=%#x status=%#x", v, m.U.Reg("r0"))
			return
		case 0x1050a: // after KEY[0x44c4] read: value at [sp+0xc0]
			sp := uint64(m.U.Reg("sp"))
			v, _ := m.readUserWord(sp + 0xc0)
			m.log("sep: SKG-READ KEY[0x44c4] value=%#x status=%#x", v, m.U.Reg("r0"))
			return
		}
	}
	if ab := m.appBases[0xac000]; ab != 0 && addr == ab+0xce74 && m.p7d0 < 40 {
		// AESS crypto-capability validator 0xce74(obj=r0, result=r1, &code=r2). Log the code + the
		// object's capability/config fields so we see what code 1's check needs vs what my emulation has.
		m.p7d0++
		r0 := uint64(m.U.Reg("r0"))
		r2 := uint64(m.U.Reg("r2"))
		code, _ := m.readUserWord(r2)
		cap958, _ := m.readUserWord(r0 + 0x958)
		f95c, _ := m.readUserWord(r0 + 0x95c)
		arr, _ := m.readUserWord(r0 + 0xc)
		phys, pok := m.Translate(uint64(arr))
		m.log("sep: AESCE74 obj=%#x code=%#x cap958=%#x f95c=%#x arr=%#x arr_phys=%#x(%v)", r0, code, cap958, f95c, arr, phys, pok)
		return
	}
	if ab := m.appBases[0xac000]; ab != 0 && addr == ab+0xfa78 && m.faultN < 8 {
		// AESS panic/abort reporter 0xfa78(msg=r0). Read the assert message string (names the condition)
		// + caller lr (which check failed). This is the Rosetta stone for the crypto-init failure.
		m.faultN++
		r0 := uint64(m.U.Reg("r0"))
		lr := uint64(m.U.Reg("lr")) &^ 1
		var msg []byte
		for i := uint64(0); i < 96; i++ {
			b, ok := m.readUserWord(r0 + i)
			if !ok {
				break
			}
			c := byte(b)
			if c == 0 {
				break
			}
			if c >= 0x20 && c < 0x7f {
				msg = append(msg, c)
			} else {
				msg = append(msg, '.')
			}
			_ = i
		}
		m.log("sep: AESPANIC lr=AESS+%#x msgptr=%#x msg=%q", lr-ab, r0, string(msg))
		return
	}
	if ab := m.appBases[0xac000]; ab != 0 && addr == ab+0xd37c && m.ddeNF < 30 {
		m.ddeNF++
		r0 := uint64(m.U.Reg("r0"))
		arr, _ := m.readUserWord(r0 + 0xc)
		reg4, _ := m.readUserWord(uint64(arr) + 4)
		m.log("sep: AESD37C obj=%#x arr=%#x reg4=%#x bit1=%d", r0, arr, reg4, (reg4>>1)&1)
		return
	}
	if ab := m.appBases[0xac000]; ab != 0 && addr == ab+0xd204 && m.grantHits < 30 {
		m.grantHits++
		m.log("sep: AESD204 err-exit(-3) reached; lr=AESS+%#x", (uint64(m.U.Reg("lr"))&^1)-ab)
		return
	}
	if addr == 0x8000845c { // L4 IPC deliver: FUN(r0=caller thread, r1=target/receiver thread, r2=msginfo).
		// For AESS (tag 0x2000x) callers, log the RECEIVER — the server that must reply to AESS's Call
		// (esp. thread 0x20001's unanswered one). Names the next hop in the stuck reply-chain.
		r0 := uint64(m.U.Reg("r0"))
		r1 := uint64(m.U.Reg("r1"))
		caller, _ := m.readUserWord(r0 + 0x15c)
		recv, _ := m.readUserWord(r1 + 0x15c)
		// Fire for AESS callers OR any delivery whose RECEIVER is the stuck thread 0x20001
		// (a reply or bringup reaching 0x20001 would unblock it — does one ever arrive?).
		if ((caller&^0xffff) == 0x20000 || recv == 0x20001) && m.delivN < 90 {
			m.delivN++
			rstate, _ := m.readUserWord(r1 + 0x16c)
			m.log("sep: IPC-DELIV #%d caller=%#x receiver=%#x recvstate=%#x msginfo=%#x", m.delivN, caller, recv, rstate, m.U.Reg("r2"))
		}
		// GENERIC abort-site localizer: any thread whose message carries the 0x7d0 panic payload is
		// asserting. Walk its user stack for return addresses in ANY app's range -> the assert call
		// chain, pinpointing any app's panic site (skg now, future apps later) in ONE boot.
		if v, _ := m.readUserWord(r0 + 0x12c); uint32(v) == 0x7d0 && m.abortSiteN < 12 {
			m.abortSiteN++
			anchor, _ := m.readUserWord(r0 + 0x140)
			var chain []string
			for off := uint64(0); off <= 0x140; off += 4 {
				sv, ok := m.readUserWord(uint64(anchor) + off)
				if !ok || sv&1 != 1 {
					continue
				}
				for f, b := range m.appBases {
					if uint64(sv) >= b && uint64(sv) < b+0x40000 {
						chain = append(chain, fmt.Sprintf("macho%#x+%#x", f, uint64(sv)-b))
						break
					}
				}
			}
			m.log("sep: ABORT-SITE caller=%#x anchor=%#x chain=[%s]", caller, anchor, strings.Join(chain, " "))
		}
		return
	}
	if addr == 0x80006724 { // L4 Send/Call "no matching receiver" path: -> error 0x11, or block if the
		// message-info (r6) has bit 0x8000. Logs the calling thread + the endpoint object + its
		// receiver field — names the server AESS is stuck calling, and whether it errors vs blocks.
		if m.faulthN < 300 {
			m.faulthN++
			r4 := uint64(m.U.Reg("r4"))
			r5 := uint64(m.U.Reg("r5"))
			r6 := uint64(m.U.Reg("r6"))
			tid, _ := m.readUserWord(r4 + 0x15c) // caller app-tagged id
			rcv, _ := m.readUserWord(r5 + 0x16c) // target thread receive-state
			srv, _ := m.readUserWord(r5 + 0x15c) // target (server) thread app-tagged id
			m.log("sep: IPC-NORCV #%d caller=%#x server=%#x targ=%#x recv=%#x msginfo=%#x block=%v", m.faulthN, tid, srv, r5, rcv, r6, r6&0x8000 != 0)
		}
		return
	}
	if addr == 0x8000505c { // L4 common exception-deliver (all CPU-exception handlers branch here with
		// r1=type, r2=subtype). If this fires, a CPU exception IS being delivered; its type names it.
		if m.ddeNF < 24 {
			m.ddeNF++
			ab := m.appBases[0xac000]
			tag := ""
			if lr := uint64(m.U.Reg("lr")) &^ 1; ab != 0 && lr >= ab && lr < ab+0x100000 {
				tag = fmt.Sprintf(" lr=AESS+%#x", lr-ab)
			}
			m.log("sep: EXC-DELIVER type=%#x sub=%#x r0=%#x%s", m.U.Reg("r1"), m.U.Reg("r2"), m.U.Reg("r0"), tag)
		}
		return
	}
	if addr == 0x8000513c { // L4 UNDEF-instruction handler (raises exception type 2 = the abort's fault
		// type). The faulting userspace PC is in the exception frame on the stack; flag AESS-range
		// values so we can disassemble the undefined instruction (likely an unsupported crypto-ext insn).
		if m.ddeNF++; m.ddeNF <= 12 {
			sp := uint64(m.U.Reg("sp"))
			ab := m.appBases[0xac000]
			var cands []string
			for i := uint64(0); i < 0x170; i += 4 {
				if v, ok := m.readUserWord(sp + i); ok && ab != 0 && uint64(v) >= ab && uint64(v) < ab+0x100000 {
					cands = append(cands, fmt.Sprintf("+%#x=AESS+%#x", i, uint64(v)-ab))
				}
			}
			m.log("sep: UNDEF#%d sp=%#x aessbase=%#x aessPCs=[%s]", m.ddeNF, sp, ab, strings.Join(cands, " "))
		}
		return
	}
	// AESS crash hooks (installed once AESS is detected): FUN_0x12c7c (software abort, r0=code) and
	// 0x17a74 (the report/panic builder whose backtrace the root task reported). Dump args + try to
	// read r0 as a message string, to pin exactly why AESS aborts in its AES-engine driver.
	if addr == 0x80002070 { // SVC entry: syscall num in r0 (L4), args r1..; log the sequence + thread
		m.svcN++
		m.tryDetectRT(uint64(m.U.Reg("lr"))) // userspace return addr — catches the root task early (page-map syscalls)
		m.detectApp(uint64(m.U.Reg("lr")))   // also catch apps (e.g. skg) from their syscall return addr
		// Trace AESS's syscalls at the kernel SVC entry — this fires BEFORE the kernel processes the
		// call, so it catches even the FINAL cap-faulting syscall that never returns to AESS's stub.
		// The last one before the abort names the invalid endpoint/capability AESS invoked (r1).
		if ab := m.appBases[0xac000]; ab != 0 && m.aessN < 220 {
			// AESS (0xac000) is the app SEPD retries + aborts. Trace ITS full syscall sequence with
			// the thread tag: the LAST action shows whether it blocked (Call didn't return) or is
			// (mis)serving (Recv). r0: 0=Send,1=Recv,2=Call,0xd=spawn. caller=lr (AESS+off).
			if lr := uint64(m.U.Reg("lr")) &^ 1; lr >= ab && lr < ab+0x100000 {
				m.aessN++
				tp, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
				aid, _ := m.readUserWord(uint64(tp) + 0x15c)
				m.log("sep: AESSTR #%d tid=%#x r0=%#x r1=%#x r2=%#x pc=AESS+%#x", m.aessN, aid, m.U.Reg("r0"), m.U.Reg("r1"), m.U.Reg("r2"), lr-ab)
			}
		}
		// skg (Mach-O 0xd0000) syscall ring: keep the LAST 40. skg is the NEW crashing app after the AESS
		// fix; its last syscalls before the abort name what it was doing.
		if ab := m.appBases[0xd0000]; ab != 0 {
			if lr := uint64(m.U.Reg("lr")) &^ 1; lr >= ab && lr < ab+0x100000 {
				tp, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
				tid, _ := m.readUserWord(uint64(tp) + 0x15c)
				m.skgRing = append(m.skgRing, [5]uint64{uint64(tid), uint64(m.U.Reg("r0")), uint64(m.U.Reg("r1")), uint64(m.U.Reg("r2")), lr - ab})
				if len(m.skgRing) > 40 {
					m.skgRing = m.skgRing[len(m.skgRing)-40:]
				}
			}
		}
		// Root-task (tid=0) syscall ring: keep the LAST 40 so the halt dump shows what thread 0 is stuck
		// on (it's at recvstate=-1 when 0x20001's #56 is delivered — a Call reply-wait on some app?).
		if m.rtBase != 0 {
			tp, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
			if aid, ok := m.readUserWord(uint64(tp) + 0x15c); ok && aid == 0 {
				m.rtRing = append(m.rtRing, [4]uint64{uint64(m.U.Reg("r0")), uint64(m.U.Reg("r1")), uint64(m.U.Reg("r2")), uint64(m.U.Reg("lr"))})
				if len(m.rtRing) > 40 {
					m.rtRing = m.rtRing[len(m.rtRing)-40:]
				}
			}
		}
		// SEP debug console: syscall r0=0x12 is debug putchar(char=r2); accumulate printable bytes and
		// flush on newline so we can read the SEP's own log — crucially any "SEPOS/panic.c:NNN" string
		// (the L4 prints it char-by-char via 0x80008a70 before the 0x80008bac halt-spin). 66r.
		if m.U.Reg("r0") == 0x12 {
			if m.sepConT == nil {
				m.sepConT = map[uint64][]byte{}
			}
			tid, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
			c := byte(m.U.Reg("r2"))
			// Thread-agnostic: capture the userspace call chain the moment ANY thread's console buffer
			// forms the panic string "SEPOS/pani" — we are mid-panic-print, so panic() has not returned
			// and the stack still holds the asserting function (the panicking thread id varies per boot).
			if c >= 0x20 && c < 0x7f {
				m.sepConT[tid] = append(m.sepConT[tid], c)
			}
			if m.pcapN < 2 && strings.Contains(string(m.sepConT[tid]), "EPOS/pan") {
				m.pcapN++
				lr := uint64(m.U.Reg("lr")) &^ 1
				// 16 bytes at the panic-print caller (lr) so we can byte-match it to the root-task
				// Mach-O in the SEP image offline and recover its load base + the caller's module offset.
				idb := "?"
				if pa, ok := m.Translate(lr); ok {
					if b, e := m.U.MemRead(pa, 16); e == nil {
						idb = fmt.Sprintf("% x", b)
					}
				}
				// Scan the userspace stack (around r7) for return addresses in the runtime code range
				// (derived from lr: the root task's own module + the shared runtime lib), and dump 16
				// bytes at each so the asserting function can be byte-matched to a SEP-image Mach-O.
				codeLo := lr &^ 0xfffff
				codeHi := codeLo + 0x300000 // cover a few adjacent modules
				base := uint64(m.U.Reg("r7")) &^ 0xff
				var rets []string
				seen := map[uint64]bool{}
				for i := uint64(0); i < 0x400 && len(rets) < 8; i += 4 {
					w, ok := m.readUserWord(base + i)
					if !ok {
						continue
					}
					v := uint64(w) &^ 1
					if v >= codeLo && v < codeHi && !seen[v] {
						seen[v] = true
						bs := ""
						if pa, ok := m.Translate(v &^ 1); ok {
							if b, e := m.U.MemRead(pa-((v)&1), 16); e == nil {
								bs = fmt.Sprintf("% x", b)
							}
						}
						rets = append(rets, fmt.Sprintf("%#x{%s}", v, bs))
					}
				}
				m.log("sep: RTPANIC cap#%d lr=%#x idbytes=[%s] r4=%#x r5=%#x r6=%#x r7=%#x r11=%#x codeLo=%#x",
					m.pcapN, lr, idb, m.U.Reg("r4"), m.U.Reg("r5"), m.U.Reg("r6"), m.U.Reg("r7"), m.U.Reg("r11"), codeLo)
				m.log("sep: RTPANIC cap#%d stackrets=[%s]", m.pcapN, strings.Join(rets, "  "))
			}
			if c == '\n' || c == '\r' || len(m.sepConT[tid]) >= 200 {
				if b := m.sepConT[tid]; len(b) > 0 {
					m.log("sep: CONSOLE[%#x]| %s", tid, string(b))
					m.sepConT[tid] = b[:0]
				}
			}
		}
		if m.svcN <= 30 || m.svcN%400 == 0 {
			tid, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
			m.log("sep: SVC #%d r7=%#x r0=%#x r1=%#x thread=%#x gate480=%#x taken=%d", m.svcN, m.U.Reg("r7"), m.U.Reg("r0"), m.U.Reg("r1"), tid, m.Gate480(), m.InboxTaken)
		}
		return
	}
	if m.rtHooked && addr == m.rtBase+0xa304 {
		// The root-task universal "print message (putchar) then halt (b .)" panic exit. r0 = the
		// message string; LR = the panic CALL SITE (module offset names WHICH assert fired). This
		// is the REAL panic, reached directly (the grant-abort report via 0xe968 was NOT run, so the
		// grant loop succeeded). Dump r0's string, LR, and a stack scan for the call chain.
		lr := uint64(m.U.Reg("lr")) &^ 1
		off := int64(lr) - int64(m.rtBase)
		dumpStr := func(v uint64) string {
			if v < 0x1000 {
				return ""
			}
			if pa, ok := m.Translate(v); ok {
				if bb, e := m.U.MemRead(pa, 48); e == nil {
					s := ""
					for _, c := range bb {
						if c == 0 {
							break
						}
						if c >= 0x20 && c < 0x7f {
							s += string(c)
						} else {
							s += "."
						}
					}
					return s
				}
			}
			return ""
		}
		m.log("sep: RTHALT panic@lr=%#x (module+%#x) msg=%q r1=%#x r2=%#x r3=%#x", lr, off, dumpStr(uint64(m.U.Reg("r0"))), m.U.Reg("r1"), m.U.Reg("r2"), m.U.Reg("r3"))
		// Reliable panic call stack via the THUMB frame-pointer (r7) chain: each frame does
		// `push {...,r7,lr}; add r7,sp,#X`, so [r7+4]=saved lr (caller), [r7]=prev r7. Translate
		// each saved-lr to a root-task module offset.
		fp := uint64(m.U.Reg("r7"))
		var chain []string
		for i := 0; i < 14 && fp > 0x1000 && fp < 0x80000000; i++ {
			slr, ok := m.readUserWord(fp + 4)
			pfp, ok2 := m.readUserWord(fp)
			if !ok || !ok2 {
				break
			}
			v := uint64(slr) &^ 1
			if v > m.rtBase && v < m.rtBase+0x10000 {
				chain = append(chain, fmt.Sprintf("+%#x", v-m.rtBase))
			} else if v > 0x1000 && v < 0x80000000 {
				chain = append(chain, fmt.Sprintf("%#x", v))
			}
			if uint64(pfp) <= fp {
				break
			}
			fp = uint64(pfp)
		}
		m.log("sep: RTHALT fpchain=[%s]", strings.Join(chain, " "))
		// Dump every thread's accumulated SEP debug console (not flushed per-newline) — the SEP's own
		// diagnostics may name WHY a thread is stuck (e.g. "timeout waiting for X"), in plain text.
		for tid, buf := range m.sepConT {
			if len(buf) == 0 {
				continue
			}
			s := make([]byte, 0, len(buf))
			for _, c := range buf {
				if c >= 0x20 && c < 0x7f {
					s = append(s, c)
				} else {
					s = append(s, '.')
				}
			}
			m.log("sep: RTHALT console[tid=%#x] %q", tid, string(s))
		}
		// Full thread-state snapshot at the deadlock: walk the kernel cap->thread table (0x80011f58)
		// and print each live thread's app-tag [+0x15c] + recv-state [+0x16c] (-2=in-Recv/available,
		// else blocked/busy). The set of NOT-in-Recv threads + their waits is the deadlock graph.
		for idx := uint64(0); idx < 0x60; idx++ {
			tp, ok := m.readUserWord(0x80011f58 + idx*4)
			if !ok || uint64(tp) < 0x80000000 {
				continue
			}
			tag, _ := m.readUserWord(uint64(tp) + 0x15c)
			rst, _ := m.readUserWord(uint64(tp) + 0x16c)
			m.log("sep: RTHALT thr idx=%#x struct=%#x tag=%#x recvstate=%#x", idx, tp, tag, rst)
		}
		// Root-task syscall ring: the last 40 syscalls thread 0 made before the halt. r0: 0=Send,1=Recv,
		// 2=Call,3=Call/reply,9=Recv-variant. Shows whether thread 0 ended stuck on a Call (reply-wait on
		// an app) rather than serving 0x20001's queued #56.
		for i, s := range m.rtRing {
			m.log("sep: RTHALT rt-sys[%d] r0=%#x r1=%#x r2=%#x lr=%#x", i, s[0], s[1], s[2], s[3])
		}
		for i, s := range m.skgRing {
			m.log("sep: RTHALT skg-sys[%d] tid=%#x r0=%#x r1=%#x r2=%#x pc=skg+%#x", i, s[0], s[1], s[2], s[3], s[4])
		}
		return
	}
	if m.rtHooked && addr == m.rtBase+0xd536 {
		// Inside the panic-report printer FUN_d450: r4 = the CRASHING APP's 4CC (from FUN_db0c; or
		// 0x2d2d2d2d "----" when unresolved), r0 = the companion 4CC. Names which SEP app panicked.
		fourcc := func(v uint32) string {
			b := []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
			for i := range b {
				if b[i] < 0x20 || b[i] >= 0x7f {
					b[i] = '.'
				}
			}
			return string(b)
		}
		r0 := m.U.Reg("r0")
		r4 := m.U.Reg("r4")
		m.log("sep: RTPANICAPP crashing-app 4CC: r4=%q(%#x) r0=%q(%#x)", fourcc(r4), r4, fourcc(r0), r0)
		return
	}
	if m.rtHooked && addr == m.rtBase+0xe854 {
		// The abort-wrapper (VA 0xe854): copies a context struct from r0 and bl 0xd450 (panic
		// formatter). LR = the asserting CALLER (module offset names the failing handler); r0 =
		// the panic-context struct. Dump both + the struct to pin WHY the root task aborts. 66t.
		m.abortHits++
		if m.abortHits <= 6 {
			lr := uint64(m.U.Reg("lr")) &^ 1
			r0 := uint64(m.U.Reg("r0"))
			var st []string
			for i := uint64(0); i < 0x28; i += 4 {
				if w, ok := m.readUserWord(r0 + i); ok {
					st = append(st, fmt.Sprintf("%#x", w))
				}
			}
			m.log("sep: RTABORTW #%d caller=+%#x r0=%#x struct=[%s]", m.abortHits, int64(lr)-int64(m.rtBase), r0, strings.Join(st, " "))
			// The struct is the crashing app's panic descriptor; its pointer fields name the app
			// (4CC / vers / UUID strings). Dereference them to identify WHICH app panicked. 66t.
			for _, off := range []uint64{0x14, 0x18, 0x1c, 0x20, 0x24} {
				pw, ok := m.readUserWord(r0 + off)
				if !ok || uint64(pw) < 0x1000 {
					continue
				}
				if pa, ok := m.Translate(uint64(pw)); ok {
					if b, e := m.U.MemRead(pa, 24); e == nil {
						asc := ""
						for _, c := range b {
							if c >= 0x20 && c < 0x7f {
								asc += string(c)
							} else {
								asc += "."
							}
						}
						m.log("sep:   RTABORTW *r0[%#x]=%#x -> % x  %q", off, pw, b, asc)
					}
				}
			}
		}
		return
	}
	if m.rtHooked && addr == m.rtBase+0xe55a {
		// Fault resolver 0xe540: just returned from FUN_dde8 (region lookup by tag). r0==0 means the
		// faulting thread has NO region with the requested tag -> unresolvable -> this is the fault
		// that aborts the app. Log the thread + requested tag + fault data to name what is missing.
		if uint64(m.U.Reg("r0")) == 0 {
			if m.ddeNF++; m.ddeNF <= 20 {
				r4 := uint64(m.U.Reg("r4"))
				thr, _ := m.readUserWord(r4 + 4)
				tag, _ := m.readUserWord(r4 + 0)
				fd, _ := m.readUserWord(r4 + 0x14)
				cc := []byte{byte(fd), byte(fd >> 8), byte(fd >> 16), byte(fd >> 24)}
				for i := range cc {
					if cc[i] < 0x20 || cc[i] >= 0x7f {
						cc[i] = '.'
					}
				}
				m.log("sep: RESOLVE-NOTFOUND thread=%#x tag=%#x faultdata=%#x(%q)", thr, tag, fd, string(cc))
			}
		}
		return
	}
	if m.rtHooked && addr == m.rtBase+0xe6e4 {
		// Root-task message dispatcher: about to `blx r1` the matched handler. r1=handler ptr,
		// r4=object, r2/r3=the message keys. The LAST dispatch logged before RTHALT is the handler
		// that panicked. module-offset of the handler names it for decompilation.
		m.dispN++
		r1 := uint64(m.U.Reg("r1")) &^ 1
		isAbort := (r1 - m.rtBase) == 0xe854 // the routed-to-abort message (handler == abort-wrapper)
		if m.dispN <= 600 || isAbort {
			tag := ""
			if isAbort {
				tag = " <== ROUTED-TO-ABORT"
			}
			m.log("sep: RTDISP #%d handler=+%#x r2=%#x r3=%#x r4=%#x%s", m.dispN, int64(r1)-int64(m.rtBase), m.U.Reg("r2"), m.U.Reg("r3"), m.U.Reg("r4"), tag)
			// For fault messages (class 2/3) and the abort, dump the message-object fields:
			// [+4]=faulting thread, [+0xc]=saved PC, [+0x10]=saved addr/arg, [+0x14]=fault address,
			// [+0x18]/[+0x1c]=retry counters — the ground truth of what AESS faulted on.
			if cls := m.U.Reg("r3"); cls == 2 || cls == 3 || isAbort {
				obj := uint64(m.U.Reg("r4"))
				var fl []string
				for _, off := range []uint64{0x0, 0x4, 0x8, 0xc, 0x10, 0x14, 0x18, 0x1c, 0x34} {
					if w, ok := m.readUserWord(obj + off); ok {
						fl = append(fl, fmt.Sprintf("+%#x=%#x", off, w))
					}
				}
				m.log("sep:   RTDISP obj=[%s]", strings.Join(fl, " "))
			}
		}
		return
	}
	if m.rtHooked && addr == m.rtBase+0xb5c0 {
		// Root-task app-bringup SEPOS_CAP_GRANT_SEGMENT loop entry. Dump the grant list it walks
		// (r0 = record array ptr, count = r8>>4, each record = 16 bytes {key,size,base_lo,base_hi}),
		// the grant window + block_base from the stack frame, and whether r0 is our boot-info block
		// (phys dramBase+biOff). This pins what the loop actually grants vs what we stage.
		if m.grantHits++; m.grantHits > 16 {
			return
		}
		r0 := uint64(m.U.Reg("r0"))
		r8 := uint64(m.U.Reg("r8"))
		sp := uint64(m.U.Reg("sp"))
		count := r8 >> 4
		pa, okp := m.Translate(r0)
		phys := uint64(0)
		if okp {
			phys = pa
		}
		m.log("sep: GRANTDUMP #%d r0=%#x(pa=%#x) r8=%#x count=%d sl=%#x sp=%#x biblock_pa=%#x",
			m.grantHits, r0, phys, r8, count, m.U.Reg("r10"), sp, uint64(dramBase)+biOff)
		// stack window + block base (offsets from the verified decompile: window [sp+0x2c..0x38], block [sp+0x50/54])
		var w []string
		for _, off := range []uint64{0x2c, 0x30, 0x34, 0x38, 0x44, 0x4c, 0x50, 0x54} {
			if v, ok := m.readUserWord(sp + off); ok {
				w = append(w, fmt.Sprintf("+%#x=%#x", off, v))
			}
		}
		m.log("sep: GRANTDUMP #%d stackwin=[%s]", m.grantHits, strings.Join(w, " "))
		// dump up to 24 records
		n := count
		if n > 24 {
			n = 24
		}
		for i := uint64(0); i < n; i++ {
			k0, ok := m.readUserWord(r0 + i*16)
			if !ok {
				break
			}
			sz, _ := m.readUserWord(r0 + i*16 + 4)
			bl, _ := m.readUserWord(r0 + i*16 + 8)
			bh, _ := m.readUserWord(r0 + i*16 + 12)
			key := []byte{byte(k0), byte(k0 >> 8), byte(k0 >> 16), byte(k0 >> 24)}
			for j := range key {
				if key[j] < 0x20 || key[j] >= 0x7f {
					key[j] = '.'
				}
			}
			m.log("sep:   GRANT rec[%d] key=%q(%#x) size=%#x base=%#x_%08x", i, string(key), k0, sz, bh, bl)
		}
		return
	}
	if m.sksHooked && addr == m.sksBase+0x2376a {
		if m.probeHit[addr]++; m.probeHit[addr] > 3 {
			return
		}
		lr := uint64(m.U.Reg("lr")) &^ 1
		// FUN_0002376a(p1,p2,p3,p4,p5,...): p3/p4 select the op, p5 is the object being encoded.
		// Dump r0-r3 + the next stack args, and translate p5 (the object) + its first words.
		sp := uint64(m.U.Reg("sp"))
		s0, _ := m.readUserWord(sp)
		s1, _ := m.readUserWord(sp + 4)
		s2, _ := m.readUserWord(sp + 8) // param_5 (object) is typically arg5 -> [sp+4] on ARM AAPCS (r0-r3=p1-p4)
		m.log("sep: SKS ENC2376a #%d lr=%#x(link %#x) r0=%#x r1=%#x r2=%#x r3=%#x stack=[%#x %#x %#x]",
			m.probeHit[addr], lr, lr-m.sksBase, m.U.Reg("r0"), m.U.Reg("r1"), m.U.Reg("r2"), m.U.Reg("r3"), s0, s1, s2)
		// object = arg5 = first stack word (s0). Dump its header + translate to phys.
		obj := uint64(s0)
		if pa, ok := m.Translate(obj); ok {
			if b, err := m.U.MemRead(pa, 32); err == nil {
				m.log("sep: SKS ENC2376a obj=%#x pa=%#x hdr=% x", obj, pa, b)
			}
		} else {
			m.log("sep: SKS ENC2376a obj=%#x UNMAPPED", obj)
		}
		return
	}
	if m.sksHooked && addr == m.sksBase+0x15bd4 {
		if m.probeHit[addr]++; m.probeHit[addr] > 4 {
			return
		}
		lr := uint64(m.U.Reg("lr")) &^ 1
		head := uint64(m.U.Reg("r0"))
		m.log("sep: SKS SETOF-BUILD #%d caller-lr=%#x (link %#x) listhead=%#x", m.probeHit[addr], lr, lr-m.sksBase, head)
		node := head
		for i := 0; i < 24 && node != 0; i++ {
			nx, ok := m.readUserWord(node)
			ptr, _ := m.readUserWord(node + 4)
			ln, _ := m.readUserWord(node + 8)
			if !ok {
				m.log("sep:   node[%d]=%#x UNMAPPED", i, node)
				break
			}
			b0, bok := m.readUserWord(uint64(ptr))
			b1, _ := m.readUserWord(uint64(ptr) + 4)
			tag := ""
			if !bok {
				tag = " ptr-UNMAPPED"
			}
			m.log("sep:   node[%d]@%#x next=%#x ptr=%#x len=%#x -> [%08x %08x]%s", i, node, nx, ptr, ln, b0, b1, tag)
			if uint64(nx) == node {
				m.log("sep:   (self-cycle)")
				break
			}
			node = uint64(nx)
		}
		return
	}
	if m.sksHooked && (addr == m.sksBase+0x1db58 || addr == m.sksBase+0x23808) {
		if m.probeHit[addr]++; m.probeHit[addr] > 8 {
			return
		}
		r0 := uint64(m.U.Reg("r0"))
		var d []string
		for i := uint64(0); i < 8; i++ {
			w, _ := m.readUserWord(r0 + i*4)
			d = append(d, fmt.Sprintf("%08x", w))
		}
		kind := "REC-ENCODER"
		if addr == m.sksBase+0x23808 {
			kind = "ENCODE-ROOT"
		}
		m.log("sep: SKS %s(link %#x) #%d r0=%#x obj=[%s] r1=%#x r2=%#x", kind, addr-m.sksBase, m.probeHit[addr], r0, strings.Join(d, " "), m.U.Reg("r1"), m.U.Reg("r2"))
		return
	}
	if m.sksHooked && (addr == m.sksBase+0x15778 || addr == m.sksBase+0x161a0) {
		if m.probeHit[addr]++; m.probeHit[addr] > 12 {
			return
		}
		r0 := uint64(m.U.Reg("r0"))
		r1 := uint64(m.U.Reg("r1"))
		// for qsort(base,count) dump count + a few records; for enc dump the object head
		w0, _ := m.readUserWord(r0)
		w1, _ := m.readUserWord(r0 + 4)
		w2, _ := m.readUserWord(r0 + 8)
		kind := "qsort"
		if addr == m.sksBase+0x161a0 {
			kind = "ENC_RECORD"
		} else if addr == m.sksBase+0x15bd4 {
			kind = "list2sort"
		}
		m.log("sep: SKS %s #%d r0=%#x r1=%#x [r0]=%#x,%#x,%#x r2=%#x r3=%#x", kind, m.probeHit[addr], r0, r1, w0, w1, w2, m.U.Reg("r2"), m.U.Reg("r3"))
		if kind == "qsort" && m.probeHit[addr] == 1 { // one-shot: dump the whole array + record0 data
			var recs []string
			n := r1
			if n > 24 {
				n = 24
			}
			for i := uint64(0); i < n; i++ {
				pw, _ := m.readUserWord(r0 + i*8)
				lw, _ := m.readUserWord(r0 + i*8 + 4)
				recs = append(recs, fmt.Sprintf("{%#x,%#x}", pw, lw))
			}
			lr := uint64(m.U.Reg("lr")) &^ 1
			sp := uint64(m.U.Reg("sp"))
			// Scan DEEP (past the qsort recursion frames) for the SET-OF owner: the return
			// into FUN_00015bd4's qsort call-site (~link 0x15c7c), then the grandparent caller
			// call-site below it. Known SET-OF callers: 0x16292(ENC_RECORD/161a0), 0x2638a/0x264f6
			// (25e64), 0x2dc54(2db98), 0x2802c(27ecc), 0x39890(397d8).
			setofCallers := map[uint64]string{0x16292: "161a0", 0x2638a: "25e64", 0x264f6: "25e64", 0x2dc54: "2db98", 0x2802c: "27ecc", 0x39890: "397d8"}
			var rets []string
			var lastLink uint64 = 0xffffffffffffffff
			found := ""
			for i := uint64(0); i < 1024; i++ {
				w, ok := m.readUserWord(sp + i*4)
				if !ok || m.sksBase == 0 || uint64(w) < m.sksBase || uint64(w) >= m.sksBase+0x7e000 {
					continue
				}
				link := uint64(w) - m.sksBase
				if link == lastLink { // collapse the repeated qsort-recursion returns
					continue
				}
				lastLink = link
				tag := ""
				if link >= 0x15bd4 && link < 0x15e90 {
					tag = "<=FUN_15bd4"
				}
				if name, ok := setofCallers[link]; ok {
					tag = "<=SETOF-CALLER:" + name
					if found == "" {
						found = name
					}
				}
				rets = append(rets, fmt.Sprintf("+%#x%s", link, tag))
			}
			m.log("sep: SKS qsort CALLER lr=%#x (link %#x) sp=%#x ACTIVE-SETOF-CALLER=%s", lr, lr-m.sksBase, sp, found)
			m.log("sep: SKS stack-chain: %s", strings.Join(rets, " "))
			m.log("sep: SKS array[%d]=%s", r1, strings.Join(recs, " "))
			// For each record, read the FIRST 8 bytes at its ptr (the DER TLV header) so we can see
			// which elements are undecodable garbage (zero/non-DER) vs valid. DER: byte0=tag, byte1=len.
			for i := uint64(0); i < n; i++ {
				pw, _ := m.readUserWord(r0 + i*8)
				lw, _ := m.readUserWord(r0 + i*8 + 4)
				b0, ok := m.readUserWord(uint64(pw))
				b1, _ := m.readUserWord(uint64(pw) + 4)
				tag := "?"
				if !ok {
					tag = "UNMAPPED"
				}
				m.log("sep:   SKS rec[%d] ptr=%#x len=%#x -> [%08x %08x] %s", i, pw, lw, b0, b1, tag)
			}
		}
		return
	}
	if m.probeHit[addr]++; m.probeHit[addr] > 6 {
		return
	}
	tid, _ := m.U.ReadCPReg(15, 0, 0, 13, 0, 0, 4)
	m.log("sep: PROBE @%#x hit#%d thread=%#x gate480=%#x taken=%d", addr, m.probeHit[addr], tid, m.Gate480(), m.InboxTaken)
}

// flushConsole emits any accumulated SEP debug-console bytes (putchar syscall capture). Called when
// a console line ends (newline / non-putchar syscall) and periodically from the broker, so even a
// SEP that printed a short unterminated string and then halted still surfaces it.
func (m *Machine) flushConsole() {
	for tid, b := range m.sepConT {
		if len(b) > 0 {
			m.log("sep: CONSOLE[%#x]| %s", tid, string(b))
			m.sepConT[tid] = b[:0]
		}
	}
}

// FlushConsole is the exported periodic flush the broker calls between run slices.
func (m *Machine) FlushConsole() { m.flushConsole() }

// Gate480 reads the L4 steady-state inbox-drain arm flag *(0x80010480) (byte) via TTBR1. The
// akfwrap drain thread (0x800081cc -> 0x80008214 -> 0x800044e8) only drains when this is 1; it is
// armed by the control FSM (0x800065bc) after the AKF health-check 0x80004544 passes.
func (m *Machine) Gate480() uint64 {
	pa, ok := m.Translate(0x80010480)
	if !ok {
		return 0xffffffffffffffff
	}
	b, err := m.U.MemRead(pa, 1)
	if err != nil || len(b) < 1 {
		return 0xfffffffffffffffe
	}
	return uint64(b[0])
}

// canTakeIRQ reports whether the SEP CPU can take an asynchronous IRQ right now: IRQs unmasked
// (CPSR.I, bit 7, clear). Between run slices this also means the CPU is not already inside an IRQ
// handler (handlers run with I=1 until they return), so we never re-enter a live handler.
// SvcCount returns L4 syscalls observed at the SVC entry probe (VMM_SEP_PROBE).
func (m *Machine) SvcCount() uint64 { return m.svcN }

func (m *Machine) canTakeIRQ() bool { return m.U.Reg("cpsr")&(1<<7) == 0 }

// RaiseIRQ presents the AIC cause word at mbox+0x81c and vectors an ARMv7 IRQ into the SEP's own
// handlers (VBAR+0x18 -> 0x80002164 -> dispatcher 0x80004b7c), exactly as the AKF hardware would.
// Returns false (leaving the IRQ owed) if the CPU currently has IRQs masked. Call only at a slice
// boundary (the CPU is between instructions). The real HW line is level; we re-present per owed edge.
func (m *Machine) RaiseIRQ(cause uint64) bool {
	if !m.canTakeIRQ() {
		return false
	}
	m.causeReg = cause
	m.vectorException(5)
	m.IRQs++
	if m.IRQs <= 20 || m.IRQs%500 == 0 {
		m.log("sep: IRQ #%d cause=%#x pc(ret)=%#x", m.IRQs, cause, m.U.PC())
	}
	return true
}

// ServiceIRQs advances the SEP timer and delivers at most one pending AKF interrupt (timer, then
// inbox doorbell) if the CPU is unmasked. Called by the broker between run slices. `tick` is how
// far the free-running counter advances this slice (≈ instructions run), so the L4 scheduler's
// relative deadlines (0xc008, ~0x3a980 ticks) elapse and it preempts a busy thread; the inbox
// doorbell wakes the mailbox-receiver notification so a staged AP->SEP frame is drained.
func (m *Machine) ServiceIRQs(tick uint64) {
	m.timerCounter += tick
	if m.inReady {
		m.inboxIrqPend = true // level: owed while a frame is unread
	}
	if !m.noTimer && m.timerArmed && m.timerDeadline != 0 && m.timerCounter >= m.timerDeadline {
		m.timerIrqPend = true
		m.timerArmed = false // one-shot: the L4 scheduler re-arms via set-deadline (0x80004258)
	}
	if !m.canTakeIRQ() {
		return
	}
	// Inbox doorbell is LEVEL and takes priority: the AKF line stays asserted while the inbox holds
	// an unread frame (inReady), so re-present it each slice until the SEP drains it (reads 0xB9C).
	// The timer fills the remaining slices (preemptive scheduling). canTakeIRQ (CPSR.I==0) ensures
	// we never re-enter a handler that is still running.
	// Dump the IRQ num->notification table once it's populated (independent of inbox-IRQ delivery),
	// so we can pin the inbox line. Gated on irqEnabled (driver init done) + periodic.
	if m.irqEnabled && m.dumpCount < 8 && m.IRQs%1500 == 10 {
		m.dumpCount++
		m.dumpIrqTable()
	}
	inboxOwed := m.inReady && m.inboxIrqPend && !m.noInboxIRQ && m.irqEnabled
	if inboxOwed && m.sweep && !m.sweepDone && len(m.inboxCands) > 0 {
		if m.InboxTaken > m.sweepBase { // the last-signalled candidate drained a frame: latch it
			m.sweepDone = true
			num := m.inboxCands[(m.candIdx-1+len(m.inboxCands))%len(m.inboxCands)]
			m.causeInboxV = (1 << 16) | (num & 0x3ff)
			m.log("sep: INBOX SWEEP SUCCESS num=%#x cause=%#x (InboxTaken=%d)", num, m.causeInboxV, m.InboxTaken)
			return
		}
		// one-shot per candidate with a settle window so a woken receiver has time to run+drain
		if m.candWait > 0 {
			m.candWait--
			return
		}
		num := m.inboxCands[m.candIdx]
		if m.RaiseIRQ((1 << 16) | (num & 0x3ff)) {
			m.log("sep: INBOX SWEEP signal registered num=%#x (idx %d/%d taken=%d)", num, m.candIdx, len(m.inboxCands), m.InboxTaken)
			m.candWait = 64 // settle: let the woken thread run before judging / next candidate
			m.candIdx++
			if m.candIdx >= len(m.inboxCands) {
				m.candIdx = 0
				m.log("sep: INBOX SWEEP wrapped (no registered num drained the inbox)")
			}
		}
		return
	}
	switch {
	case inboxOwed:
		m.RaiseIRQ(m.causeInboxV)
	case m.timerIrqPend:
		if m.RaiseIRQ(m.causeTimerV) {
			m.timerIrqPend = false
		}
	}
}
