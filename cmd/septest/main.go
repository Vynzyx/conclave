// septest — standalone harness that boots the REAL decrypted SEPOS on the Unicorn-backed
// SEP CPU in isolation (no full VM), so we can drive the SEP boot empirically and watch
// exactly which memory + MMIO it touches. First step of the faithful SEP build; later the
// same sep model is wired into the VMM and its AKF mailbox bridged to sep.go.
//
// Usage: go build -o bin/septest ./cmd/septest && ./bin/septest [-image ...] [-count N] [-v N]
package main

import (
	crand "crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"

	"github.com/Vynzyx/conclave/sep"
)

// known SEP MMIO windows (from docs/architecture.md); pre-mapped as RAM and traced
// so every access is logged rather than faulting.
var mmioWindows = []struct {
	name       string
	base, size uint64
}{
	{"regs80", 0x80000000, 0x00100000}, // mailbox/AKF @0x80011800, status @0x8000A000, regs @0x80010000
	{"pmgrC0", 0xC0000000, 0x00100000}, // PMGR/power @0xC0004000/8000/10000 ("IDLE")
	{"win102", 0x10200000, 0x00001000}, // region base passed to a map routine
}

func main() {
	img := flag.String("image", sep.DefaultImage(), "decrypted SEP firmware")
	start := flag.Uint64("start", 0x0, "start PC (reset vector)")
	ramTop := flag.Uint64("ramtop", 0x1800000, "SEP RAM mapped at phys 0 (bytes); must back region[0] (<sepDramSize) AND region[2]/app-code (sepDramSize..+slack)")
	count := flag.Uint64("count", 200000, "max instructions before stop")
	verbose := flag.Int("v", 48, "log first N instructions")
	sample := flag.Uint64("sample", 0, "log PC every N instructions (0=off)")
	handoff := flag.Bool("handoff", true, "install the SEPROM handoff (LPAE identity tables + boot-args)")
	probemap := flag.Bool("probemap", false, "probe whether Unicorn can map >4GB physical, then exit")
	bootinfo := flag.Bool("bootinfo", true, "stage the AP's boot-info mailbox message + region block (per docs/architecture.md)")
	probegate := flag.Bool("probegate", false, "DIAG: set L4 boot-gate byte *(0x8001049b)=1 to reveal the next wall (throwaway probe, not a faithful fix)")
	fixedrng := flag.Bool("fixedrng", false, "DIAG: TRNG returns fixed (zero) data so the root-task ASLR slide is deterministic for repeatable traces")
	flag.Parse()

	data, err := os.ReadFile(*img)
	if err != nil {
		log.Fatalf("read image: %v", err)
	}
	log.Printf("SEP image %s: %d bytes (0x%x)", *img, len(data), len(data))
	if uint64(len(data)) > *ramTop {
		log.Fatalf("image (0x%x) larger than ram map (0x%x)", len(data), *ramTop)
	}

	u, err := sep.NewARM()
	if err != nil {
		log.Fatalf("uc open: %v", err)
	}
	defer u.Close()

	if *probemap {
		// feasibility: can Unicorn ARM(LPAE) map >4GB physical (SEP mailbox @0x20DA00000, boot-info @0x8_00000000)?
		for _, a := range []uint64{0x1000000, 0x20DA00000, 0x800000000, 0x8000000000} {
			err := u.MapRWX(a, 0x10000)
			ok := "OK"
			if err != nil {
				ok = err.Error()
			} else {
				werr := u.MemWrite(a, []byte{0xde, 0xad, 0xbe, 0xef})
				rb, rerr := u.MemRead(a, 4)
				ok = fmt.Sprintf("mapped; write=%v read=%x %v", werr, rb, rerr)
			}
			log.Printf("  map 0x%x (%d GB): %s", a, a>>30, ok)
		}
		return
	}

	// SEP DRAM: one host-backed buffer mapped at the low 32-bit alias (PA 0, the MMU-off
	// execution view) AND, further below, at the canonical base 0x8_00000000 (the MMU-on view).
	// The real SEP carveout is aliased exactly this way: the monitor builds its LPAE tables via
	// low 32-bit pointers (e.g. @0x13000) while rooting TTBR at 0x8_00013000, and the MMU walker
	// must see those same bytes at the canonical base. Separate empty regions => walker reads zero.
	dramBacking, err := u.MapHostRAM(0, *ramTop)
	if err != nil {
		log.Fatalf("map ram: %v", err)
	}
	if err := u.MemWrite(0, data); err != nil {
		log.Fatalf("load image: %v", err)
	}
	for _, w := range mmioWindows {
		if err := u.MapRWX(w.base, w.size); err != nil {
			log.Fatalf("map mmio %s: %v", w.name, err)
		}
	}
	var handoffAddr uint64
	if *handoff {
		a, err := sep.SepromHandoff(u)
		if err != nil {
			log.Fatalf("seprom handoff: %v", err)
		}
		handoffAddr = a
		log.Printf("SEPROM handoff installed: LPAE tables @0x400000, boot-args @0x10000, SEPB handoff @0x%x (→ r0, cold path)", handoffAddr)
	}
	// Alias the SAME DRAM backing at the canonical 36-bit base 0x8_00000000. Now the kernel's
	// page-table writes via low pointers (TTBR=0x8_00013000, built at low 0x13000) are visible to
	// the LPAE walker at the canonical base, and the image at low 0 is visible at 0x8_00000000 for
	// the post-MMU VA mappings (VA 0x80000000 -> PA 0x8_00000000). This is the SEP's DRAM aliasing.
	const dramBase = 0x800000000    // cached view  (bit 39 clear)
	const dramBaseUC = 0x8800000000 // uncached view (bit 39 set) — SEPROM hands off the base in this form
	if err := u.MapHostRAMAlias(dramBase, *ramTop, dramBacking); err != nil {
		log.Fatalf("alias sep dram @0x%x: %v", uint64(dramBase), err)
	}
	// Bit 39 (0x80 in the high word) is the SEP's cacheable/uncacheable alias of the SAME DRAM, so
	// back both views with the one buffer. SEPOS toggles bit 39 between the two forms; whichever it
	// uses for page tables, the allocator, or MMIO-adjacent structures must resolve to this backing.
	if err := u.MapHostRAMAlias(dramBaseUC, *ramTop, dramBacking); err != nil {
		log.Fatalf("alias sep dram (uncached) @0x%x: %v", uint64(dramBaseUC), err)
	}
	// P0 bridge probe: MapMMIO the SEP mailbox (RAM-backed via mboxRegs so the SEP sees normal
	// read-back for its own config writes) EXCEPT the boot-info inbox regs (+0xB88/B98/B9C) which are
	// served live; LOG every mailbox write and, on the SEP->AP outbox doorbell (value 2 -> +0xc028 or
	// +0xc020), DUMP the DRAM ring (0x80011800), OOL desc table (0x800106c8) and staged ptr (0x80010418)
	// to pin the outbound frame layout — the one hard SEP<->AP bridge gap. base = *(0x80010410) = mbox phys.
	const mbox = 0x20DA00000
	mboxRegs := map[uint64]uint64{}
	var biW0, biW1 uint32
	var biConsumed bool
	if *bootinfo {
		if err := u.MapMMIO(mbox, 0x1C000); err != nil {
			log.Fatalf("map mbox mmio: %v", err)
		}
		// The boot-info block sits 8MB into DRAM (above the ~3MB image); W1 is its PFN.
		const biOff = 0x01000000                // MUST equal seprom.go sepDramSize (region[2].start = DRAM_base + sepDramSize)
		biW0 = 0x001000FE                       // W0: type=0xFE, size=0x10 pages (served live via OnMMIORead +0xB98)
		biW1 = uint32((dramBase + biOff) >> 12) // W1: block PFN (served via +0xB9C)
		// The root task re-reads this block as its segment-grant list {key,size,base_lo,base_hi}; its
		// inline CINP handler requires size==0x8000 (the root task's real self-size).
		region := []byte{
			0x43, 0x49, 0x4E, 0x50, 0x00, 0x80, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // CINP sz=0x8000 base=0x1000 (self)
			0x45, 0x52, 0x4F, 0x43, 0x00, 0x10, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // CORE sz=0x1000 base=0x2000 (resolver skips CORE harmlessly)
		}
		if err := u.MemWrite(dramBase+biOff, region); err != nil {
			log.Fatalf("write region: %v", err)
		}
		log.Printf("boot-info staged (MMIO-served): W0=0x%x W1=0x%x block@0x%x", biW0, biW1, uint64(dramBase+biOff))
	}

	// Model the SEP TRNG (True RNG) peripheral at AP-phys 0x2_0d500000 (SEP-local 0xd500000). The
	// cold boot's TRNG driver (FUN_80004eac) polls a status register, reads random words, and acks,
	// so it needs real register behavior — dead RAM breaks on its write-backs. A working RNG is the
	// faithful model: the SEP derives its own entropy exactly as on HW; we source it from the host CSPRNG.
	const trngBase = 0x20d500000
	if err := u.MapMMIO(trngBase, 0x4000); err != nil {
		log.Fatalf("map trng mmio: %v", err)
	}
	u.OnMMIORead = func(addr uint64, size int) uint64 {
		if addr >= mbox && addr < mbox+0x1C000 {
			switch addr - mbox {
			case 0xB88: // inbox status: bit 0x20000 SET=empty, CLEAR=ready
				if biConsumed {
					return 0x20000
				}
				return 0
			case 0xB98:
				return uint64(biW0)
			case 0xB9C:
				biConsumed = true // boot-info consumed after the high word is read
				return uint64(biW1)
			default:
				return mboxRegs[addr-mbox] // RAM-like read-back for the SEP's own config/cursor regs
			}
		}
		switch addr - trngBase {
		case 0x10: // status: bit0 = data ready, bit1 = reseed-needed (keep ready, no reseed)
			return 1
		case 0x14: // config/FIFO-depth: bits[20:31] must be nonzero or the driver panics trng.c:105
			return 0x00100000
		case 0x74: // revision/config (cold main reads >>4 into a flag)
			return 0x20
		case 0x00, 0x04, 0x08, 0x0c: // data FIFO: fresh random each read
			if *fixedrng {
				return 0 // deterministic: zero entropy ⇒ fixed ASLR slide for repeatable traces
			}
			var b [8]byte
			_, _ = crand.Read(b[:])
			return binary.LittleEndian.Uint64(b[:])
		default:
			return 0
		}
	}
	u.OnMMIOWrite = func(addr uint64, size int, val uint64) {
		if addr >= mbox && addr < mbox+0x1C000 {
			off := addr - mbox
			mboxRegs[off] = val
			log.Printf("MBOX-W off=0x%x val=0x%x sz=%d pc=0x%x", off, val, size, u.PC())
			if (off == 0xc028 || off == 0xc020) && val == 2 { // SEP->AP outbox doorbell
				log.Printf("== SEP->AP DOORBELL off=0x%x pc=0x%x — dumping outbound ring ==", off, u.PC())
				dump := func(name string, pa uint64, n int) {
					if b, err := u.MemRead(pa, n); err == nil {
						log.Printf("  %s @0x%x: % x", name, pa, b)
					}
				}
				dump("SWring", 0x11800, 64)                      // SEP VA 0x80011800 -> PA 0x11800 (low 32-bit alias)
				dump("OOLdesc", 0x106c8, 128)                    // SEP VA 0x800106c8 -> PA 0x106c8
				if p, err := u.MemRead(0x10418, 8); err == nil { // staged ptr *(0x80010418)
					sp := binary.LittleEndian.Uint64(p)
					log.Printf("  stagedptr *(0x10418)=0x%x", sp)
					if lo := sp & 0x7ffffff; lo != 0 {
						dump("stagedbytes", lo, 64)
					}
				}
				log.Printf("  mboxRegs c000=0x%x c008=0x%x c030=0x%x c038=0x%x", mboxRegs[0xc000], mboxRegs[0xc008], mboxRegs[0xc030], mboxRegs[0xc038])
			}
			return
		}
		// TRNG + other MMIO writes: accept and ignore.
	}

	if *probegate {
		// The L4 entry (0x800081cc) immediately calls 0x80004aa8, which asserts "sep32.c:467"
		// unless the gate byte *(0x8001049b) is non-zero (a "message staged / doorbell pending"
		// flag the real on-chip SEPROM leaves set). Poke it to find what fails next.
		if err := u.MemWrite(0x1049b, []byte{1}); err != nil {
			log.Fatalf("probegate: %v", err)
		}
		log.Printf("DIAG: set L4 boot-gate *(0x8001049b)=1 (throwaway probe)")
	}

	// SEP boots in ARM state, SVC mode, IRQ/FIQ masked (CPSR=0x1d3), MMU off.
	u.SetCPSR(0x1d3)
	u.SetSP(*ramTop - 0x100) // provisional; the monitor sets its own stack
	if handoffAddr != 0 {
		// The on-chip SEPROM passes the boot-handoff struct pointer in r0 at cold reset; a
		// non-zero r0 makes 0x80001000 take the real cold-init path (FUN_80003000/FUN_80003130
		// → MMU → 0x80007554) instead of the warm fallback (0x10ec → 0x800081cc, which panics).
		if err := u.SetReg("r0", handoffAddr); err != nil {
			log.Fatalf("set r0: %v", err)
		}
	}

	var icount uint64
	lazyPages := map[uint64]bool{}
	mmioHits := map[uint64]int{}
	faultPages := map[uint64]int{}

	// --- panic/abort tracer: reconstruct the path INTO the L4 panic, so we can see what
	// actually fails before the boot-info parser (0x80007554) is ever reached. ---
	const ringN = 192
	ring := make([]uint64, 0, ringN)  // last ringN executed PCs
	callRing := make([]string, 0, 64) // last direct BL/BLX call sites -> targets
	panicSeen := map[uint64]bool{}    // one-shot guard for abort/panic entry dumps
	edges := make([]string, 0, 700)   // last distinct control-flow edges (from -> to)
	lastPC := uint64(0)
	firstSVCseen := false
	svcRing := make([]string, 0, 32)    // last user-mode svc (L4 syscall) argument snapshots (r0..r7)
	dbgConsole := make([]byte, 0, 8192) // SEPOS debug console: putchar (svc r0=0x12, r1=1, r2=char)
	rtPanicDumped := false              // one-shot: dump the control-flow path into the root-task panic (first putchar)
	rtEntrySeen := false                // root-task launch detected (first PC in [0x100000,0x80000000))
	rtAbortDumped := false              // one-shot: dump edges AT the root-task abort (grant failed), before the printer runs
	var rtSlide, rtAbortVA uint64       // root-task ASLR slide; abort wrapper VA = 0xe968 + slide
	var lastResolverKey uint64          // r0 at the last FUN_0000beac (resolver) entry = the key being resolved
	resolverLogN := 0                   // cap on resolver/grant trace lines
	rtLoopPassed := false               // one-shot: grant-loop accounting passed (reached 0xac4e)
	poolLogN := 0                       // cap on app-bringup pool reserve-check (FUN_c870) trace lines
	// tryStr reads a C string at a guest VA (VA 0x800xxxxx aliases PA 0xxxxxx; low VAs identity).
	tryStr := func(va uint64) string {
		var pa uint64
		switch {
		case va >= 0x80000000 && va < 0x80000000+*ramTop:
			pa = va - 0x80000000
		case va < *ramTop:
			pa = va
		default:
			return ""
		}
		b, err := u.MemRead(pa, 96)
		if err != nil {
			return ""
		}
		out := make([]byte, 0, 96)
		for _, c := range b {
			if c == 0 {
				break
			}
			if c < 0x20 || c > 0x7e {
				return ""
			}
			out = append(out, c)
		}
		if len(out) < 3 {
			return ""
		}
		return string(out)
	}
	// decodeBL returns the target of an ARM BL / BLX-imm at pc (direct calls only).
	decodeBL := func(pc uint64) (uint64, bool) {
		pa := pc // uc_mem_read uses physical addrs; VA 0x800xxxxx aliases PA 0xxxxxx
		if pc >= 0x80000000 && pc < 0x80000000+*ramTop {
			pa = pc - 0x80000000
		}
		b, err := u.MemRead(pa, 4)
		if err != nil || len(b) < 4 {
			return 0, false
		}
		ins := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
		if ins>>28 != 0xF {
			if (ins>>25)&0x7 == 0x5 && (ins>>24)&1 == 1 { // BL<cond>
				imm := int32(ins<<8) >> 6 // sign-extend imm24, <<2
				return uint64(int64(pc) + 8 + int64(imm)), true
			}
		} else if (ins>>25)&0x7F == 0x7D { // BLX imm
			h := (ins >> 24) & 1
			imm := int32(ins<<8) >> 6
			return uint64(int64(pc) + 8 + int64(imm) + int64(h<<1)), true
		}
		return 0, false
	}
	dumpPanic := func(tag string, addr uint64) {
		log.Printf("  === %s @0x%x ===\n%s", tag, addr, u.RegDump())
		for _, rn := range []string{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "lr"} {
			v := uint64(u.Reg(rn))
			if s := tryStr(v); s != "" {
				log.Printf("    %s=0x%x -> %q", rn, v, s)
			}
		}
		log.Printf("  --- last %d control-flow edges (from -> to) ---", len(edges))
		for _, e := range edges {
			log.Printf("    %s", e)
		}
		log.Printf("  --- last %d direct calls (callsite -> target) ---", len(callRing))
		for _, c := range callRing {
			log.Printf("    %s", c)
		}
		log.Printf("  --- last %d user-mode svc (L4 syscall) messages (oldest->newest) ---", len(svcRing))
		for _, s := range svcRing {
			log.Printf("    %s", s)
		}
		log.Printf("  --- SEPOS debug console (%d bytes) ---\n%q", len(dbgConsole), string(dbgConsole))
		log.Printf("  --- last %d PCs (low 24 bits, oldest->newest) ---", len(ring))
		line := ""
		for i, a := range ring {
			line += fmt.Sprintf("%06x ", a&0xffffff)
			if i%12 == 11 {
				log.Printf("    %s", line)
				line = ""
			}
		}
		if line != "" {
			log.Printf("    %s", line)
		}
	}

	// watch PCs in the MMU-enable path; dump regs, and dump the LPAE page-table base
	// (TTBR0 = r2 at the mcrr p15,c2 @0x3fd4) just before SCTLR MMU-enable @0x4040.
	watch := map[uint64]bool{0x3fbc: true, 0x3fc4: true, 0x3fd4: true, 0x3ff0: true, 0x3ffc: true, 0x4040: true}
	var ttbr0 uint64
	regionCalls := 0                  // count of kernel region-mapper (0x3bb0) calls, with their VA/PA/size/attr
	mmuOnAt := uint64(0)              // icount when SCTLR.M was set (0x4040); used to flag the first post-MMU fault
	firstPostMMUFault := false        // one-shot: the first abort after MMU-on pinpoints the unmapped VA
	layoutDumped := false             // one-shot: dump the reader's computed DRAM-layout globals once
	validateCalls := 0                // count calls to the sep32.c:202 region-consistency validator (0x800049c4)
	var kernTTBRlo, kernTTBRhi uint64 // the LPAE TTBR base (r0:r1) the kernel passes to 0x3fbc
	rd32 := func(a uint64) uint32 {
		b, err := u.MemRead(a, 4)
		if err != nil || len(b) < 4 {
			return 0xffffffff
		}
		return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
	}
	u.OnCode = func(addr uint64, size uint32) {
		icount++
		if icount <= uint64(*verbose) {
			log.Printf("  [%d] pc=0x%x", icount, addr)
		}
		if *sample > 0 && icount%*sample == 0 {
			log.Printf("  [%dk] pc=0x%x sp=%08x lr=%08x", icount/1000, addr, u.Reg("sp"), u.Reg("lr"))
		}
		// panic-path tracer: keep a PC ring + a direct-call ring, and dump register/string
		// context the first time we reach a known abort/panic entry (freshest r0=reason).
		if len(ring) < ringN {
			ring = append(ring, addr)
		} else {
			copy(ring, ring[1:])
			ring[ringN-1] = addr
		}
		if lastPC != 0 && addr != lastPC+4 { // control-flow edge (branch/call/return), dedup consecutive
			e := fmt.Sprintf("0x%x -> 0x%x", lastPC, addr)
			if len(edges) == 0 || edges[len(edges)-1] != e {
				if len(edges) < cap(edges) {
					edges = append(edges, e)
				} else {
					copy(edges, edges[1:])
					edges[len(edges)-1] = e
				}
			}
		}
		lastPC = addr
		if tgt, ok := decodeBL(addr); ok {
			rec := fmt.Sprintf("0x%x -> 0x%x", addr, tgt)
			if len(callRing) < cap(callRing) {
				callRing = append(callRing, rec)
			} else {
				copy(callRing, callRing[1:])
				callRing[len(callRing)-1] = rec
			}
		}
		// Root-task launch: the first PC in [0x100000, 0x80000000) is the root-task entry (vmaddr
		// 0xa010 + ASLR slide); the kernel runs below 0xa0000 or at/above 0x80000000. Derive the slide
		// so we can hook the root task's abort wrapper (FUN_0000e968 @ vmaddr 0xe968) at its live VA.
		if !rtEntrySeen && addr >= 0x100000 && addr < 0x80000000 {
			rtEntrySeen = true
			rtSlide = addr - 0xa010
			rtAbortVA = 0xe968 + rtSlide
			log.Printf("  ROOT-TASK entry=0x%x slide=0x%x  abort(e968)=0x%x panic(d450)=0x%x init1441(b7e6)=0x%x",
				addr, rtSlide, rtAbortVA, 0xd450+rtSlide, 0xb7e6+rtSlide)
		}
		if rtEntrySeen && addr == rtAbortVA && !rtAbortDumped {
			rtAbortDumped = true
			dumpPanic("RT-ABORT (FUN_e968 — grant failed, pre-print)", addr)
		}
		// Empirical grant-loop trace: capture each resolver (FUN_0000beac) key + its return, and each
		// grant (FUN_0000c46c) call, at their live slide-relative VAs. The key whose resolver returns 0
		// (segment skipped) or whose grant returns nonzero (rejected) is the one that trips the abort.
		if rtEntrySeen && resolverLogN < 60 {
			switch addr {
			case 0xbeac + rtSlide: // resolver entry: r0 = key
				lastResolverKey = uint64(u.Reg("r0"))
			case 0xb620 + rtSlide: // resolver return (cbz r0): r0 = resolved handle (0 => not found)
				ret := uint64(u.Reg("r0"))
				tag := ""
				if ret == 0 {
					tag = "   <<< RESOLVE FAIL (segment skipped → abort)"
				}
				log.Printf("  RESOLVE key=0x%08x -> 0x%08x%s", lastResolverKey, ret, tag)
				resolverLogN++
			case 0xb66a + rtSlide: // relocated segment: base=(r11:r6), size=r4
				log.Printf("  SEG key=0x%08x reloc_base=%08x_%08x size=%08x", lastResolverKey, u.Reg("r11"), u.Reg("r6"), u.Reg("r4"))
				resolverLogN++
			case 0xb68a + rtSlide: // window check lo: r0=window_limit_lo, r6=seg_end_lo
				log.Printf("  WINCHK lo: window_lim_lo=%08x seg_end_lo=%08x", u.Reg("r0"), u.Reg("r6"))
				resolverLogN++
			case 0xb68e + rtSlide: // window check hi: r0=window_limit_hi, r9=seg_end_hi
				log.Printf("  WINCHK hi: window_lim_hi=%08x seg_end_hi=%08x", u.Reg("r0"), u.Reg("r9"))
				resolverLogN++
			case 0xc46c + rtSlide: // grant call
				log.Printf("  GRANT r0=%08x r1=%08x r2=%08x r3=%08x (key=0x%08x)", u.Reg("r0"), u.Reg("r1"), u.Reg("r2"), u.Reg("r3"), lastResolverKey)
				resolverLogN++
			case 0xb6b0 + rtSlide: // grant return (cmp r0,#0): r0!=0 => ACCEPT (success), r0==0 => REJECT
				r0 := uint64(u.Reg("r0"))
				st := "ACCEPT"
				if r0 == 0 {
					st = "REJECT (→ 0xb868 abort)"
				}
				log.Printf("  GRANT RET -> 0x%08x = %s (key=0x%08x)", r0, st, lastResolverKey)
				resolverLogN++
			}
		}
		// Success: the grant-loop accounting passed (0xb708 bhs 0xac4e) — the abort is NOT taken.
		if rtEntrySeen && addr == 0xac4e+rtSlide && !rtLoopPassed {
			rtLoopPassed = true
			log.Printf("  >>> GRANT-LOOP PASSED @0x%x (accounting ok, panic.c:339 cleared) — root task continues", addr)
		}
		// App-bringup pool reserve-check FUN_c870(idx,req): classify each reserve — req size (r11) and the
		// pool it targets. The pool-limit high word (0x88=uncached region[0] / 0x08=cached region[2]) is
		// loaded inside c870; capture it a few instrs in (at 0xc88c, after the 64-bit limit load) too.
		if rtEntrySeen && poolLogN < 50 {
			switch addr {
			case 0xc870 + rtSlide: // reserve-check entry: args r0-r3 (one is pool idx), req in r11
				log.Printf("  POOLCHK entry r0=%08x r1=%08x r2=%08x r3=%08x req(r11)=%08x lr=%08x", u.Reg("r0"), u.Reg("r1"), u.Reg("r2"), u.Reg("r3"), u.Reg("r11"), u.Reg("lr"))
				poolLogN++
			}
		}
		if (addr == 0x80008744 || addr == 0x80008a70) && !panicSeen[addr] {
			panicSeen[addr] = true
			dumpPanic("ABORT/PANIC-ENTRY", addr)
		}
		if addr == 0x80008bac { // L4 panic/halt self-branch — dump the checked state then stop
			b1, _ := u.MemRead(0x1040c, 1) // VA 0x8001040c -> PA 0x1040c
			w, _ := u.MemRead(0x10404, 4)  // VA 0x80010404 -> PA 0x10404 (a pointer)
			log.Printf("  PANIC-SPIN @0x80008bac: %s", u.RegLine())
			log.Printf("    byte@0x8001040c=%v (want 1); word@0x80010404=% x", b1, w)
			if len(w) == 4 {
				ptr := uint64(w[0]) | uint64(w[1])<<8 | uint64(w[2])<<16 | uint64(w[3])<<24
				if ptr >= 0x80000000 && ptr < 0xc0000000 {
					bb, _ := u.MemRead(ptr-0x80000000, 1)
					log.Printf("    [0x80010404]=0x%x -> byte there=%v (want <=0x1f)", ptr, bb)
				}
			}
			dumpPanic("PANIC-SPIN", addr)
			u.Stop()
		}
		if watch[addr] {
			log.Printf("  WATCH pc=0x%x %s", addr, u.RegLine())
		}
		// region-map tracer: capture each call to the kernel's region-mapper 0x3bb0, dumping the
		// AAPCS args (r0-r3 + first 8 stack words) and the call site, so we can reconstruct every
		// (VA, PA, size, attr) region the kernel maps and lay out septest's phys memory to match.
		if addr == 0x3bb0 {
			sp := uint64(u.Reg("sp"))
			log.Printf("  REGION-MAP #%02d lr=0x%x r0=%08x r1=%08x r2=%08x r3=%08x | stk=%08x %08x %08x %08x %08x %08x %08x %08x",
				regionCalls, uint64(u.Reg("lr")), u.Reg("r0"), u.Reg("r1"), u.Reg("r2"), u.Reg("r3"),
				rd32(sp), rd32(sp+4), rd32(sp+8), rd32(sp+0xc), rd32(sp+0x10), rd32(sp+0x14), rd32(sp+0x18), rd32(sp+0x1c))
			regionCalls++
		}
		// MMU-setup entry: the kernel passes the LPAE TTBR base here (r0:r1 = r4:r6 per FUN_80003130
		// @0x3358). Capture it so we know where the kernel rooted the page tables it just built.
		if addr == 0x3fbc {
			kernTTBRlo = uint64(u.Reg("r0"))
			kernTTBRhi = uint64(u.Reg("r1"))
			log.Printf("  MMU-SETUP @0x3fbc TTBR src: r0=%08x r1=%08x r2=%08x r3=%08x r4=%08x r5=%08x r6=%08x",
				u.Reg("r0"), u.Reg("r1"), u.Reg("r2"), u.Reg("r3"), u.Reg("r4"), u.Reg("r5"), u.Reg("r6"))
		}
		if addr == 0x3fd4 {
			ttbr0 = uint64(u.Reg("r2"))
		}
		// The region-consistency validator (0x800049c4, "sep32.c:202") compares two 64-bit values at
		// [r0+0]/[r0+4] vs [r0+8]/[r0+0xc] and panics if unequal. Log every call's struct + values so
		// we can see which region is inconsistent and by how much (points to the wrong parameter).
		if addr == 0x800049c4 && validateCalls < 24 {
			validateCalls++
			base := uint64(u.Reg("r0"))
			pa := base
			if base >= 0x80000000 {
				pa = base - 0x80000000
			}
			n := u.Reg("r1")
			log.Printf("  VALIDATE #%d(struct=0x%x n=%d): region descriptors [start,end) each 0x14 bytes:", validateCalls, base, n)
			for i := uint32(0); i < n && i < 8; i++ {
				o := pa + uint64(i)*0x14
				aLo, aHi, bLo, bHi := rd32(o), rd32(o+4), rd32(o+8), rd32(o+0xc)
				meta := rd32(o + 0x10)
				rel := "OK(A<B)"
				if aHi > bHi || (aHi == bHi && aLo >= bLo) {
					rel = ">>> A>=B PANIC"
				}
				log.Printf("      [%d] start=%08x_%08x end=%08x_%08x meta=%08x  %s", i, aHi, aLo, bHi, bLo, meta, rel)
			}
		}
		// one-shot: the cold main is about to consume the reader's DRAM-layout globals (bl 0x800048a8
		// @0x800075f0). Dump them so we can see the computed region pointers and verify they are in
		// bounds of the declared carveout rather than guessing.
		if addr == 0x800075f0 && !layoutDumped {
			layoutDumped = true
			g := func(va uint64) uint32 { return rd32(va - 0x80000000) }
			log.Printf("  LAYOUT globals @cold-main: dramBase=%08x_%08x [0x10000]=%08x [0x10004]=%08x [0x11114]=%08x [0x11118]=%08x [0x104ac]=%08x",
				g(0x80011f54), g(0x80011f50), g(0x80010000), g(0x80010004), g(0x80011114), g(0x80011118), g(0x800104ac))
		}
		if addr == 0x4040 {
			mmuOnAt = icount
			// Dump the kernel's real LPAE top-level table from the full 64-bit TTBR base (r0:r1 at
			// 0x3fbc); r2 at 0x3fd4 is only the low word, so a 36-bit DRAM-resident table needs r1.
			full := kernTTBRlo | (kernTTBRhi << 32)
			base := full &^ 0xfff
			if b, err := u.MemRead(base, 64); err == nil {
				log.Printf("  MMU-ON: kernTTBR=0x%x (lo=%08x hi=%08x) L1@0x%x first 64B:\n% x", full, kernTTBRlo, kernTTBRhi, base, b)
			} else {
				log.Printf("  MMU-ON: kernTTBR=0x%x L1@0x%x UNREADABLE: %v", full, base, err)
			}
			// also the legacy low-word view (r2 @0x3fd4) for comparison
			if b, err := u.MemRead(ttbr0&^0xfff, 64); err == nil {
				log.Printf("  (r2-view TTBR0=0x%x PT@0x%x first 64B:\n% x)", ttbr0, ttbr0&^0xfff, b)
			}
		}
	}
	u.OnMem = func(typ int, addr uint64, size int, val int64) {
		mmioHits[addr]++
		if mmioHits[addr] <= 4 {
			log.Printf("  MMIO %-7s @0x%08x sz=%d val=0x%x pc=0x%x", memTypeStr(typ), addr, size, uint64(val), u.PC())
		}
	}
	u.OnMemInvalid = func(typ int, addr uint64, size int, val int64) bool {
		// A bad *instruction fetch* means we jumped somewhere invalid — don't NOP-sled through
		// lazy-mapped zeros; stop and report so the wall is pinpointed.
		if typ == sep.MemFetchUnmap || typ == sep.MemFetchProt {
			log.Printf("  FETCH-FAULT @0x%08x pc=0x%x — invalid code fetch; STOP", addr, u.PC())
			return false
		}
		page := addr &^ 0xfff
		faultPages[page]++
		if faultPages[page] <= 2 {
			log.Printf("  FAULT %-7s @0x%08x (page 0x%x) sz=%d pc=0x%x -> lazy-map zero, continue", memTypeStr(typ), addr, page, size, u.PC())
		}
		if !lazyPages[page] {
			if err := u.MapRWX(page, 0x1000); err != nil {
				log.Printf("   (lazy map 0x%x failed: %v — stopping)", page, err)
				return false
			}
			lazyPages[page] = true
		}
		return true // handled; retry the access against the now-mapped zero page
	}

	// Exception vectoring: deliver CPU exceptions to the guest's own handlers (ARMv7 style),
	// exactly as the hardware would — save CPSR->SPSR_<mode>, LR_<mode>=return addr, switch mode
	// (masking IRQ), and jump to VBAR+offset. Required to run a real OS (SVC syscalls, IRQ, aborts).
	const vbar = 0x80002000 // L4 vector base (monitor programmed VBAR here); revisit if the L4 moves it
	excCount := 0
	u.OnIntr = func(intno uint32) {
		pc := uint64(u.PC())
		cpsr := uint64(u.Reg("cpsr"))
		// Capture user-mode L4 syscalls (svc from usr mode, cpsr[4:0]==0x10): the root task's IPC
		// messages. r0 = syscall#, r1..r7 = message/target. Shows what the task sends and to whom.
		if intno == 2 && cpsr&0x1f == 0x10 {
			rec := fmt.Sprintf("pc=0x%x r0=%x r1=%x r2=%x r3=%x r4=%x r5=%x r6=%x r7=%x",
				pc, u.Reg("r0"), u.Reg("r1"), u.Reg("r2"), u.Reg("r3"), u.Reg("r4"), u.Reg("r5"), u.Reg("r6"), u.Reg("r7"))
			if len(svcRing) < cap(svcRing) {
				svcRing = append(svcRing, rec)
			} else {
				copy(svcRing, svcRing[1:])
				svcRing[len(svcRing)-1] = rec
			}
			// SEPOS debug console: syscall 0x12 with r1=1 is putchar(r2). Accumulate the full log.
			if u.Reg("r0") == 0x12 && u.Reg("r1") == 1 {
				if len(dbgConsole) < cap(dbgConsole) {
					dbgConsole = append(dbgConsole, byte(u.Reg("r2")))
				}
				// The first putchar is the start of the panic banner — right before it the root task
				// was in the grant→abort→panic chain. Dump the edge ring to expose those (root-task) VAs.
				if !rtPanicDumped {
					rtPanicDumped = true
					dumpPanic("RT-PANIC-ENTRY (first putchar)", pc)
				}
			}
		}
		if intno == 2 && !firstSVCseen { // first SVC: in L4 this is the panic/abort trap (r0 = reason)
			firstSVCseen = true
			log.Printf("  >>> FIRST SVC @0x%x r0=0x%x(%q) r1=0x%x(%q) lr=0x%x", pc,
				uint64(u.Reg("r0")), tryStr(uint64(u.Reg("r0"))),
				uint64(u.Reg("r1")), tryStr(uint64(u.Reg("r1"))), uint64(u.Reg("lr")))
			dumpPanic("FIRST-SVC", pc)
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
			log.Printf("  *** EXC %s intno=%d pc=0x%x — unhandled, STOP", intrName(intno), intno, pc)
			u.Stop()
			return
		}
		if mmuOnAt != 0 && !firstPostMMUFault && (intno == 3 || intno == 4) {
			firstPostMMUFault = true
			log.Printf("  >>> FIRST POST-MMU FAULT: %s faulting pc=0x%x (%d instrs after MMU-on) — the kernel's tables do not map this VA/PA", intrName(intno), pc, icount-mmuOnAt)
			// Decode the faulting instruction (image is aliased at low PA = VA-0x80000000) so we can
			// compute which data address it touched, and dump the register context around it.
			if b := func() []byte { bb, _ := u.MemRead(pc-0x80000000, 4); return bb }(); len(b) == 4 {
				ins := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
				log.Printf("      faulting insn @0x%x = 0x%08x (% x)", pc, ins, b)
			}
			dumpPanic(intrName(intno)+"-FAULT", pc)
		}
		excCount++
		if excCount <= 30 {
			log.Printf("  EXC %-8s pc=0x%x -> vector 0x%x (lr=0x%x spsr=0x%x)", intrName(intno), pc, uint64(vbar)+offset, lr, cpsr)
		}
		if excCount > 300000 {
			log.Printf("  too many exceptions (%d) — stopping", excCount)
			u.Stop()
			return
		}
		newCPSR := (cpsr &^ 0x3f) | mode | (1 << 7) // set mode, I=1 (mask IRQ), T=0 (ARM state)
		u.SetCPSR(newCPSR)
		u.SetLR(lr)
		u.SetSPSR(cpsr)
		u.SetPC(uint64(vbar) + offset)
	}

	if err := u.HookCodeAll(); err != nil {
		log.Fatalf("hook code: %v", err)
	}
	if err := u.HookIntr(); err != nil {
		log.Fatalf("hook intr: %v", err)
	}
	if err := u.HookMemInvalid(); err != nil {
		log.Fatalf("hook mem-invalid: %v", err)
	}
	for _, w := range mmioWindows {
		if err := u.HookMem(w.base, w.base+w.size-1); err != nil {
			log.Fatalf("hook mem %s: %v", w.name, err)
		}
	}
	// Watch the L4 early-init struct (PA 0x10400 = VA 0x80010400) for writes — it holds the flag
	// @0x8001040c (want 1) and pointer @0x80010404 the L4 checks before the panic. Already mapped RAM.
	if err := u.HookMem(0x10400, 0x1041f); err != nil {
		log.Fatalf("hook struct: %v", err)
	}

	log.Printf("=== starting SEP at pc=0x%x (ram 0..0x%x), max %d instrs ===", *start, *ramTop, *count)
	// until=0xFFFFFFFF (never a real instruction boundary here) so emulation is bounded by
	// instruction count, not by PC hitting the stop address.
	err = u.Start(*start, 0xFFFFFFFF, 0, *count)
	log.Printf("=== STOP: err=[%v] instrs=%d finalPC=0x%x ===", err, icount, u.PC())
	log.Printf("regs:\n%s", u.RegDump())
	// End-of-run: the app's recent syscalls (is the spin-wait an IPC-receive / what does it poll?) + console.
	log.Printf("=== last %d user-mode svc (app syscalls, oldest->newest) ===", len(svcRing))
	for _, s := range svcRing {
		log.Printf("  %s", s)
	}
	log.Printf("=== SEPOS debug console (%d bytes) ===\n%q", len(dbgConsole), string(dbgConsole))

	var addrs []uint64
	for a := range mmioHits {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	log.Printf("=== MMIO addresses touched (%d distinct) ===", len(addrs))
	for _, a := range addrs {
		log.Printf("  0x%08x  x%d", a, mmioHits[a])
	}
	var fp []uint64
	for p := range faultPages {
		fp = append(fp, p)
	}
	sort.Slice(fp, func(i, j int) bool { return fp[i] < fp[j] })
	log.Printf("=== faulted (lazy-mapped) pages (%d) ===", len(fp))
	for _, p := range fp {
		log.Printf("  0x%08x  x%d", p, faultPages[p])
	}
}

func intrName(n uint32) string {
	switch n {
	case 1:
		return "UDEF"
	case 2:
		return "SWI/SVC"
	case 3:
		return "PREFETCH_ABORT"
	case 4:
		return "DATA_ABORT"
	case 5:
		return "IRQ"
	case 6:
		return "FIQ"
	case 7:
		return "BKPT"
	case 11:
		return "HVC"
	case 13:
		return "SMC"
	}
	return fmt.Sprintf("exc%d", n)
}

func memTypeStr(t int) string {
	switch t {
	case sep.MemRead:
		return "READ"
	case sep.MemWrite:
		return "WRITE"
	case sep.MemFetch:
		return "FETCH"
	case sep.MemReadUnmap:
		return "R_UNMAP"
	case sep.MemWriteUnmap:
		return "W_UNMAP"
	case sep.MemFetchUnmap:
		return "F_UNMAP"
	case sep.MemWriteProt:
		return "W_PROT"
	case sep.MemReadProt:
		return "R_PROT"
	case sep.MemFetchProt:
		return "F_PROT"
	}
	return fmt.Sprintf("t%d", t)
}
