package sep

import "encoding/binary"

// SepromHandoff reproduces the machine state the SEP boot ROM (SEPROM) leaves for the SEPOS
// Boot Monitor before jumping to it. The monitor (sep-firmware, entry 0x1000) does NOT build
// page tables — it only programs TTBR0/TTBR1 from boot-args word[0] (the page-table base) and
// enables the MMU. SEPROM is separate on-chip ROM, not in the IPSW, so we synthesize its handoff:
// the page tables + the boot-args.
//
// MMU config RE'd from the monitor's own CP15 writes (sep-firmware @0x3fbc..0x4040):
//
//	TTBCR = 0xa5012501  => EAE=1 (LPAE long descriptors), T0SZ=T1SZ=1
//	  => TTBR0 covers VA 0x00000000..0x7FFFFFFF, TTBR1 covers 0x80000000..0xFFFFFFFF.
//	  => initial lookup is level 1 with 2 entries (1GB each); each table is 2*8=0x10 bytes,
//	     which is why the monitor derives TTBR1base = TTBR0base + 0x10 (adjacent tables).
//	SCTLR = 0x00c5187d (MMU+caches), and the L4 kernel sets SCTLR.WXN (bit19) at its entry.
//
// Memory map we hand off (VA -> PA), matching what the monitor/L4 expect:
//
//	TTBR0 (VA 0..2GB)                     -> PA identity, RW  (boot-args, page tables, low RAM)
//	TTBR1[0] (VA 0x80000000..0xBFFFFFFF)  -> PA 0 (firmware/L4 alias), split by a 3-level table:
//	    text+rodata (first roK pages)     -> RO + executable  (so SCTLR.WXN keeps it runnable)
//	    data/bss/heap (the rest)          -> RW + execute-never
//	TTBR1[1] (VA 0xC0000000..0xFFFFFFFF)  -> PA identity, RW  (L4 stack @0xc0008000)
func SepromHandoff(u *Uc) (uint64, error) {
	const (
		ttbr0Base = 0x00400000 // TTBR0 L1 (2 entries) + TTBR1 L1 (2 entries at +0x10)
		l2Base    = 0x00401000 // L2 table for TTBR1[0] (VA 0x80000000..0xBFFFFFFF), 512 entries
		l3Base    = 0x00402000 // L3 table for VA 0x80000000..0x80200000 (first 2MB), 512 * 4KB pages
		bootArgs  = 0x00010000 // monitor's default boot-args addr (sl==0 fallback, literal@0x1130)
		roPages   = 11         // firmware text+rodata = pages 0..0xb000 (RO-X); BSS/data above = RW-XN

		// cold-boot handoff ("SEPB" struct the SEPROM passes in r0; see tail of this function).
		// It must sit INSIDE the carveout region the kernel maps — (size-0x10000)/2 = 0x3f8000 for an
		// 8MB carveout — because the kernel propagates the handoff pointer (r10) and later dereferences
		// it via its high-VA alias (VA 0x80000000 | offset). Place it just above the ~3MB image.
		handoffBase = 0x002e0000 // phys addr of the synthetic SEPB struct (above image, within mapped DRAM)
		scratchP    = 0x002e4000 // page-aligned writable pointer for boot-args word[4] (gets +0x30 write)
		bootW3      = 0x00001000 // boot-args word[3] -> normalized field; small + page-aligned so the
		//                            handoff bounds check (size-0x10000)/2 >= 0x13000 + word[3] holds
		sepbMagic     = 0x53455042 // "SEPB" little-endian
		sepDramBaseLo = 0x00000000 // SEP DRAM base, low 32 bits
		// SEP DRAM base high = 0x88 => base 0x88_00000000. Bit 39 (0x80 in the high word) is the SEP's
		// cacheable/uncacheable ALIAS bit: SEPROM hands off the base in its bit-39-tagged (uncached)
		// form, and SEPOS toggles bit 39 (`eor ^0x80`) to derive the cached view 0x8_00000000. The
		// cold-main memory-map builder REQUIRES this: it computes region bounds as (base_hi ^ 0x80) and
		// validates them against the hardcoded window [0x8_0, 0x9_0) (sep32.c:202). base_hi=0x08 yields
		// 0x88 > 9 and panics; base_hi=0x88 yields 0x08 <= 9 and is consistent.
		sepDramBaseHi = 0x00000088 // SEP DRAM base, high 32 bits => 0x0000008800000000 (bit-39 tagged)
		sepDramSize   = 0x01000000 // SEP DRAM carveout (16MB; PROVISIONAL — pin to the real N69/A9 AP device-tree
		//                            carveout). Drives region[0]=[base+0xa0000, base+(size-0x10000)/2): the root
		//                            task bump-allocates every app's working/compartment memory from it. The apps
		//                            (firmware component dir @ image 0x239000) need ~2.5MB total, dominated by
		//                            sks/AppleKeyStore's 0x200000 (rec +0x74), on top of the image (cursor ~0x37d000).
		//                            An 8MB carveout (region[0] free ~0.5MB) overflowed on the sks reserve (panic#2);
		//                            NOTE: biOff (cmd/septest) MUST track this (block @ region[2].start=base+size).

		af       = uint64(1) << 10
		xn       = uint64(1) << 54 // execute-never (UXN/XN for this regime)
		apRW     = uint64(0) << 6  // AP[2:1]=00: read/write at PL1
		apRO     = uint64(2) << 6  // AP[2:1]=10: read-only at PL1 (stays executable under WXN)
		attrNorm = uint64(0) << 2  // AttrIndx 0 (MAIR0 attr0=0x4f normal)
		dBlock   = uint64(1)       // bits[1:0]=01 block (at L1/L2)
		dTable   = uint64(3)       // bits[1:0]=11 table descriptor
		dPage    = uint64(3)       // bits[1:0]=11 page (at L3)
	)
	// descriptor builders (same attribute layout at every level; only output-addr alignment differs)
	block := func(pa, ap uint64, exec bool) uint64 {
		d := pa | af | attrNorm | ap | dBlock
		if !exec {
			d |= xn
		}
		return d
	}
	page := func(pa, ap uint64, exec bool) uint64 {
		d := pa | af | attrNorm | ap | dPage
		if !exec {
			d |= xn
		}
		return d
	}
	table := func(next uint64) uint64 { return next | dTable }
	put := func(buf []byte, i int, v uint64) { binary.LittleEndian.PutUint64(buf[i*8:], v) }

	// --- L1: TTBR0 (entries 0,1) immediately followed by TTBR1 (entries 2,3) ---
	l1 := make([]byte, 32)
	put(l1, 0, block(0x00000000, apRW, true))  // TTBR0[0] VA 0..1GB   -> PA identity, RW
	put(l1, 1, block(0x40000000, apRW, true))  // TTBR0[1] VA 1..2GB   -> PA identity, RW
	put(l1, 2, table(l2Base))                  // TTBR1[0] VA 0x80000000.. -> L2 table (code/data split)
	put(l1, 3, block(0xC0000000, apRW, false)) // TTBR1[1] VA 0xC0000000.. -> PA identity, RW (stack)
	if err := u.MemWrite(ttbr0Base, l1); err != nil {
		return 0, err
	}

	// --- L2 for TTBR1[0]: VA 0x80000000..0xBFFFFFFF -> PA 0..0x40000000 ---
	l2 := make([]byte, 512*8)
	put(l2, 0, table(l3Base)) // first 2MB (VA 0x80000000..0x80200000) -> L3 (4KB granularity)
	for i := 1; i < 512; i++ {
		put(l2, i, block(uint64(i)*0x200000, apRW, false)) // 2MB blocks, PA i*2MB, RW-XN (BSS/heap)
	}
	if err := u.MemWrite(l2Base, l2); err != nil {
		return 0, err
	}

	// --- L3 for the first 2MB: 512 4KB pages, PA j*0x1000 ---
	l3 := make([]byte, 512*8)
	for j := 0; j < 512; j++ {
		pa := uint64(j) * 0x1000
		if j < roPages {
			put(l3, j, page(pa, apRO, true)) // text/rodata: RO + executable
		} else {
			put(l3, j, page(pa, apRW, false)) // data/bss: RW + execute-never
		}
	}
	if err := u.MemWrite(l3Base, l3); err != nil {
		return 0, err
	}

	// --- boot-args (monitor's, @0x10000) ---
	// word[0] = TTBR0 base (the MMU-setup routine 0x3fbc programs TTBR from it; monitor clears
	//   bit0 and derives TTBR1 = base+0x10). word[3]/word[4] are read by the cold handoff
	//   validator FUN_80003000 (0x3000): word[3] -> normalized field (must be non-zero, page
	//   aligned); word[4] is a pointer P into which it writes *(P+0x30)=handoff-struct ptr.
	ba := make([]byte, 0x40)
	binary.LittleEndian.PutUint32(ba[0x0:], ttbr0Base) // word[0]: page-table base
	binary.LittleEndian.PutUint32(ba[0xc:], bootW3)    // word[3]: small page-aligned value (bounds check)
	binary.LittleEndian.PutUint32(ba[0x10:], scratchP) // word[4]: writable pointer (gets +0x30 write)
	if err := u.MemWrite(bootArgs, ba); err != nil {
		return 0, err
	}

	// --- raw "SEPB" boot handoff struct (what the on-chip SEPROM passes in r0 at cold reset) ---
	// The cold reset (0x80001000) takes the real init path only if r0 != 0 (else it falls back to
	// the warm entry 0x800081cc, which assumes init already ran and panics "sep32.c:467"). The
	// validator FUN_80003000 reads: [+0x00]=magic "SEPB", [+0x04]=0, [+0x0c]/[+0x10]=64-bit SEP
	// DRAM base, [+0x14]=region size (must be > 0x12000). It normalizes these (page-aligned
	// checks) for FUN_80003130 (0x3130, contains 0x3900) which sets the SEP DRAM base / root-task
	// / kalloc globals and enables the MMU (via 0x3fbc) before bx 0x80007554 (the cold main).
	hs := make([]byte, 0x80)                                // >=0x68: the cold main dereferences handoff[0x60]
	binary.LittleEndian.PutUint32(hs[0x00:], sepbMagic)     // "SEPB"
	binary.LittleEndian.PutUint32(hs[0x04:], 0)             // must be 0
	binary.LittleEndian.PutUint32(hs[0x0c:], sepDramBaseLo) // SEP DRAM base low  (0)
	binary.LittleEndian.PutUint32(hs[0x10:], sepDramBaseHi) // SEP DRAM base high (8 => 0x8_00000000)
	binary.LittleEndian.PutUint32(hs[0x14:], sepDramSize)   // region size (> 0x12000)
	if err := u.MemWrite(handoffBase, hs); err != nil {
		return 0, err
	}
	return handoffBase, nil
}
