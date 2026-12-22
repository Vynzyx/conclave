// Package sep hosts the faithful A9 Secure Enclave Processor model. The SEP core is
// 32-bit ARM (AArch32); the Apple-Silicon host cannot execute 32-bit natively, so we
// run the REAL, unmodified SEPOS on an embedded Unicorn Engine CPU and model the SEP's
// peripherals (mailbox/PKA/TRNG/AES/AIC/timer) around it. Only the CPU instruction-set
// is emulated; the SEPOS code is unmodified. See docs/architecture.md.
package sep

/*
#cgo CFLAGS: -I/opt/homebrew/include
#cgo LDFLAGS: -L/opt/homebrew/lib -lunicorn
#include <unicorn/unicorn.h>
#include <stdint.h>
#include <stdlib.h>

// Go callbacks (exported below). Signatures must match cgo's generated prototypes.
extern void goCodeHook(uc_engine*, uint64_t, uint32_t, void*);
extern int  goMemInvalidHook(uc_engine*, int, uint64_t, int, int64_t, void*);
extern void goMemHook(uc_engine*, int, uint64_t, int, int64_t, void*);

// C trampolines passed to uc_hook_add as the callback pointer.
static void code_tramp(uc_engine *uc, uint64_t a, uint32_t s, void *u){ goCodeHook(uc,a,s,u); }
static bool meminv_tramp(uc_engine *uc, uc_mem_type t, uint64_t a, int s, int64_t v, void *u){ return goMemInvalidHook(uc,(int)t,a,s,v,u) != 0; }
static void mem_tramp(uc_engine *uc, uc_mem_type t, uint64_t a, int s, int64_t v, void *u){ goMemHook(uc,(int)t,a,s,v,u); }

static uc_err add_code(uc_engine *uc, uc_hook *h, uint64_t b, uint64_t e){
  return uc_hook_add(uc,h,UC_HOOK_CODE,(void*)code_tramp,NULL,b,e);
}
static uc_err add_meminv(uc_engine *uc, uc_hook *h){
  return uc_hook_add(uc,h,UC_HOOK_MEM_UNMAPPED,(void*)meminv_tramp,NULL,(uint64_t)1,(uint64_t)0);
}
static uc_err add_mem(uc_engine *uc, uc_hook *h, uint64_t b, uint64_t e){
  return uc_hook_add(uc,h,UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,(void*)mem_tramp,NULL,b,e);
}

extern void goIntrHook(uc_engine*, uint32_t, void*);
static void intr_tramp(uc_engine *uc, uint32_t intno, void *u){ goIntrHook(uc,intno,u); }
static uc_err add_intr(uc_engine *uc, uc_hook *h){
  return uc_hook_add(uc,h,UC_HOOK_INTR,(void*)intr_tramp,NULL,(uint64_t)1,(uint64_t)0);
}
// flush_tb drops Unicorn's translation-block cache so a hook added at runtime takes effect on
// code that was already JIT-translated before the hook was installed.
static uc_err flush_tb(uc_engine *uc){
  return uc_ctl_flush_tb(uc);
}

// MMIO peripheral modeling: uc_mmio_map with Go read/write callbacks. The region base is passed
// as user_data so the trampoline can hand Go the ABSOLUTE guest address (base+offset).
extern uint64_t goMMIORead(uint64_t, int);
extern void goMMIOWrite(uint64_t, int, uint64_t);
static uint64_t mmio_r(uc_engine *uc, uint64_t off, unsigned sz, void *ud){ return goMMIORead((uint64_t)ud + off, (int)sz); }
static void mmio_w(uc_engine *uc, uint64_t off, unsigned sz, uint64_t val, void *ud){ goMMIOWrite((uint64_t)ud + off, (int)sz, val); }
static uc_err add_mmio(uc_engine *uc, uint64_t base, uint64_t size){
  return uc_mmio_map(uc, base, size, mmio_r, (void*)base, mmio_w, (void*)base);
}

// Read an ARM coprocessor (CP15) register, e.g. the LPAE TTBR0/TTBR1 of the current context,
// so we can walk the guest page tables and translate a VA to its PA.
static uc_err read_cpreg(uc_engine *uc, uint32_t cp, uint32_t is64, uint32_t sec,
                         uint32_t crn, uint32_t crm, uint32_t opc1, uint32_t opc2, uint64_t *out){
  uc_arm_cp_reg r;
  r.cp = cp; r.is64 = is64; r.sec = sec; r.crn = crn; r.crm = crm; r.opc1 = opc1; r.opc2 = opc2; r.val = 0;
  uc_err e = uc_reg_read(uc, UC_ARM_REG_CP_REG, &r);
  if (e == UC_ERR_OK) *out = (uint64_t)r.val;
  return e;
}
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"
)

// Mem access type codes (uc_mem_type), surfaced to Go hook callbacks.
const (
	MemRead       = 16
	MemWrite      = 17
	MemFetch      = 18
	MemReadUnmap  = 19
	MemWriteUnmap = 20
	MemFetchUnmap = 21
	MemWriteProt  = 22
	MemReadProt   = 23
	MemFetchProt  = 24
)

// Uc wraps a single Unicorn engine. Callbacks dispatch through a package-global active
// engine (one SEP instance), which keeps the cgo boundary free of Go-pointer passing.
type Uc struct {
	h            *C.uc_engine
	OnCode       func(addr uint64, size uint32)
	OnMemInvalid func(typ int, addr uint64, size int, val int64) bool
	OnMem        func(typ int, addr uint64, size int, val int64)
	OnIntr       func(intno uint32)
	OnMMIORead   func(addr uint64, size int) uint64
	OnMMIOWrite  func(addr uint64, size int, val uint64)
}

var (
	gMu sync.Mutex
	gUc *Uc
)

// NewARM opens a little-endian 32-bit ARM Unicorn engine.
func NewARM() (*Uc, error) {
	u := &Uc{}
	if e := C.uc_open(C.UC_ARCH_ARM, C.UC_MODE_ARM, &u.h); e != C.UC_ERR_OK {
		return nil, ucErr(e)
	}
	return u, nil
}

func ucErr(e C.uc_err) error {
	return fmt.Errorf("unicorn: %s (err %d)", C.GoString(C.uc_strerror(e)), int(e))
}

func (u *Uc) Close() {
	if u.h != nil {
		C.uc_close(u.h)
		u.h = nil
	}
}

func (u *Uc) MemMap(addr, size uint64, prot int) error {
	if e := C.uc_mem_map(u.h, C.uint64_t(addr), C.uint64_t(size), C.uint32_t(prot)); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

func (u *Uc) MapRWX(addr, size uint64) error { return u.MemMap(addr, size, int(C.UC_PROT_ALL)) }

// MapHostRAM maps `size` bytes of fresh, zeroed, host-backed RWX RAM at guest `addr` and
// returns the host backing pointer. The SAME backing can then be aliased at a second guest
// address with MapHostRAMAlias — which is how the real SEP DRAM is reachable both at a low
// 32-bit alias (MMU off) and at its canonical 36-bit base 0x8_00000000 (MMU on, via LPAE).
// The backing is C-allocated (stable for the engine's lifetime, not moved by Go's GC).
func (u *Uc) MapHostRAM(addr, size uint64) (unsafe.Pointer, error) {
	ptr := C.calloc(1, C.size_t(size))
	if ptr == nil {
		return nil, fmt.Errorf("unicorn: calloc 0x%x failed", size)
	}
	if e := C.uc_mem_map_ptr(u.h, C.uint64_t(addr), C.uint64_t(size), C.uint32_t(C.UC_PROT_ALL), ptr); e != C.UC_ERR_OK {
		C.free(ptr)
		return nil, ucErr(e)
	}
	return ptr, nil
}

// MapHostRAMAlias maps existing host backing `ptr` (as returned by MapHostRAM) at a second
// guest `addr`, so both guest ranges read and write the same physical bytes — the SEP's
// hardware DRAM aliasing. `size` should match the original mapping.
func (u *Uc) MapHostRAMAlias(addr, size uint64, ptr unsafe.Pointer) error {
	if e := C.uc_mem_map_ptr(u.h, C.uint64_t(addr), C.uint64_t(size), C.uint32_t(C.UC_PROT_ALL), ptr); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

func (u *Uc) MemWrite(addr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if e := C.uc_mem_write(u.h, C.uint64_t(addr), unsafe.Pointer(&data[0]), C.uint64_t(len(data))); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

func (u *Uc) MemRead(addr uint64, n int) ([]byte, error) {
	b := make([]byte, n)
	if n == 0 {
		return b, nil
	}
	if e := C.uc_mem_read(u.h, C.uint64_t(addr), unsafe.Pointer(&b[0]), C.uint64_t(n)); e != C.UC_ERR_OK {
		return nil, ucErr(e)
	}
	return b, nil
}

func (u *Uc) regWrite(id C.int, val uint64) error {
	v := C.uint64_t(val)
	if e := C.uc_reg_write(u.h, id, unsafe.Pointer(&v)); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

func (u *Uc) regRead(id C.int) uint64 {
	var v C.uint64_t
	C.uc_reg_read(u.h, id, unsafe.Pointer(&v))
	return uint64(v)
}

// ReadCPReg reads an ARM CP15 coprocessor register by its (cp, is64, sec, crn, crm, opc1, opc2)
// encoding — used to read the current context's LPAE TTBR0/TTBR1/TTBCR for VA->PA translation.
func (u *Uc) ReadCPReg(cp, is64, sec, crn, crm, opc1, opc2 uint32) (uint64, error) {
	var out C.uint64_t
	e := C.read_cpreg(u.h, C.uint32_t(cp), C.uint32_t(is64), C.uint32_t(sec),
		C.uint32_t(crn), C.uint32_t(crm), C.uint32_t(opc1), C.uint32_t(opc2), &out)
	if e != C.UC_ERR_OK {
		return 0, ucErr(e)
	}
	return uint64(out), nil
}

func (u *Uc) SetPC(v uint64) error   { return u.regWrite(C.int(C.UC_ARM_REG_PC), v) }
func (u *Uc) PC() uint64             { return u.regRead(C.int(C.UC_ARM_REG_PC)) }
func (u *Uc) SetSP(v uint64) error   { return u.regWrite(C.int(C.UC_ARM_REG_SP), v) }
func (u *Uc) SetCPSR(v uint64) error { return u.regWrite(C.int(C.UC_ARM_REG_CPSR), v) }
func (u *Uc) SetLR(v uint64) error   { return u.regWrite(C.int(C.UC_ARM_REG_LR), v) }
func (u *Uc) SetSPSR(v uint64) error { return u.regWrite(C.int(C.UC_ARM_REG_SPSR), v) }

// SetReg writes one of the named ARM registers (r0..r12, sp, lr, pc, cpsr).
func (u *Uc) SetReg(name string, v uint64) error {
	for _, r := range armRegs {
		if r.name == name {
			return u.regWrite(r.id, v)
		}
	}
	return fmt.Errorf("unicorn: unknown register %q", name)
}

var armRegs = []struct {
	name string
	id   C.int
}{
	{"r0", C.int(C.UC_ARM_REG_R0)}, {"r1", C.int(C.UC_ARM_REG_R1)}, {"r2", C.int(C.UC_ARM_REG_R2)}, {"r3", C.int(C.UC_ARM_REG_R3)},
	{"r4", C.int(C.UC_ARM_REG_R4)}, {"r5", C.int(C.UC_ARM_REG_R5)}, {"r6", C.int(C.UC_ARM_REG_R6)}, {"r7", C.int(C.UC_ARM_REG_R7)},
	{"r8", C.int(C.UC_ARM_REG_R8)}, {"r9", C.int(C.UC_ARM_REG_R9)}, {"r10", C.int(C.UC_ARM_REG_R10)}, {"r11", C.int(C.UC_ARM_REG_R11)},
	{"r12", C.int(C.UC_ARM_REG_R12)}, {"sp", C.int(C.UC_ARM_REG_SP)}, {"lr", C.int(C.UC_ARM_REG_LR)}, {"pc", C.int(C.UC_ARM_REG_PC)},
	{"cpsr", C.int(C.UC_ARM_REG_CPSR)},
}

// Reg reads one of the named ARM registers (r0..r12, sp, lr, pc, cpsr).
func (u *Uc) Reg(name string) uint32 {
	for _, r := range armRegs {
		if r.name == name {
			return uint32(u.regRead(r.id))
		}
	}
	return 0
}

// RegLine is a compact one-line register snapshot for watch logging.
func (u *Uc) RegLine() string {
	return fmt.Sprintf("r0=%08x r1=%08x r2=%08x r3=%08x r12=%08x sp=%08x lr=%08x",
		u.Reg("r0"), u.Reg("r1"), u.Reg("r2"), u.Reg("r3"), u.Reg("r12"), u.Reg("sp"), u.Reg("lr"))
}

func (u *Uc) RegDump() string {
	s := ""
	for i, r := range armRegs {
		s += fmt.Sprintf("%-4s=%08x ", r.name, uint32(u.regRead(r.id)))
		if i%4 == 3 {
			s += "\n"
		}
	}
	return s
}

// HookCodeAll fires OnCode for every instruction.
func (u *Uc) HookCodeAll() error {
	var h C.uc_hook
	if e := C.add_code(u.h, &h, C.uint64_t(1), C.uint64_t(0)); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

// HookMemInvalid fires OnMemInvalid for any unmapped read/write/fetch.
func (u *Uc) HookMemInvalid() error {
	var h C.uc_hook
	if e := C.add_meminv(u.h, &h); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

// HookMem fires OnMem for every read/write in [begin,end].
func (u *Uc) HookCode(begin, end uint64) error {
	var h C.uc_hook
	if e := C.add_code(u.h, &h, C.uint64_t(begin), C.uint64_t(end)); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}
func (u *Uc) HookMem(begin, end uint64) error {
	var h C.uc_hook
	if e := C.add_mem(u.h, &h, C.uint64_t(begin), C.uint64_t(end)); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

// FlushTB drops the translation-block cache so runtime-added code hooks fire on already-executed code.
func (u *Uc) FlushTB() error {
	if e := C.flush_tb(u.h); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

// Start runs emulation; registers this engine as the active callback target.
func (u *Uc) Start(begin, until, timeout, count uint64) error {
	gMu.Lock()
	gUc = u
	gMu.Unlock()
	e := C.uc_emu_start(u.h, C.uint64_t(begin), C.uint64_t(until), C.uint64_t(timeout), C.size_t(count))
	if e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

func (u *Uc) Stop() { C.uc_emu_stop(u.h) }

//export goCodeHook
func goCodeHook(uc *C.uc_engine, addr C.uint64_t, size C.uint32_t, user unsafe.Pointer) {
	if gUc != nil && gUc.OnCode != nil {
		gUc.OnCode(uint64(addr), uint32(size))
	}
}

//export goMemInvalidHook
func goMemInvalidHook(uc *C.uc_engine, typ C.int, addr C.uint64_t, size C.int, val C.int64_t, user unsafe.Pointer) C.int {
	if gUc != nil && gUc.OnMemInvalid != nil {
		if gUc.OnMemInvalid(int(typ), uint64(addr), int(size), int64(val)) {
			return 1
		}
	}
	return 0
}

//export goMemHook
func goMemHook(uc *C.uc_engine, typ C.int, addr C.uint64_t, size C.int, val C.int64_t, user unsafe.Pointer) {
	if gUc != nil && gUc.OnMem != nil {
		gUc.OnMem(int(typ), uint64(addr), int(size), int64(val))
	}
}

// HookIntr fires OnIntr for CPU exceptions (undefined instr, SVC, aborts, IRQ/FIQ, etc.).
func (u *Uc) HookIntr() error {
	var h C.uc_hook
	if e := C.add_intr(u.h, &h); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

//export goIntrHook
func goIntrHook(uc *C.uc_engine, intno C.uint32_t, user unsafe.Pointer) {
	if gUc != nil && gUc.OnIntr != nil {
		gUc.OnIntr(uint32(intno))
	}
}

// MapMMIO maps a peripheral window whose reads/writes dispatch to OnMMIORead/OnMMIOWrite,
// so SEP hardware (TRNG/AES/PKA/mailbox) can be modeled with real register behavior rather
// than backed by dead RAM. The callbacks receive the absolute guest address.
func (u *Uc) MapMMIO(base, size uint64) error {
	if e := C.add_mmio(u.h, C.uint64_t(base), C.uint64_t(size)); e != C.UC_ERR_OK {
		return ucErr(e)
	}
	return nil
}

//export goMMIORead
func goMMIORead(addr C.uint64_t, size C.int) C.uint64_t {
	if gUc != nil && gUc.OnMMIORead != nil {
		return C.uint64_t(gUc.OnMMIORead(uint64(addr), int(size)))
	}
	return 0
}

//export goMMIOWrite
func goMMIOWrite(addr C.uint64_t, size C.int, val C.uint64_t) {
	if gUc != nil && gUc.OnMMIOWrite != nil {
		gUc.OnMMIOWrite(uint64(addr), int(size), uint64(val))
	}
}
