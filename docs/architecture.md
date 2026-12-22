# How the A9 Secure Enclave boots

Reference for the firmware CONCLAVE runs: `sepos.n69u` from iOS 15.8.8 (19H422), iPhone8,4,
`AppleSEPOS-1869.120.9`. Offsets apply to that build only.

## The image

The A9's SEP is a 32-bit ARMv7 core. Apple Silicon cannot execute AArch32, which is why
CONCLAVE runs it on Unicorn instead of Hypervisor.framework.

| File offset | Contents |
|---|---|
| `0x000000` | boot monitor and L4 microkernel, raw ARM code |
| `0x0A0000` | 13 SEP apps, each a 32-bit Mach-O |
| `0x239000` | component directory, 14 records of `0x84` bytes |
| `0x23A000` | the SEPOS root task, a Mach-O with entry `0xA010` |

The apps are SEPD, AESSEP, dxio, entitlement, skg, sars, ARTM, xART, scrd, pass, sks, sbio
and sse. `sks`, at `0x116000`, is the keystore that `keybagd` depends on.

## Reset

The core starts at address 0 with the MMU off. The reset vector branches to `0x30` and then
`0x1000`, which sets SVC mode, programs SCTLR, enables the FPU and calls the monitor.
SEPROM has already left a handoff structure in memory; `sep/seprom.go` builds it.

The same DRAM is visible at `0x0` before the MMU is on, at `0x8_00000000` cached, and at
`0x88_00000000` uncached.

## Boot-info message

The kernel does not take boot arguments in registers. It reads one 64-bit message from the
mailbox and treats it as a pointer to a shared-memory block:

| Field | Encoding |
|---|---|
| type | `W0 & 0xFF`, must be `0xFE` |
| block size | `(W0 >> 4) & 0x0FFFF000` |
| physical base | `W1 << 12` |

The block starts with up to 256 entries of 16 bytes: tag, size, offset and an unused word.
Entries must be sorted, must not overlap, and cannot use the first page. A zero size or offset
ends the list.

## Mailbox

The application processor and the SEP exchange 8-byte frames:

```
 63            32 31    24 23    16 15     8 7       0
+----------------+--------+--------+--------+---------+
|      data      | param  | opcode |  tag   | endpoint|
+----------------+--------+--------+--------+---------+
```

Registers on the application-processor side, relative to `0x20DA00000`:

| Offset | Register | Meaning |
|---|---|---|
| `0x0044` | CPU_CTRL | bit 4 starts the SEP |
| `0x4008` | INBOX_CTRL | bit 17: inbox empty, safe to send |
| `0x4010` | INBOX_DATA | 64-bit write, sends a frame |
| `0x4020` | OUTBOX_CTRL | bit 17: outbox empty |
| `0x4038` | OUTBOX_DATA | 64-bit read, takes a frame |

Endpoint `0x00` is control, `0xFD` is discovery and `0xFE` is the loader. The SEP announces
each service with two discovery frames: opcode 0 gives its id and four-character name, and
opcode 1 gives its buffer sizes. iOS then publishes a device for the matching driver.

## Peripherals

| Address | Block | Model |
|---|---|---|
| `0x20D200000` | command/status block used in endpoint bring-up | reports completion |
| `0x20D300000` | AES engine | status and transport; output is a stand-in |
| `0x20D500000` | random number generator | AES-256-CTR generator with a fixed key |
| `0x20DA00000` | mailbox, interrupts and timer | modeled |
| `0x20DE60000` | key feature configuration | fixed values |
| `0x210200000` | fuses and chip identity | fixed values |

The root task polls `0x20D200004` until bits 7:4 read 4. Without a model there it waits forever
and never announces an endpoint.
