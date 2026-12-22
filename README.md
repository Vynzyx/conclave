<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="assets/banner-dark-still.svg">
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: light)" srcset="assets/banner-light-still.svg">
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img src="assets/banner-light.svg" width="100%" alt="Conclave">
</picture>

A faithful emulator for the Apple A9 Secure Enclave Processor, built to be embedded in a
larger virtual iPhone. CONCLAVE runs the real, unmodified SEPOS on an emulated 32-bit ARM
core and models the hardware around it. The firmware runs
unmodified; the CPU and the peripherals are emulated.

The A9 is used because its firmware keys are public and its SEP is 32-bit, which Unicorn
can run. That makes the whole boot chain reachable for offline research.

## What it models

- The SEP DRAM carveout, including its cached and uncached 36-bit aliases
- SEPROM handoff, the LPM boot gate and the AP boot-info message
- Exception vectors, LPAE tables and the MMU bring-up the firmware performs itself
- TRNG, AES/PKA apertures and the AKF mailbox register semantics
- The crypto/security peripheral at `0x20d200000` that unblocks endpoint advertise

The AES engine is modeled at the register level only. Its output is a stand-in, so key material
produced here is not what real hardware would produce.

[`docs/architecture.md`](docs/architecture.md) describes the firmware layout, boot and mailbox.

## Status

Development is on one target: iPhone8,4 (A9), iOS 15.8.x, SEP firmware `sepos.n69u`.

Working:

- Boots through SEPROM handoff, MMU enable, exception vectors and the SEP kernel/driver
  init, until the firmware rings the outbox doorbell during AKF mailbox setup.
- The root task completes endpoint bringup and emits its `ep=0xFD` endpoint ADVERTISE
  frames when run with `SEP_ADVPROBE=1`.
- The broker transport delivers those frames to an AP-side consumer on its own thread.

The keystore endpoint (`sks`) still stalls while encoding a record, so keystore requests from
iOS do not complete.

This is research code. Expect it to change, and expect it to depend on one firmware build.

## Requirements

- macOS on Apple Silicon
- Go 1.27 or newer
- Unicorn Engine: `brew install unicorn`

A decrypted SEPOS image is not included. Extract `sep-firmware.n69u.RELEASE.im4p` from an
iPhone8,4 19H422 IPSW and decrypt it with the public keys, or use the image from a
checkm8-era dump:

```
~/.ipswlab/extracted/iPhone8,4/19H422/sep/sepos.n69u.decrypted.bin
```

`SEP_IMAGE` points the tools and tests at a different file.

## Build

```bash
make build
```

## Run

```bash
./bin/septest -image ~/.ipswlab/extracted/iPhone8,4/19H422/sep/sepos.n69u.decrypted.bin
```

`septest` boots the SEP in isolation and traces the first instructions, memory accesses and
MMIO windows. Useful flags:

| Flag | Meaning |
|---|---|
| `-count N` | instruction budget before a clean stop |
| `-v N` | log the first N instructions |
| `-sample N` | log the PC every N instructions |
| `-fixedrng` | deterministic TRNG, for repeatable traces |
| `-probemap` | check which high physical addresses Unicorn can map |

## Embed

```go
m, err := sep.NewMachine(sep.Config{Image: sep.DefaultImage()})
if err != nil { ... }
defer m.U.Close()
m.OnDoorbell = func(_ *sep.Machine, off, _ uint64) { ... }
err = m.Run(8_000_000)
```

`sep.Broker` runs a machine on a dedicated thread and turns the mailbox frames into a
channel of `OutFrame` values. [EIDOLON](https://github.com/Vynzyx/eidolon) uses this to
serve the AP's `AppleSEPManager` traffic.

## Tests

```bash
go test ./...          # boot tests skip when the image is missing
SEP_IMAGE=... go test  # full run
```

`TestMachineBootReachesMailboxInit` is the regression anchor. `TestSEPAdvertises` and
`TestBrokerDeliversAdvertise` need `SEP_ADVPROBE=1` and a real image.

## Layout

```
sep/            machine, peripherals, SEPROM handoff, Unicorn core, broker
cmd/septest     standalone trace harness
docs/           firmware and boot reference
```

## Notes

`libunicorn` and the Homebrew paths are the only host dependencies. The cgo flags assume
the standard Homebrew prefix (`/opt/homebrew`). On a different prefix, set `CGO_CFLAGS`
and `CGO_LDFLAGS`.

## Credits

Unicorn Engine (GPL-2.0) runs the ARM core. The firmware layout was mapped from a live
SEP. The key-block registers follow the public contract in
[Inferno](https://github.com/ChefKissInc/Inferno)'s SEP model. [EIDOLON](https://github.com/Vynzyx/eidolon) is the consumer and its SEP bridge.

SEPOS is Apple's and is not included.

## License

GPL-2.0, because CONCLAVE links Unicorn. See [`LICENSE`](LICENSE).
