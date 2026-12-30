# Firmware Inventory — Offline Extracts (2026-12-28)

Zero-console-risk companion to the post-plan surface audit (`AGENT-EXECUTION-PLAN.md` Step 8).
All files live in `kai-local/firmware/`; sources are the SystemDump NSOs, extracted offline.

## Extraction recipe (reusable)

SystemDump `exefs/main` files are standard NSO0 with LZ4-compressed segments:
`flags@0xC`, text `(file@0x10, mem@0x14, size@0x18)`, ro `(file@0x20, mem@0x24, size@0x28)`,
rw `(file@0x30, mem@0x34, size@0x38)`, bss@0x3C, compressed sizes `@0x60/64/68`.
Cross-check: `file(text) + comp(text) = file(ro)`, `file(ro) + comp(ro) = file(rw)`.
Decompress with LZ4 block format. Working (py3-patched) extractor: `/tmp/opencode/fw/nxo64.py`
(based on `Documentation/Atmosphere/utilities/nxo64.py`).

- `host1x` (`host1x__0722cca06a97cee37b89a935c8c15c3a/exefs/main`): image 0x8e2e0 B
  — text (file 0x107, mem 0, size 0x2415c), ro (file 0x1782b, mem 0x25000, size 0x86f4),
  rw (file 0x1bd3f, mem 0x2e000, size 0x602e0). The five firmware blobs + the 24-byte
  record table sit in **rw** (rw offset = image offset − 0x2e000).
- `audio` (`audio__c0c40a7aa692a41bd4a0ae7ba8ce7335/exefs/main`): image 0x6f59e0 B
  — text (file 0x106, size 0x1d1edc), ro (file 0x1149a0, mem 0x1d2000, size 0x508dc8),
  rw (file 0x5a9dc0, mem 0x6db000, size 0x1a9e0).

## host1x embedded blobs (record table at image 0x8e200, five 24-byte records)

| File | Image offset | Size | Entropy | Notes |
|---|---|---|---|---|
| `nvhost_vic050.fw` | 0x31000 | 0x2000 | 3.898 | **Plaintext Peregrine RV64C.** Disassembled (llvm-objdump, triple riscv64): `a009` = `c.j` forward, then `li ra/sp/gp/tp/t0, 0` — **byte- and instruction-identical to the live retail GSP scheduler prologue** from `gsp-dump-7802.bin` IMEM[0..] (`0093a009 01130000 01930000 02130000`). |
| `nvhost_vic050.desc` | 0x33000 | 0x200 | 0.914 | All-zero in the first words (empty descriptor). |
| `nvhost_nvenc081.fw` | 0x34000 | 0x10000 | 5.692 | **Plaintext Falcon image**: magic `0x000010de`, version 1, header words `0000f700 00000100 00000200 0000f500`, `0xa5a5a5a5` padding — standard nvgpu falcon ucode container. |
| `nvdec_t239_c_prod.fw` | 0x44000 | 0x4a000 (296 KiB = 303,104 B) | 7.908 | **Encrypted confirmed**: "NVDA" magic then all-zero header words; entropy 7.908 = ciphertext. Booted by host1x into the EL3-locked GSC carveout `0x80c00000` (spl:nv cmd 6000(1); never CPU-read — see audit). |
| `nvhost_nvdec053_desc_prod.bin` | 0x8e000 | 0x200 | 1.298 | Descriptor, first word `0x00000005`. |

SHA-256 (all in `kai-local/firmware/`):
- `nvhost_vic050.fw` `0ff7d00d6e34c00afe4a32d8670b405103f1edaeb483509476e81c995e9ca88b`
- `nvhost_vic050.desc` `85eb4e78a007701c5825b6401eb8fdf38258545146984e63c066a875dbfba204`
- `nvhost_nvenc081.fw` `eca4b0ae92d2073cef0ad42eca30219aadafbe86bf2ee8b3466971c1fe376385`
- `nvdec_t239_c_prod.fw` `74c205b99867b39c09ee89a1f383c1d466fe2b1e4231bbe898ab0b27660813b8`
- `nvhost_nvdec053_desc_prod.bin` `04c1951095935bb39299fd2b67547cda55743b067a4a15e6f9dcb926b279eb9c`
- `AdspOs0.bin` `d93197a41259ade66e2168fca24f33fbcb59c5ed6608587ffc7a96cd900bd477`

## System-wide sweep (2026-12-28, rev 2 — full signature set, all 65 modules decompressed)

All 65 SystemDump `exefs/main` files were decompressed (standard NSO0 + LZ4 recipe above) and
scanned for `NVDA`, `NVGI`, `RFRD`, falcon `0x10de`, and the Peregrine prologue. *(Rev-1 note:
the first sweep measured entropy only on the first 8–16 KiB after each signature — i.e. the
mostly-zero wrapper headers — and missed the payloads; every hit below is verified on the
payload.)* Complete, verified classification:

**Real firmware containers (8 KiB zero-heavy "NVDA" wrapper header + payload — do not classify
by header entropy!):**
- `usb.gen2` **@0xf0000**: **encrypted XUSB firmware, 0x29004 B (167,940 B), carved as
  `xusb_firmware.enc.bin`** — wrapper `0xf0000..0xf1fff` (mostly zeros), `NVGI` header
  `0xf2000..0xf2fff` (`4e564749` + size `0x24ce`), `0xff` pad `0xf3000..0xf3fff`, then
  `RFRD` @0xf4000 (`0x00200001`, size field `0x26a00`, field `0xd9600`) with ent-7.970
  ciphertext `0xf4000..0x119003` (zeros resume at `0x119004`). Whole-container entropy 7.650.
- `tsec.autogen` **@0x2f104**: **encrypted TSEC firmware, 0x2f01c B (192,540 B), carved as
  `tsec_firmware.enc.bin`** — mostly-zero 8 KiB wrapper `0x2f104..0x31103`, payload
  `0x31104..0x5e120` at ent 7.985, zeros after. Delivered to the EL3-locked `0x80d00000` GSC.
- `host1x` **@0x44000**: `nvdec_t239_c_prod.fw` (encrypted, above).
- `nvservices`: the **GA10F GPU ucodes (acr-gsp, automatic-scheduler, gpmu, fecs, gpccs)** are
  embedded/encrypted in its image but use **no NVDA magic**, so a signature scan cannot see
  them — they were already captured byte-for-byte via the carveout/WPR2 dumps (`decrypted_debug/`
  for the debug set; production ucode in the carveout head).

**"NVDA" string literals (not firmware):** `tsec.autogen` @0x23200 (`.rodata` literal
"NVDA\0\0" + `0x270a` + "RoModule::RelocatePltRe…" before unwind tables at 0x27200..0x2b200);
`host1x` @0x2524b (format-string blob: "supported\0NVDA\0-0X+0X 0X-0x+0x 0x\0").

**Falcon `0x10de` = NVIDIA's PCI vendor ID in device tables (not ucode headers):**
`gsv1` @0x258c9c / `gsv3` @0x25839c / `gsv4` @0x1fd684 / `adraw` (byte-identical 8-word data
sequence in all four), `bsdsocket` @0x272611 / `es` @0x139179 / `imf` @0x160959 / `chat`
@0x1fd7948+ (64-bit device-table entries carrying vendor `0x10de`).

**Final verdict:** plaintext embedded engine firmware exists only in **host1x** (VIC + NVENC,
extracted) and **audio** (AdspOs0, extracted). Encrypted embedded firmware: **host1x NVDEC,
tsec.autogen (extracted as ciphertext), usb.gen2 XUSB (extracted as ciphertext)**, plus the
nvservices GPU ucodes (captured via carveout dumps). No module beyond these embeds engine
firmware; none of the ciphertext is decryptable offline. `jpegdec` embeds no NVJPG firmware in
its static image.

## audio AdspOs0 (ARM32 + Thumb-2, full image)

- The ADSP OS firmware is **plaintext inside `audio/exefs/main` .rodata** — no donor needed.
- **Carved as `AdspOs0.bin`: image `0x1da81c..0x60f81c`, exactly 0x435000 B (4,411,392 B = 4.21 MiB).**
  Base and size verified from the audio module's own disassembly (`0x71184`, `0x71684`, `0xc92c0`,
  `0xd2124` → `bl 0x7f940`): the blob is delivered by direct `adrp x1, 0x1da000; add x1, x1, #0x81c`
  with `mov w2, #0x5000; movk w2, #0x43, lsl #16` (size 0x435000).
- Boundary evidence: `0x1da81c` opens with the **ARM32 exception vector table** (`ea000013` = `b +0x54`,
  then 7× `eafffffe` = `b .`), followed by Cortex-A9 startup (`mcr p15`/`dsb`/`isb`) boot code; the
  region ends at `0x60f81c` where a zero pad meets the next structured table (`68 02 00 00 d4 ff ff ff …`).
  The image spans the vector table + startup + the Thumb-2 section (from `0x1dc000`) + all firmware
  `.rodata/.data` incl. the **AES tables at `0x1fb950`** (Rcon bytes `01 02 04 08 10 20 40 80 1b 36…`)
  and DSP tables through `0x60f81c`.
- Entropy 6.857. SHA-256 `d93197a41259ade66e2168fca24f33fbcb59c5ed6608587ffc7a96cd900bd477`.
- *(Correction note: an earlier carve here was `0x1dc000..0x1fae00` (126,464 B) — only ~2.9% of the
  real image; it missed the vector table/startup at the front and ~4.08 MiB of data at the back. The
  "unrelocated image, no pointer table" explanation was wrong: there is no pointer table for the
  firmware at all — it is passed by direct ADRP+ADD. The `0x657e0` name table (`0x613ed0`, stride
  0x58, inline names incl. "AdspOs0" → 0x00a00000) is for ADSP IOVA memory-region allocations,
  not firmware pointers.)*
- The audit's cited Thumb-2 bytes reproduce exactly at 0x1e2000 / 0x1e5000 in the decompressed image.
