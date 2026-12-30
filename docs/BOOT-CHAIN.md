# Switch 2 boot chain

Started 2026-12-26. What the fuses say about how this console checks its boot
code, and how to find out the rest. Fuse names come from
https://switchbrew.org/wiki/Switch_2:_Fuses, which was taken from the Tegra234
fskp, so they may not all mean the same on Tegra239. "Shown" means read on the
console; "inferred" means taken from a name and not tested.

The values are in `kai-local/audit/fuse-dump.txt` (private: it also holds the
chip's unique ID at `+0x200..0x218` and OdmId at `+0x408/0x40c`; do not copy
those here). Reading method: `FUSE-DUMP`, see `NVKERNEL-DMA-AND-MMIO-AUDIT.md`.

## What the fuses show

| Offset | Name | Value | Meaning |
|---|---|---|---|
| `+0x100` | ProductionMode | 1 | retail part (shown) |
| `+0x1a0` | SecurityMode | 1 | secure boot on (shown) |
| `+0x164..0x180`, `+0x65c..0x678` | PublicKeyHash | set, 512 bits | hash of boot key 0 (shown) |
| `+0x920..0x95c` | PkcPubkeyHash1 | set, 512 bits | hash of boot key 1 (shown) |
| `+0x960..0x99c` | PkcPubkeyHash2 | set, 512 bits | hash of boot key 2 (shown) |
| `+0x9a0` | RevokePkH0 | 1 | key 0 revoked (inferred) |
| `+0x9a4` | RevokePkH1 | 0 | key 1 not revoked (inferred) |
| `+0x520..0x52c` | SysFwRatchet0-3 | 0 | |
| `+0x530` | CcplexUcodeFieldRatchet | 0 | |
| `+0x534` | Mb1FieldRatchet | 0 | |
| `+0xbd4` | PscBlFieldRatchet | `0x7f` | PSC bootloader at level 7 (inferred) |
| `+0x540` | IntegrityCheckEnable | 1 | |
| `+0x1c8` | ReservedOdm0 | `0x12` | Nintendo's use, unknown; final (`OdmLock` `+0x108` = `0xf` locks ReservedOdm0-3) |
| `+0x1d8..0x1e4` | ReservedOdm4-7 | 0 | ratchet fuses (anti-downgrade), none burned |
| `+0x1c0` | BootDevSelect / IgnoreBootDevStraps / SwReserved (+ upper bits) | `0x00e8004a` | read 2026-12-28 (one-word donor, no crash). [2:0] = 2: boot device code (the console boots eMMC; on TX1 2 meant SPI, so the T239 encoding differs); bit 3 = 1: **boot-device straps ignored**; bits 4-5 = 0; bit 6 = 1 (Switch 1 layout: forced-RCM two-button mode); bit 7 = 0; bits 19, 21, 22, 23 = 1, and on T194 bit 23 = **RCM disabled** (unconfirmed for T239) |
| `+0x268` | BootSecurityInfo | `0x21d` (low 14 bits) | bits [2:0] = 5 = XMSS, bit 3 SBK on, bit 9 OEM key valid (Orin layout; XMSS shown independently below) |
| `+0x298`, `+0x590` | Apb2JtagDisable, Usb2NvJtagDisable | 1, 1 | debug paths off |

Not read yet (outside the FUSE-DUMP allow-list): `+0x2e4` (DebugAuthentication).
Read it as a single word per run; never write this page. One-word donor
(used for `+0x1c0`):
`make FUSE_ONLY=<offset>` in `programs/donors/svc-lifetime` (output
`build-fuse-<offset>/svc-lifetime.nso`), installed as `/kaihen/bin/donors/svc-lifetime.nso`
and run with gpu-cmpt-probe `FUSE-DUMP`. Decode `+0x1c0`: bits [2:0] boot device
select, bit 3 IgnoreBootDevStraps, bits [7:4] SwReserved (Switchbrew, from Tegra234).

The three hashes differ from each other and share no word. Together with the
revoke bits this suggests: key 0 was the first boot key, it is revoked, and the
boot ROM now accepts key 1. Not known: whether key 0 was revoked at the factory
or by an update, and whether other consoles have the same hashes.

## Secret key fuses exist but are read-locked (2026-12-26)

The T234 fskp fuse layout (switchbrew.org/wiki/Switch_2:_Fuses) names explicit
key fuses in the tail of the physical block: `SecureBootKey` (256 bits),
`SecureBootKeyTag`, `Kdk0` (+tag), `OemK1` (+tag), `OemK2` (+tag),
`EndorseKey` (+tag), `EvitaIdk` (+tag), `OemFuseIv` (+tag), `FkddSk`/`FkddAk`
(+tags). None of them has an MMIO address in that table.

This console runs `SecurityMode = 1`, which per the same source "acts as a lock
for all manufacturing fuses, and prevents them from being read". The FUSE-DUMP
walk confirmed the shape: every non-secret word reads fine, and reads crash
starting at `0x9c8` (after readable `OptEmcDisable` `0x9c0` = 0 and zero words
`0x9c0/0x9c4`), again at `0x9d8`. The walk was stopped there — the remaining
groups of `0x9d8..0xbcc` would crash the same way. The earlier keepout
crashes (`0x4d8`, `0x5a4`, `0x9bc`) are the same mechanism.

Consequence: the boot ROM's symmetric key is almost certainly fused, but not
CPU-readable on a retail part. The 7,200-decrypt brute force over every
readable fuse word (AES-128/256, ECB/CBC/CTR, four word orders, against the
BCT body and both payload heads) found no key. Offline decryption of the boot
loaders is closed unless key material surfaces from outside the console
(fskp leak, test-key scenario, or a firmware/Decomp key recovery).

## Boot partitions (dumped 2026-12-26)

`programs/system-dumper` read BIS 0 and BIS 10 through HEN's FS root without an
error. Files: `kai-local/audit/bis0.bin`, `bis10.bin` (private), 32 MiB each.
SHA-256: bis0 `8a4bc75055397c5b1066cc421912a852ce9ff7b4ea24d2de34acd28bc8cbff54`,
bis10 `e71ba6e45ff78f1bdfbb3c2cf18267f945ffa1548429424f4776cbda8569f0e6`.

Full REA + byte-level pass of 2026-12-26 (REA evidence IDs `ev_030c1a66…`/`ev_943f0bdc…`
architecture candidates, `ev_f7697ced…`/`ev_274369f6…` entropy maps):

| Offset | Marker | Content (observed unless noted; Tegra234 naming inferred) |
|---|---|---|
| `0x00000` | `BCTB` @0, dup @`0x1210` | boot ROM BCT. **Corrected 2026-12-28:** `+0x04` SHA-512 of `0x44..0x2000`; `+0x44` XMSS public key (64 bytes in a 384-byte slot, hashes to `PkcPubkeyHash1`); `+0x1c4` SHA-512 of the signed range `0x1200..0x2000`; `0x204..0xd08` plaintext XMSS signature (leaf 2704). Only `0xd14..0xf14` (512 B) and parts of `0x1200..0x2000` may still be ciphertext. See "XMSS boot signatures" |
| `0x1e000` | `NVDA` | MB1 blob header |
| `0x1f400` | `MB1B`, dup @`0x1fee0` | words: `0x74b50` (payload length: the stored-payload SHA-512 covers `0x20000..0x94b50`), `0x50000000`, `0x50000000` (candidate load/entry, inferred), `0x70000` (= payload size `0x20000..0x90000`, exact match) |
| `0x20000` | timestamp `20260813131823` (plaintext) | MB1 payload start; ciphertext from `0x20030` |
| `0x9e000` | `NVDA` | PSC bootloader blob header |
| `0x9f400` | `PSCB`, dup @`0x9fee0` | words: `0x14500` (payload length: digest covers `0xa0000..0xb4500`, which is also the length of `bl_1`), `0x120000`, `0x120400` (candidate addresses, inferred), `0x80000` (= `0xa0000..0x120000`) |
| `0xa0000` | timestamp `20260813131751` (plaintext) | PSC-BL payload start; ciphertext after |
| `0xc0000` | `NVDA`, `MBCT` @`0xc1400`, dup @`0xc1ee0` | MBCT blob (not identified in BOOT-CHAIN before): words `0x46d3`, `0x40040000` (candidate address, inferred); payload `0xc2000..0xc6700` ciphertext |
| `0x103023` | single byte `0x01` | the only nonzero byte in `0xc66d3..0x104000` (corrected 2026-12-28; earlier read as a 0x40-byte footer); meaning unknown |
| `0x104000` | first differing page | package2: u32 LE total length (`0x43ec48` bis0 = `081b`, `0x432c48` bis10 = `0819`), then ciphertext. See "Package2 container" |
| `0x110000` | `55 aa 82 82…` (not ASCII) | inside package2 ciphertext, not a boundary |
| `0x180d70` | `MB2E` — **bis0 only** | chance, not a marker (corrected 2026-12-28): 1,780 four-character `[A-Z0-9]` strings in the 081b package vs ~1,740 expected for random bytes |

Every payload region is AES-uniform ciphertext: 64 KiB samples have entropy
7.994–7.998 and reduced chi-square 0.86–1.09 (uniform); no LZ4/zstd/xz/gzip/LZMA
magic anywhere; zero ARM64 `ret` and `paciasp` encodings in the full 32 MiB of
either file; no strings beyond the two timestamps and ciphertext noise. The
boot ROM decrypts these blobs with its own key; static disassembly of the raw
partitions is impossible without them.

The first 1 MiB is identical in BOOT0 and BOOT1 (identical up to `0x104000`).
`0x104000..0x540000` differs wholesale: 1084 of 1088 4 KiB pages differ, both
copies uniformly high-entropy. bis0's package ends `0x542c47`, bis10's
`0x536c47` — two different package builds, not a patch pair (the diff is not sparse).
**2026-12-28:** they are the two 23.0.0 packages, not old and new: bis0 holds `081b`'s
`package2_1`, bis10 holds `0819`'s (both `bl_1` identical). On Switch 1, `0819` is
BootImagePackage and `081b` BootImagePackageExFat; the 48 KiB size difference fits an
exFAT driver, but the Switch 2 naming is not confirmed.

## Which key the boot ROM uses (shown)

**SHA-512 of the 384 bytes at BCT `+0x44` equals PkcPubkeyHash1** (fuse words in
order, little-endian). The same 384 bytes are at `0x9eba0` in the PSC bootloader
header. Neither PublicKeyHash (key 0) nor PkcPubkeyHash2 (key 2) matches any
256/384/512/132/96-byte block in either partition. This agrees with key 0 being
revoked and key 2 being a spare, but does not prove it.

The 384-byte slot holds 64 non-zero bytes followed by zeros. **Resolved
2026-12-28:** they are an XMSS-SHA2_20_256 public key, root then seed (see
"XMSS boot signatures").

Search method: SHA-512, SHA3-512, SHA-256 and SHA3-256 of every 4-byte-aligned
block of 16..1024 bytes in the first 8 KiB and of common key sizes up to
`0xd0000`, against the three hashes in 16 word and byte orders.

## Which processes may open the boot partitions

Atmosphere 13.4 FS rules (`fssrv_access_control_bits.hpp`): BootPartition1Root
needs one of SystemUpdate, BisAllRaw or BootModeControl; BootPartition2Root one
of SystemUpdate or BisAllRaw. FullPermission covers all.

Checked all 90 NPDMs in `Documentation/SysDUmp/*/exefs/main.npdm` (the other 61
folders there are data archives). ACI flags & ACID flags:

- Only `ns` (`040000000000001f`) has one of these bits: SystemUpdate. As a donor
  it would have `fsp-srv` and `srepo:u`, and SVCs 0x01..0x29, 0x34/0x35,
  0x40..0x45, 0x51/0x52.
- No module has BisAllRaw or BootModeControl. `settings` has Calibration only.
- The KIPs (fs, loader, pm, sm, spl, ncm, boot) have no NPDM here.

HEN's FS root is used first because it needs no donor. If FS refuses it, an
`ns` donor is the fallback; Switch 2 FS may also check differently from
Atmosphere's version.

## Runtime remnant read: checked, denied (2026-12-26)

The header fields suggest MB1 runs at `0x50000000` and MBCT at `0x40040000`
(Tegra234 puts `0x40000000` on-chip SRAM; `0x120000` is probably inside the
security processor's own address space) — all below the DRAM base, which WPR1
pins at `0x80000000..0x380000000`. Reading a decrypted copy out of memory would
not need the boot ROM keys, but no route reaches it:

- `svcQueryMemoryMapping` (the FUSE-DUMP route) only maps a range that some
  module's KAC grants. The 111-range list (`MMIO-REACHABILITY.md`, all 90
  NPDMs, every range checked 2026-12-26) grants nothing at `0x120000`, nothing
  at all in `0x40000000..0x565fffff` (the only grant inside
  `0x40000000..0x5fffffff` is pcie `0x56600000..0x56e00000`, which touches no
  candidate), and not WPR1; the only entry near the candidates is the GPU
  carveout `0x82000000` (`nvkernel`, not a boot-stage address).
- FECS reads outside the SMMU's GPU windows return all-`f` and writes are
  dropped (`FECS-D11`/`D13`); the GPU route maps only own pages behind the SMMU.
  **Corrected 2026-12-28:** GPU-UNMAP/GPU-FREE/GPU-RACE do not show that the SMMU
  window closes. They read through a GPU virtual address, so the GPU page tables
  stopped them first. `GPU-GRANULE` tested the SMMU side on 2026-12-28: one registered
  4 KiB page exposes its whole 64 KiB block, and unregister closes it (see
  `NVKERNEL-DMA-AND-MMIO-AUDIT.md` §5.1).

A boot-scan donor probe was skipped on this result: every CPU attempt would be
denied and the GPU part depends on a capability that does not exist yet.

Kernel read/write would not reopen this either: KAC is only a software rule,
so a kernel bug could map any physical address, but the hardware protections
remain — the MC carveout/WPR configuration is locked by MB1/MB2 until reset
(holding the MC page does not make it writable), PSC and secure-firmware code
sits in carveouts EL1 cannot read, and MB1's on-chip SRAM is probably reused
after boot. Kernel R/W would reach only unprotected leftovers, a much smaller
prize. Reprogramming the firewalls from the MC page would also break the
standing rule never to write MC, PMC or fuse registers.

## Blob header layout and known-key test (2026-12-27)

The MB1B, PSCB and MBCT headers each come in two copies (`+0x1400`, `+0x1ee0`
of the blob). Seen in all three:

| Copy 1 | Copy 2 | Content |
|---|---|---|
| `+0x00` | `+0x00` | magic, size, addresses (table above) |
| `+0x30` | `+0x20` | 16 high-entropy bytes, different per copy |
| `+0x40` | `+0x30` | `00000000`, then 12 high-entropy bytes, different per copy |
| `+0x60` | `+0x50` | 64 bytes, **identical in both copies** (MBCT shown) |

Read as AES-GCM: tag (16), 96-bit IV (12), and a SHA-512 (64). The tag/IV reading
is inferred from the shape. **Corrected 2026-12-28:** the 64 bytes are the SHA-512
of the payload *as stored* (ciphertext), over `blob+0x2000` for the length in the
marker's size word (MB1 `0x74b50`, PSC-BL `0x14500`, MBCT `0x46d3`; checked for all
three), not of the plaintext.

Test: `bootkeytest.py` (session scratch, not kept in the repo) tried 538 keys
(all 16/32-byte values and 16-byte slices from Switch 1 `prod.keys`, all-zero,
all-`ff`, and every 16/32-byte window of the readable fuse words in both word orders)
on MB1, PSC-BL and MBCT. Modes: GCM-as-CTR with both header IVs, counter 1/2, 256
start offsets, plus ECB and CBC, and a full-payload SHA-512 compare against the
header digest. 1,655,964 trials gave **no hit**. The same run on a copy with a
planted known-key GCM blob found it (structure hit and exact digest match), so
the structure screen works. **Corrected 2026-12-28:** the digest compare
(`bootkeytest.py:96`, SHA-512 of the decrypted plaintext) can never fire on the
real blobs, because the header digest covers the ciphertext; it passed only on
the planted blob, which was built with a plaintext digest. The no-hit results
rest on the structure screen alone. A correct key must instead be confirmed by
the GCM tag or by plausible plaintext.

Second pass, same day: every 128/256-bit hex string in
`Documentation/ns2research` (101,288 strings; 276,188 keys counting 16-byte halves) was screened on MBCT
(GCM-as-CTR with both IVs, counter 1/2, start `+0x00..+0x80`, plus ECB/CBC, with a
SHA-512 digest check on each screen hit). No hit. The screen was checked
on three planted known-key MBCT blobs: all three found, all three digest-matched.
The MBCT payload starts with a 0x14-byte plaintext `MM` header (`MM`, size
`0x46d3`); the ciphertext starts at `+0x14`.

## XMSS boot signatures (2026-12-28, shown)

Tool: `kai-local/tools/xmss_boot.py` (RFC 8391 verifier; `selftest` round-trips
sign/verify on an h=4 tree for SHA2-256, SHAKE128 and SHAKE256).

**Scheme: XMSS-SHA2_20_256** (n=32, w=16, h=20; RFC 8391). Public key at BCT `+0x44`
(copy at `0x9eba0`) = root (32) || seed (32). Evidence:

- `BootSecurityInfo` bits [2:0] = 5 = XMSS on the Orin layout (fuse table above).
- Two 2820-byte signatures (4-byte big-endian leaf index, r, 67 WOTS+ chains, 20 auth
  nodes): BCT `0x204..0xd08`, leaf **2704**; PSC-BL header `0x9e090..0x9eb94`, leaf **2703**.
  Same bytes in bis0, bis10 and both dumped `bl_1`; package2 carries none. No other
  signature of this shape in either partition.
- Their auth paths are byte-identical at heights 5-19 and nowhere else, as two leaves
  with a common height-5 ancestor require.
- **Message-independent root check:** 2703 and 2704 are siblings at height 4, so each
  signature's `auth[4]` is the other's height-4 ancestor. Hashing the pair and climbing
  the shared path gives the published root under SHA2-256 with root||seed, and under
  no other variant or order tried.

**What each signature covers** (verified: leaf + auth[0..3] reach the other signature's
`auth[4]`):

| Signature | Signed bytes | Notes |
|---|---|---|
| PSC-BL (2703) | blob `0xfc0..0x2000` (`0x9efc0..0xa0000`) | the 16-byte field at `0xfc0`, both `PSCB` header copies; stops at the payload |
| BCT (2704) | BCT `0x1200..0x2000` | the 16-byte field at `0x1200`, the second `BCTB`, up to `0x2000` |

The other header fields:

- `+0x04` in all four headers (BCT, MB1, PSC-BL, MBCT) = SHA-512 of `+0x44..+0x2000`:
  a checksum, outside the signed range.
- `+0x50` in MB1, PSC-BL and MBCT = SHA-512 of the blob's `0xfc0..0x2000`; BCT `+0x1c4` =
  SHA-512 of its `0x1200..0x2000`. Each is the digest of the signed range, stored
  outside it.
- `+0x1460` = SHA-512 of the stored payload (ciphertext); it lies inside the signed range.

Chain of trust as far as it is shown: fuse `PkcPubkeyHash1` → BCT key → BCT signs
`0x1200..0x2000`; PSC-BL has its own signature over its header, and its header hashes
its payload. **MB1 and MBCT have no signature of their own**, and the SHA-512 of their
`0xfc0..0x2000` header appears nowhere in plaintext in the BCT's signed range. It is
probably inside the encrypted part of that range (open). **Unsigned by XMSS:** BCT
`0x0..0x1200` (including the 512 bytes at `0xd14..0xf14`) and each blob's `0x0..0xfc0`.
The boot ROM must parse these before or during the check. Not tested on hardware and
not to be: changing a boot partition risks a brick.

Follow-ups:

- **Leaf reuse.** XMSS is stateful; one leaf signing two different messages allows
  forgeries. Only one firmware's boot images are on hand (two leaves, distinct). Collect
  `bl_1` from every update and compare leaf indices and signed bytes. **23.0.1 adds
  nothing:** its update zip carries the same two boot packages, unchanged (`0819`
  `ea0f3bfa…`, `081b` `912e76d4…`, SHA-256 matches their names, metas still 23.0.0), and
  no `081a`/`081c` safe packages. Older firmware zips are the next source.
- Leaf numbers count signing events: 2703 then 2704 in the 2026-08-13 build (2^20 leaves).

## Package2 container (2026-12-28)

Both builds (`081b` in bis0, `0819` in bis10, same bytes as `SystemDump`'s `package2_1`):

- **Format:** u32 LE total length, then ciphertext to the end. Entropy is 8.00 across the
  whole file; there is no plaintext header, magic or zero padding. This is unlike MB1,
  PSC-BL and MBCT, which have plaintext `NVDA` headers.
- **No XMSS signature** of the 2820-byte shape (`xmss_boot.py` scan).
- **No ECB and no keystream reuse:** no repeated 16-byte block in either build (offsets
  0 and 4 mod 16), no equal block at the same offset across builds, and the XOR of the
  two builds is random from the first block. So the two builds differ in nonce/IV or
  key, or the IV sits inside the ciphertext.
- **Not hashed in readable data:** SHA-512/384/256 and SHA3-512/256 of each build
  (whole file, `[4:]`, `[0x10:]`, `[0x100:]`, `[0x200:]`, `[0x1000:]`, `[0xc000:]`) appear
  nowhere in bis0 `0..0x104000`.

**Result:** whatever authenticates package2 (a signature or hash inside its ciphertext,
or a digest in MB1/MB2's encrypted data) is under the boot keys. Offline mapping of
package2 ends here; it reopens only with a key or decrypted MB1/MB2.

## REA/SPL follow-up (2026-12-27)

- **No plaintext copy to analyse.** `SystemDump` BootImagePackage `0819`/`081b`: `bl_1` (0xB4500) is
  byte-identical to bis0 `0x0..0xB4500`; each `package2_1` is byte-identical to the package at `0x104000` in
  bis10 (`0819`) / bis0 (`081b`). `carveout-A/B.bin` are 99% zero, with no ARM64 `ret`/`paciasp`.
  Resident KIPs (pids 1-5 and 7-9) refuse debug attach with `0xfa01` (`ACTMON-CAR-TRACKER.md` §4.1), so SPL's own code
  cannot be dumped for REA.
- **SPL cannot reach the boot ROM key.** `GetConfig` is bounds-checked on the secure side (`0x41A`). A sweep of
  `0x000..0x3FF` found only the 41 known items (`fsremote/docs/SPL-COMMANDS.md`). The live known-answer
  (`SPL-KNOWN-ANSWER-20261226.md`) showed the `Nx` loads derive from Switch 1 `master_key_00`, i.e. the
  Horizon key chain, not OemK1/SBK. MB1/PSC-BL/MBCT are encrypted under the boot ROM key, so no SPL command
  decrypts them or returns that key.
- **package2 against Switch 1 keys: no hit.** `pk2test.py` tried 250 keys (all `package2_key_*`, every
  `master_key_*` -> `package2_key_source` derivation, every 16/32-byte key in both `prod.keys`) as CTR with
  the IV at every 4-aligned position in `0..0x400`, plus ECB/CBC. Checked on a planted Atmosphère-layout header
  (found).
- **Open, needs the console:** `kai-local/tools/spl_pk2_oracle.py` loads the `spl:mig` CTR domains (8005 Ounce,
  8009 Nx migration) from candidate sources, runs 8006 with each package2 IV position, and checks offline
  for `PK21`. First pass: `package2_key_source` only, 512 calls; `--all`: 32,256 calls. This decrypts package2
  only if one of those domains, from one of those sources, gives the package2 key. It is a long shot and does
  not touch the boot ROM key.

Scripts: `kai-local/tools/{bootkeytest,fastkeytest,pk2test,spl_pk2_oracle}.py`.

### SPL package2 oracle, live run (2026-12-27, console 192.168.2.119, FSRemote p69)

Smoke test: 8000 -> 8005 -> 8006 (272 B out) -> 8001 -> close, all rc 0. First pass (8005 with
`package2_key_source` laid out three ways in the 0x20 source, then 8006 at each of 128 IV positions `0x00..0x1fc`):

| 8005 source (0x20) | IVs done | result |
|---|---|---|
| `src \|\| 0^16` | 128/128 | no hit |
| `0^16 \|\| src` | 128/128 | no hit |
| `src \|\| src` | 20/128 (`0x00..0x4c`) | no hit; 8006 at IV `0x50` hit the NRO watchdog, `RC_IO` `0x6bb4` (436/53, `research_switch.c:570`) |
| 8009 `src` | not run | |

After the timeout, the 8001 free, `SPLSC` and a new `SPLSO` all returned `0x6bb4`. A `spl:mig` session and a
keyslot are probably still held, and the FSRemote SPL worker is poisoned. `PING` still answers. All 276
keystreams were re-checked offline against package2 (`fsremote/spl/*pk2o-ctr-*`): 0 hits. Cause of the hang
unknown; nothing points to the IV value. Resuming needs an FSRemote relaunch (or reboot) first.

Resume run (after reboot, 23:31-23:32): `src || src` IVs `0x54..0x1fc` (107) and 8009 `package2_key_source`
at all 128 IVs, all rc 0 with valid keystream. Offline re-check of all 511 keystreams (four sources;
only `src || src` IV `0x50` missing): **0 hits**. After the 8009 free (rc 0), the connection dropped before
`SPLSC`, and FSRemote's ports 28901/38901 then refused connections, while the console still answered ping
(port 5000 open). Not known whether FSRemote crashed or was closed. The `0x50` retry was not sent.
**Result: no `spl:mig` CTR domain loaded from `package2_key_source` gives the package2 key.**

**Correction (2026-12-27, later): the `0x6bb4` stops were not SPL hangs.** The replies had no `TIMEOUT-`
prefix, so the worker was never started: `probe_wait()` in SPLRemote/FSRemote (`standalone/spl_runtime.c`,
`source/research_switch.c`, plus `probe_open` in `spl_nro.c`) starts a detached pthread for every request,
and detached threads that end are never closed. Both stops came at about 297 thread creations in one
FSRemote session, after which `pthread_create` fails and every request returns `RC_IO`. The same unclosed
threads are what the ounce-hbloader reaper then tripped over at exit (2168-0002). Fixed by joining finished
workers and detaching only a worker still blocked at the watchdog. SPLRemote was rebuilt locally and copied to
`sdmc:/switch/SPLRemote.nro` (old build: `kai-local/tools/SPLRemote-before-joinfix.nro`).
The `--all` pass resumes from `kai-local/audit/spl-oracle-all/progress.txt` (277 of 31,744 done at the stop).

### SPL package2 oracle, `--all` pass complete (2026-12-28 01:02)

248 candidates = the 62 other `*_source` values in Switch 1 `prod.keys` × {8005 `src||0`, `0||src`, `src||src`,
8009 `src`}, × 128 IV positions = **31,744 ComputeCtr calls, all rc 0**. `kai-local/audit/spl-oracle-all/`
holds 31,744 distinct keystreams, none low-entropy, every candidate 128/128, no refused loads. Offline
re-check against package2: **0 hits**. With the first pass (512 calls on `package2_key_source`), 32,256
calls total: **no `spl:mig` CTR key loaded from any Switch 1 key source gives the Switch 2 package2 key.**
Getting there needed three tool fixes: SPLRemote thread leak (~297 requests per launch), SPLRemote
SPLXC token parse (55 sessions per launch), and the same token check in `splx_client._ordered_line` on the PC.
