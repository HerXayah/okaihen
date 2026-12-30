# Switch 2 Research Audit, Corrections & Unified Plan (2026-12-28)

> **Role:** Offline fact-check, contradiction audit, and research plan across `civ7-fs-kaihen/kaihen/docs/`, `Documentation/ns2research/`, `Documentation/npdm-matrix.json`, `Documentation/SystemDump/`, `splprobe/more/gsp-debug-probe-bundle/`, and Hindsight memory.
> **Scope:** Strictly offline static verification and planning. Zero firmware/donor code changes, zero console runs, zero NAND writes.
> **Rule:** Every correction and finding below is verified directly against primary firmware binaries, NPDM KAC descriptors, disassembly, or recorded hardware logs. Zero guesses.

---

## 1. Master Errata — Mistakes, False Claims & Contradictions Found

| # | Document / Memory Source | Previous Claim | Verified Reality (Primary Evidence) |
|---|---|---|---|
| **1** | `HANDOFF-WPR1-CAMPAIGN-2026-12-25-GEMINI-CORRECTIONS.md` §1 | "Many system modules hold `00807fff` KAC entries = WPR1's last 64 KiB page (`0x807f0000`)" | **FALSE.** Decoded from `Documentation/npdm-matrix.json`: 11 modules (`boot2.ProdBoot`, `settings`, `wlan.autogen`, `capmtp`, `pcie`, `capsrv`, `pctl`, `fatal`, `grc`, `imf`, `htc.stub`) hold `0x00807fff`. In Horizon KAC encoding, 15 low 1-bits (`0x7fff`, bit 15 = 0) is **`HandleTableSize`** (`0x0080` = 128 handles), not a memory map (`0x3f`/`0x7f`). Zero WPR1 grant. |
| **2** | `NVKERNEL-DMA-AND-MMIO-AUDIT.md` §2.1, §3 rows 6 & 8; `HEN-STEP4-SURFACES.md` §10 | Attributes `SVC 0x91` to `nvkernel`/`nvservices` and `SVC 0x90/0x91` to `gsv1`, `gsv3`, `gsv4`, `vi2.autogen` (contradicting §5 of the same file) | **FALSE.** Decoded from `npdm-matrix.json` ACI/ACID KACs across all 90 NPDMs: `nvkernel`=`80,81,82,84,85,90` (no `91`); `nvservices`=`80,84,85,90` (no `91`); `gsv1`=`80,84,85,87,88` (no `90/91`); `gsv3`=`80`; `gsv4`/`vi2.autogen`=none; **`chat` (`040000000000004a`) is the ONLY sysmodule with `SVC 0x91`** (`80,90,91`). Earlier passes grepped dead SDK wrappers in `.text` instead of KAC masks. |
| **3** | `GSV1-SVC87-88-AUDIT.md` §3; `NVKERNEL-DMA-AND-MMIO-AUDIT.md` §5 | `gsv1` calls `SVC 0x87` on demand for a **client-supplied** size `<= 2 GiB`; `0x10801` means an unknown secure limit | **PARTIALLY WRONG.** Disassembly of `gsv1` `0x356a8..0x35950` proves the size is **NOT** client-supplied: `gsv1` queries **`svcGetInfo(&size, InfoType=35 [0x23], handle=0, sub=0)`**, caps at 2 GiB, page-aligns it, and maps the **entire global pool** in one `SVC 0x87(va, size)` call. Stock `gsv1` already holds that entire global pool at runtime, causing `0x10801` (`LimitReached`) in the donor. |
| **4** | `splprobe/more/gsp-debug-probe-bundle/RESEARCH-REPORT.md` & `OWNER-RUNBOOK.md` | Assumes discrete-GPU bases `FBGPA = 0x6180000000000000`, `SYSGPA = 0x8180000000000000`, and calls `+0xa000000000000000` an "encode tag subtract `0x6000...`" | **WRONG.** Disassembly of `automatic-scheduler.text.dec.bin` (`0x10537c..0x1053fe`) proves T239 Peregrine's four classes are IMEM `0x100000`, DMEM `0x180000`, **`0x6060000000000000`**, and **`0x8060000000000000`** (for DMA/CCC engine `0x1455c00`). Meanwhile, `0xa000000000000000` at `0x103db4` is Peregrine's **GVA (GMMU) aperture**, added to a plain 32/40-bit GPU VA from `nvservices`'s `"gsp"` VM (`g+0xf90`). |
| **5** | `GSP-KEYS-TRACKER.md` Thread 3 addendum & Thread 7 addendum 2 | Claims *"On stock firmware both bits 6 and 7 are 0, so neither [sec2/gsp VM] runs"*; dismisses `0x8060...` as a random guess; claims production GSP scheduler visibility is closed | **HALF-WRONG.** Disassembly of `nvservices` `0x926e0 -> 0x715d0` and `0x93640` proves **`g+0xf90` (`"gsp"` VM, bit 7) IS active on stock firmware** and maps Host1x syncpoints into GSP's GMMU for `command 0x10`. Only bit 6 (`sec2`, absent on GA10F) is 0. Also, `GSP-READ` proved unchecked 64-bit wraparound in `0x103db4` (`arg + 0xa000000000000000`), which can address GSP-internal IMEM (`0x100000`), DMEM (`0x180000`, incl. `DMEM[0x1814b0]`), and Level-2 PRIV (`0x20000000...`), none of which was ever tested. |
| **6** | `GSP-KEYS-TRACKER.md` Thread 5 Pass 1 | Guesses `KDriverSession` `501..507` are *"clock/power/diag config?"* | **WRONG.** Disassembly of `nvkernel_mem.bin` (`0x11a2c0..0x11ba80`) proves `501..507` are **Driver GPU Address Space lifecycle, carveout/region mapping (`505`/`506`), and PDB PA query (`504`/`507`)**. |
| **7** | `NVKERNEL-DMA-AND-MMIO-AUDIT.md` §1 & §5.1 | Claims `FECS-D11` proves *"a pin alone does not open the window"*; stages `GPU-GRANULE` probing only offset `0x0000` of 64 KiB blocks | **RESOLVED 2026-12-28** (`GPU-GRANULE`, `GRANULE-415`; audit §5.1): the pin opens the window for applet memory, not for the system pool; the alignment worry did not occur. Original finding: `FECS-D11` pinned **System-pool** pages (`0x00aac00000`, `0x00a2a00000`, `0x00bc200000` in `[0x83400000..0xd6b00000)`), and **0 of 1,651** readable blocks in `new/newnew` lie in `[0x83400000..0xd7000000)`. Also, `GPU-GRANULE` Phase A only reads `pa = b << 16`: if `memalign(2M, 2M)` is not 64 KiB-PA-aligned and SMMU is 4 KiB-granular, Phase A silently skips page 0 and produces a false `INCONCLUSIVE`. |
| **8** | Hindsight `kp-a9e8dbc80be14f259483f3bdd86cfa4d` (updated 2026-12-28 18:36) | Still lists `CUBIN-RUN`, `BAR0-FALCON v2`, `ACTMON-GATE`, `GSP-SCHED`, `GSP-EMEM`, `SVC-SECURE`, `SVC-PIN`, `USB-FUSE` as pending/unrun | **STALE.** Disk trackers (`ACTMON-CAR-TRACKER.md`, `GSP-KEYS-TRACKER.md`, `NVKERNEL-DMA-AND-MMIO-AUDIT.md`, `HANDOFF-...-GEMINI-CORRECTIONS.md`) record that all of these already ran on console (and `USB-FUSE` was replaced by `FUSE-DUMP`). |
| **9** | Quoted premise: *"an EL1 kernel surface to dump live decrypted KIPs/kernel from RAM"* | Implies an EL1 dump surface may be ready to pivot to | **NOT PRESENT.** Every non-GPU DMA engine is behind EL1 ARM SMMU; `SVC 0x4e` returns `0x4201`; `creport` (`ForceDebugProd`) gets `0xfa01` on all 8 live KIPs (pids 1–5, 7–9); `nvkernel` is EL0. Any EL1 work starts with testing the unverified EL1 contracts below. |

---

## 2. Track A — EL1 GPU-SMMU & Private SVC Lifetimes (`chat`, `gsv1`, `GPU-GRANULE`, Cross-Process `0x81..0x85`)

### 2.1 Complete Verified Switch 2 Private SVC & ACID Flag Matrix (`npdm-matrix.json`, all 90 NPDMs)

| Module | PID | `acid.flags` | `pool_part` | `META+0x14` (`sysres`) | KAC SVCs `>= 0x80` |
|---|---|---|---|---|---|
| `nvkernel` | `040000000000004f` | **`0x49`** (bit 6 set) | 2 (System) | `0x0` | `0x80, 0x81, 0x82, 0x84, 0x85, 0x90` |
| `nvservices` | `0400000000000019` | **`0x49`** (bit 6 set) | 2 (System) | `0x0` | `0x80, 0x84, 0x85, 0x90` |
| `gsv1` | `0400000000000081` | **`0x49`** (bit 6 set) | 2 (System) | `0x0` | `0x80, 0x84, 0x85, 0x87, 0x88` |
| `chat` | `040000000000004a` | `0x09` | 2 (System) | `0x0` | **`0x80, 0x90, 0x91`** |
| `gsv3` | `0400000000000083` | `0x09` | 2 (System) | `0x0` | `0x80` |
| 22 System Applets (`System`..`Vgc`) | `0400000000001000+` | `0x05` / `0x85` | 1 (Applet) | varies | `0x80` |
| All other 63 modules (incl. `gsv4`, `vi2.autogen`) | — | `0x09` / `0x05` | 1 or 2 | — | *(none)* |

- **New finding (`acid.flags` bit 6 = `0x40`):** Across all 90 NPDMs, **exactly three** modules have `acid.flags = 0x49` (`nvservices`, `nvkernel`, `gsv1`)—the exact three modules granted `SVC 0x84`/`0x85` (`RemoteRegion`, `InfoType 29/30`). Bit 6 (`0x40`) is Switch 2's ACID capability flag enabling `RemoteRegion` (analogous to bit 7 = `0x80` `LoadBrowserCoreDll` on the 3 web applets).

### 2.2 Static Audit of `chat` (`040000000000004a`) — Sole `SVC 0x90`/`0x91` Holder
Verified directly on decompressed `Documentation/SystemDump/chat__c6b16fb8c23104c5cf44d9b09188a4f3/exefs/main` (`.text` = `0xf5202c` bytes):
- Exact SVC sites: `svc #0x90` at `0x61c`, `svc #0x91` at `0x624`, `svc #0x80` at `0x6c4`.
- **Wrappers:**
  - `0x4c320` (via CFI veneer `0x219a4`) calls `0x61c` (`SVC 0x90(x0=VA, x1=size)`). Maps `0xce01 -> 0x1203`, `0xd001 / 0x10801 -> 0x1003`, `0xd401 -> 0x3ec03`, panics (`0x35160` + `udf #0x8006`) on any other error.
  - `0x4c3c0` (via CFI veneer `0x24ff4`) calls `0x624` (`SVC 0x91(x0=VA, x1=size)`). Panics on **any** nonzero return.
- **Allocator `0x4c040`:** Uses `chat`'s VA pool singleton (`0x96c4d30` via `0x4cfa0`), aligns by size (`>= 2 MiB`, `>= 64 KiB`, `>= 4 KiB`), retries up to 64× on `0x3ec03` (`0xd401`), verifies `0x4000` guard bands before/after via vtable method 0, and rolls back via `0x4c3c0` (`SVC 0x91`) if guard checks fail.
- **Why only `chat` has `SVC 0x91`:** `nvkernel` (6 MiB pool) and `nvservices` map insecure physical memory once at boot and keep it permanently; `chat` dynamically maps and unmaps insecure physical memory at runtime (for GameChat media/camera/VI2 pipelines). Also `chat` has `srepo:u`, `erpt:c`, `fsp-srv`, `gsv:s3`, `vi2:m2`, `vic:u` in its SAC—making a `chat` KAC donor trivial to report from.

### 2.3 Static Audit of `gsv1` (`0400000000000081`) — Root Cause of `SVC 0x87` → `0x10801`
Verified on `kaihen/re/gsv1_text.bin` + `kaihen/hen/source/plugin_launcher.cpp`:
- `gsv1`'s `META+0x14` (`system_resource_size`) is **`0x0`**, and `PluginLauncher::startSystemDonor` passes `boost_meta = false` (`policy_package.cpp` leaves the real BuiltInSystem NPDM untouched). So `SystemResourceSize = 0` in the donor is **not** a donor launch bug; it matches stock `gsv1`.
- **Critical discovery at `0x356a8..0x35950`:** Directly before calling `SVC 0x87` allocator `0xc92c0(out, size)` at `0x35950`, `gsv1` executes:
  ```text
  svcGetInfo(&size, InfoType=35 [0x23], handle=0 [INVALID_HANDLE], sub_id=0)  // 0x356c0
  if (size > 0x80000000) fail
  size &= ~0xfff
  if (size == 0) return 0x80f3
  0xc92c0(&out, size) -> SVC 0x87(va, size)
  ```
- **Also discovered at `0xa48ec..0xa48fc`:** `gsv1` queries **`svcGetInfo(&val, InfoType=34 [0x22], handle=w1, sub=0)`** to extract page alignment offset (`val & (align-1)`) for a sibling pool allocator (`0xa45a0` / `0xa48a0`, using CFI veneers `0x11b4`/`0x11b8`).
- **Live check 2026-12-28 (`SVC-CHAT`):** `InfoType 35` with handle 0 returned **0** while stock `gsv1` was running. So it is not a fixed nonzero total: it is either what is left, or the pool has no memory at the moment. Both fit `0x10801`; that `gsv1` holds all of it is not proven. `InfoType 34` is `TransferMemoryHint` and takes a transfer memory handle.
- **Implication (before that check):** `InfoType 35 (0x23)` is the kernel's global `SVC 0x87` secure/protected memory pool size. Stock `gsv1` maps the **entire** pool in one call, which is why `gsv1`'s wrapper (`0xc9570`) never even handles `0x10801` and why a second `gsv1` donor always gets `0x10801` (`LimitReached`) even for `0x1000` bytes.

### 2.4 Resolving the GPU-SMMU Paradox & Fixing `GPU-GRANULE`

**ANSWERED 2026-12-28 (audit §5.1).** Hypothesis 1 fits: the window opens with SVC `0x81` for applet memory, closes at release, and excludes system-pool pages. Granule: 64 KiB. nvkernel makes no other memory call there, so the kernel most likely does it itself (static inference). The text below is the state before the runs.

- **The paradox:** `nvkernel` has **zero** `SVC 0x56..0x5c` (`DevAS`) calls, yet `nvkernel`'s own PTE pages (`0x0353440000`) and client GPU pages (`0x036a2c0000`) appear readable to FECS `method 0x67` at identity-mapped PAs (`IOVA == PA`), while System-pool pages (`0x00aac00000`, `0x00a2a00000`, `0x00bc200000` in `FECS-D11`/`D13`) read `0xffffffff` and **0 of 1,651** blocks in `new/newnew` lie in `[0x83400000..0xd7000000)`.
- **Competing hypotheses to distinguish:**
  1. EL1 opens/closes the GPU SMMU identity map inside `SVC 0x80` or `SVC 0x81`/`0x82` (or `SVC 0x90`), **but excludes System-pool PAs** (or excludes `self` pins vs foreign-process pins).
  2. Some other agent (`gsv1` / `nvservices` / `vi2`) opens the GPU SMMU via `DevAS`, OR EL1 grants the GPU SMMU access to the entire Applet/Application/Insecure DRAM pools selectively on `SVC 0x81` at 4 KiB or 64 KiB granularity.
- **Required design fix before running `GPU-GRANULE`:**
  1. Do **not** assume `memalign(0x200000, 0x200000)` places page 0 at physical offset `0x0000` of a 64 KiB block: if the granule is 4 KiB and page 0 lands at PA `+0x1000..+0xf000`, `fecs_ext_read_audit.cpp` Phase A (`pa = b << 16`) will read `0xffffffff` at `+0x0000` and miss the page.
  2. **Fix options (for planning):** (a) Register **16 consecutive pages (64 KiB)** once as a control to locate the exact 64 KiB PFN `pa0`, verify `first == 0` (confirming physical 64 KiB alignment), unregister, and *then* run the single-4 KiB-page `GPU-GRANULE` test on an adjacent 64 KiB-aligned slice of the same 2 MiB contiguous heap block; **or** (b) query the launcher's page 0 PA directly via a paired `nvkernel` donor calling `SVC 0x81(launcher_proc_handle, buf, 0x1000)` so FECS knows the exact PA without blind Phase A scanning.

### 2.5 Track A Test Plan (Read-Only / Low-Risk, Not Yet Built or Run)
1. **DONE 2026-12-28 without v2:** the buffer was 64 KiB-aligned, `GPU-GRANULE` and `GRANULE-415` gave clear results. Original plan: **`GPU-GRANULE` v2 (alignment-verified):** add a 64 KiB physical-alignment pre-check (or known-PA pass) before running the 6-step `attr -> register -> map -> unmap -> unregister -> clear` FECS visibility test. Answers: *what opens the GPU SMMU, is the granule 4 KiB or 64 KiB, and does it close on release?*
2. **DONE 2026-12-28 (SVC-CHAT, tag `5968`):** `InfoType 34 (0x22)` is **refused under `chat` for both handle forms** (`self` and `0`, `0xe401`) — and gsv1 disassembly explains why: at `gsv1_text.bin 0xa48a0..0xa49f8`, the `w1` passed to `svcGetInfo(34, w1, 0)` is a **TransferMemory handle** (mapped right after via `svcMapTransferMemory`, `0x11b8`), so the self/0 forms were never valid queries. `InfoType 35 (0x23)` is refused for `self` (`0xe401`) but **succeeds with `handle=0` (rc=0), returning `0`** — `handle=0` is the *global* query form, and the value fits the **remaining free bytes of the global `SVC 0x87` secure pool**: `0` because stock `gsv1` already holds it (matching gsv1 `0x356c0`'s size==0→`0x80f3` check and SVC-SECURE's `0x10801`).
3. **DONE 2026-12-28 (SVC-CHAT, tag `5968`), lifecycle blocked by `0xd001`:** all seven negative checks refused cleanly (`0x91` unmapped `0xd401`, heap `0xdc01`, size 0 `0xca01`, unaligned `0xcc01`, wrapping `0xd401`; `0x90` heap `0xdc01`, wrapping `0xd401`). `SVC 0x90` **failed with `0xd001` (out of memory) for `chat` at both `0x4000` and `0x1000`** — the same failure `nvservices` saw — so the positive `0x90`/`0x91` lifecycle (MemoryInfo type/attr, Window #2 landing, mismatched releases) is **untestable on stock firmware**; no anomaly, console stayed clean.
4. **Cross-Process `SVC 0x81`/`0x82` & Live `SVC 0x84`/`0x85` Lifetime Test:** Pass a real copied `KProcess` handle from a helper process (using an already-proven unused service channel such as `Bus` `led` or `am-helper` space-2) into an `nvkernel` donor to test the exact paths `svc-lifetime` skipped:
   - `SVC 0x81`/`0x82` on a **foreign** Application/Applet-pool process handle (still open; the System-pool question itself is settled by `GRANULE-415`);
   - Real `SVC 0x84` mapping into `RemoteRegion` (`InfoType 29/30`), followed by mismatched/partial `SVC 0x85` unmap and process-exit cleanup.

---

## 3. Track B — GSP Live Scheduler, `nvservices` `command 0x10`, & MPU Layout

### 3.1 Verified `nvservices` `command 0x10` Address Path (`nvservices_mem.bin`)
Disassembly of `0x668bc..0x66eb8`, `0x715d0..0x71720`, `0x92494..0x92798`, and `0x93640..0x93770` establishes the complete chain:
1. **`g+0xf90` (`"gsp"` VM) IS active on stock firmware:** `0x926e0` loads `x20 = [x19, #0xf90]` (the `"gsp"` VM initialized by `0x71f04 -> 0x720f0` when bit 7 of `[[g+0x138]+8]` is set) and calls `0x715d0(vm, pages, &va)` twice (`0x926f4`, `0x92758`), storing the resulting GPU VAs at `[gsp_sched + 0x330]` (`read_address`) and `[gsp_sched + 0x340]` (`advance_address`).
2. **`0x93640` maps Host1x syncpoint pages into those `"gsp"` VM VAs:** At `0x936dc..0x93750`, `nvservices` reads the Host1x syncpoint base PA from `[0x97fb48]` and stride from `[0x97fb58]`, computes `pa = base + syncpt_id * stride`, and binds it to the `"gsp"` VM VA stored at `+0x330` / `+0x340`.
3. **`0x66d90..0x66eb4` sends those `"gsp"` VM GPU VAs verbatim in `command 0x10`:**
   - `timeout_us = 0xf4240` (`1,000,000`), `mode = 2`, `read_enabled = 1`, `read_address = [gsp_sched + 0x330]`, `advance_enabled = 1`, `advance_address = [gsp_sched + 0x340]`.

### 3.2 Verified GSP Scheduler Execution & Address Map (`automatic-scheduler.text.dec.bin`)
Disassembly of `0x100060..0x100190`, `0x10319e..0x103260`, `0x103d7a..0x103e16`, `0x104d98..0x104e40`, and `0x10537c..0x105450`:
- **No MPU CSRs are programmed by `automatic-scheduler`:** A full CSR scan finds only `mtvec`, `stvec`, `mcause`, `mie`, `mstatus`, and NVRISCV timer/IRQ/halt CSRs `0x7d8/0x7d9/0x7da/0x800` (zero `mmpu*` CSR writes). The scheduler runs in M-mode on Peregrine's hardware address map.
- **Exact `0x103db4` opcode `0x10` arithmetic:**
  ```asm
  li   a4, -3
  slli a4, a4, 61          # a4 = 0xa000_0000_0000_0000 (Peregrine GVA / GMMU aperture!)
  add  a5, a5, a4          # a5 = (read_address + 0xa000_0000_0000_0000) mod 2^64
  sd   a5, 0x10(a4_glob)   # saved in DMEM[0x1814b0]
  lw   a5, 0(a5)           # unguarded 32-bit load!
  sw   a5, [0x110808]      # mirrored to BAR0 NV_PGSP_MAILBOX(1)
  ```
- **Why `GSP-READ-SYS` (`0x8060000083090000`) hung GSP:**
  - `0x10537c` decodes `0x6060...` (region 2) and `0x8060...` (region 3) solely for the **DMA/CCC engine setup at `0x105400`** (`sw a4, 0x1455c00`), **not** for CPU `lw`.
  - Issuing `lw` to `0x8060000083090000` raised a synchronous load-access exception (`mcause >= 0`), hitting the trap handler `0x10319e -> 0x1031d0 -> 0x103148` and entering the halt loop at `0x104d98..0x104da4` (explaining why `MAILBOX0` froze at `0x4420` until reboot).
- **Complete M-mode `lw` address map reachable via `0x103db4` (with `arg = target - 0xa000000000000000`):**

| Target GSP Address | `read_address` Arg to Send | Status | What Lives There |
|---|---|---|---|
| `0x00000000_01200xxx` (EMEM) | `0x60000000_01200xxx` | **LIVE-PROVEN** (`GSP-READ` tag `7f07`) | Command/message rings |
| `0x20000000_00110108` (PRIV) | `0x80000000_00110108` | **LIVE-PROVEN** (`GSP-READ` tag `7f07`) | BAR0 registers **at GSP Level 2 (LS)** |
| `0x00000000_00100000..00105fff` (IMEM) | `0x60000000_00100000+` | **UNTESTED** (guaranteed mapped: `0x103dea` executes `ld` from IMEM literal pool!) | **Live decrypted production scheduler `.text`** + possible unscrubbed ACR tail `0x5bf0..0x5def` |
| `0x00000000_00180000..00185fff` (DMEM) | `0x60000000_00180000+` | **UNTESTED** (guaranteed mapped: `0x103d8a` reads DMEM!) | **Live production scheduler `.data`** (`0x1814b0` = `nvservices`'s real GVA!) + possible unscrubbed ACR data `0x17f0..0x24ef` |
| `0xa0000000_00001000..07fff000` (GVA) | `0x00000000_00001000+` | **UNTESTED** | `"gsp"` GMMU VM (Host1x syncpoints mapped by `nvservices` `0x93640`) |

### 3.3 Track B Test Plan (Ordered Strictly Safest → Deepest)
1. **Step B1 — Pure read-only BAR0 snapshot (zero queue writes, zero hang risk):**
   Read the unprobed BAR0 registers from `gsp_readonly_probe_snippet.c`:
   - `OPT_SECURE_GSP_DEBUG_DIS` (`0x82074c`), `FUSE_PKC_GSP_ALGO_DIS` (`0x820754`)
   - `PFB_MMU_*_PLM` (`0x1fa7d8..0x1fa7f8`: PMU, SEC, NVDEC, NVENC, NVJPG, GSP, FECS, GPCCS, FBFALCON)
   - `PRISCV_PLM_320/324/328` (`0x111320..0x111328`), `PRISCV_BCR_*` (`0x111668..0x111684`), `GSP_DMACTL`/`DMA*` (`0x11010c..0x110128`)
   - *Goal:* Establish exact hardware PLM visibility and confirm whether any ACR/GSP BCR DMA registers retain boot-time PAs or expose readback.
2. **Step B2 — Single-word opcode `0x10` control on GSP IMEM/DMEM & L2-PRIV (requires reboot after, as with `GSP-READ`):**
   - Test **3 high-value single-word reads** using the already-proven `GSP-READ` harness (reboot after):
     1. `DMEM[0x180008]` (`arg = 0x60000000_00180008`) — expected `0xf1f2f3f4` (matches debug scheduler `MAILBOX1` landmark; proves DMEM readback works).
     2. `IMEM[0x100000]` (`arg = 0x60000000_00100000`) — expected `0x02930000` (proves live production scheduler `.text` is readable directly from GSP without keys!).
     3. One L0-blocked PRIV register (e.g., `NV_PMC_BOOT_42` `0x00000108`, or `PMU CPUCTL` `0x0010a100`, or `PFB_MMU_GSP_PLM` `0x001fa7ec`, via `arg = 0x80000000_00000000 + off`) — proves whether GSP reads BAR0 at Level 2 where CPU PL0 gets `0xbadf5720`/`0xbadf5040`.
   - *Note:* If `IMEM[0x100000]` and `DMEM[0x180008]` match, also check `IMEM[0x105c00]` and `DMEM[0x181800]` (the ACR tail beyond the scheduler's size) to determine whether ACR remnants survive in IMEM/DMEM after handoff.
3. **Step B3 — Verify `DMEM[0x1814b0]` before overwrite:**
   - Reading `0x1814b0` (low 32 bits) and `0x1814b4` (high 32 bits) only works if read *before* `0x103dc2` overwrites `0x1814b0`—wait: `0x103dc2` writes the *new* `a5` to `0x1814b0` **before** executing `lw a5, 0(a5)` at `0x103dc4`!
   - **Important planner catch (avoids a wasted test!):** Because `0x103dc2` overwrites `DMEM[0x1814b0]` *before* `lw` at `0x103dc4`, reading `DMEM[0x1814b0]` via opcode `0x10` will read back **our own pointer**, NOT `nvservices`'s previous pointer! To see `nvservices`'s real `command 0x10` address instead, inspect `GSP-EMEM` (`mode 33`, pure read-only) immediately after boot before the command ring wraps, where `nvservices`'s original `0x24`-byte opcode-`0x10` packet sits in EMEM `0x800..0xfff`.

### 3.4 Track B Step B1 RESULTS (2026-12-28, run tag `146e`) — DONE

Mode 38 `GSP-BAR0-RO` (`probeGspBar0RoSnapshot`, `gsp_mem_audit.cpp`): pure read-only BAR0 snapshot, zero writes, no port latches, no queue writes. `FECS RESULT: OK`, console stayed up (no reboot needed). Decision-gate answers:

1. **GPU fuse:** `FUSE_CTRL 0x00820000 = 0xbadf5040` (L0-blocked); `OPT_SECURE_GSP_DEBUG_DIS 0x0082074c = 0x00000001` → **bit0=1, GSP debug disabled (production firmware)**; `FUSE_PKC_GSP_ALGO_DIS 0x00820754 = 0x00000002` (bit1 set).
2. **PFB MMU client PLMs `0x1fa7d8..0x1fa7f8`: ALL READABLE**, uniform `0x0004eb8f` across all 9 clients (PMU, SEC, NVDEC, NVENC, NVJPG, GSP, FECS, GPCCS, FBFALCON). Not `0xbadf`-gated.
3. **PFB VPR/WPR:** `VPR_MODE = 0x00100240`; `WPR_ALLOW_READ = 0x00000cc0`; `WPR_ALLOW_WRITE = 0x08000cc0` — both WPR values match the 2026-12-27 FECS-track readings (cross-run stable; `0xcc0` still undecoded beyond the per-WPR 4-bit hypothesis).
4. **GSP falcon DMA/PLM:** `DMACTL = 0x80`; DMATRF idle (`CMD=0x2`, `XFER_STATUS=0x10`, bases `0`); `SCTL = 0x3000`; scheduler `A00 = 0x8` (**bit0=0, command gate closed**), `A24 = 0x1` (init bit set), `A98 = 0x11`; `RESET_PLM 0x1103c4` read `0xffffffff` (**inconclusive** — for a PLM this could be legal "all levels", our sentinel rule counts it blocked; treat as unknown); `GSP_PLM 0x110b84 = 0xbadf5040` (**L0-blocked**).
5. **PRISCV PLM/BCR:** `STATUS_240 = 0xbadf5720` and PLM `0x111320/324/328 = 0xbadf5040` (**all L0-blocked**); `BOOT_VEC = 0x00080000` (+hi `0`); `CPUCTL = 0x80` (running); `BR_RETCODE = 0x3`; `BCR_CTRL = 0x11`; `BCR_DMACFG` and **all** `BCR_DMA_PKC/FMCCODE/FMCDATA` words = `0x00000000` → **no retained boot PAs in the BCR DMA registers** (gate question answered: BCR exposes nothing).

**L0-blocked set (B2 Test #4 candidates, all confirmed this run):** `NV_PMC_BOOT_42 0x00000108` (`0xbadf5040`), `GSP_PLM 0x00110b84` (`0xbadf5040`), `PRISCV_STATUS_240 0x00111240` (`0xbadf5720`), `PRISCV_PLM_320 0x00111320` (`0xbadf5040`), `FUSE_CTRL 0x00820000` (`0xbadf5040`).
**B2 candidate correction:** `PFB_MMU_GSP_PLM 0x001fa7ec` is **READABLE** (`0x0004eb8f`) — drop it from the B2 "L0-blocked" test list (§3.3 step B2 item 3); use `NV_PMC_BOOT_42 0x108` or `PRISCV_PLM_320 0x111320` instead.

---

### 3.5 Track B Step B2 RESULTS (2026-12-28, run tag `940c`) — DONE

Mode 39 `GSP-READ-MEM` through the live retail scheduler's proven opcode-`0x10` path (run right after a fresh boot so the command ring was at `0x800`). `FECS RESULT: NOT OK (reads ran, but detach failed, reboot)` — the run ends in the expected reboot; all findings stand:

1. **Controls matched** (own packet `0x4b485631`; PRIV `GSP_HWCFG 0x110108` = CPU BAR0 `0x8040c060`) — the command-`0x10` path was healthy.
2. **LIVE DECRYPTED PRODUCTION GSP IMEM/DMEM IS READABLE WITHOUT KEYS:** `DMEM[0x180008] = 0x0b22d482`, `IMEM[0x100000] = 0x0093a009` — real, non-sentinel words. Both differ from the debug image's landmarks (`0xf1f2f3f4`, `0x02930000`), confirming the retail image is distinct (single-word samples; a multi-word dump is the natural follow-up).
3. **ACR tail status known: scrubbed/never resident.** `IMEM[0x105c00] = 0x00000000`, `DMEM[0x181800] = 0x00000000`.
4. **L2-PRIV verdict — GSP does NOT see through the PL0 gate either:** reading `PRISCV_PLM_320 (0x111320)` and `GSP_PLM (0x110b84)` via opcode `0x10` produced **no reply at all within 1 s**, the MAILBOX0 counter **froze** (`0x00004c30`, unchanged over 1 s), and the detach command could no longer be sent ("queue busy"). This is the **same synchronous-lw-trap failure mode as `GSP-READ-SYS`** (0x10319e → 0x1031d0 → halt at 0x104da4): the scheduler's M-mode `lw` at these registers faults instead of returning a `0xbadf` sentinel — the `0xbadf5040` gate is enforced *against the GSP itself* on this path, not just against CPU PL0. Level-2 PRIV visibility is therefore **not** confirmed; these two registers are unreadable from both sides of the boundary.

**Hardware note:** the two unanswered packets remain in the command ring (head `0xe00`, frozen tail); the console MUST be rebooted after this run (GPU scheduling pauses).

**First-attempt note (tag `5b8e`):** blocked with zero commands sent — the command ring was empty but its head sat at the end (`0x01000fe0`; uptime effect, nvservices fills from `0x800` upward). The donor now waits up to 20 s for a rewind and otherwise exits cleanly; running this probe first-thing after a fresh boot avoids it entirely.

---

### 3.6 Track B Step B3 RESULTS (2026-12-28, run tag `7802`) — DONE

Mode 40 `GSP-DUMP` completed the **entire 56 KiB retail dump**: `sdmc:/kaihen/dumps/gsp-dump-7802.bin`, exact expected size `57,392 B` (collect-all: 25 erpt reports). Phases: **EMEM 8192/8192 B** (1347/2048 words nonzero; nvservices's untouched command/message rings incl. its original `command 0x10` `"gsp"` VM packet preserved by capturing first), **IMEM 24,576/24,576 B**, **DMEM 24,576/24,576 B** — the full live decrypted retail scheduler `.text`/`.data`, read one word per opcode-`0x10` packet with the ring-wrap protocol, MSG_HEAD/TAIL advancing in lockstep (~70 s). Self-check: `IMEM[0] = 0x0093a009` **matches tag `940c`** (deterministic code); `DMEM[0x180008] = 0xb640d72f` differs from `940c`'s `0x0b22d482` — live runtime state, changes between runs.

**Phase 5 partial map (halted at probe #3 per the stop-on-first-timeout rule):**
- READABLE: `0x01401040` (PRGNLCL_FALCON_MAILBOX0) = `0x0000739d`; `0x01410000` (PRGNLCL_RISCV) = `0x00000000`.
- **TRAPS GSP: `0x01456000`** (no reply within 1 s, MAILBOX0 frozen) — probes 4–9 (`0x01280000`, `0x01440000`, **BROM `0x00080000`**, past-IMEM `0x00106000`, past-DMEM `0x00186000`, `GSP_PLM 0x110b84`) were **skipped untested**.
- Verdict: `FECS RESULT: OK (dump complete; phase5 halted at PRGNLCL_01456000, detach skipped, reboot)` — the text checkpoint had already published the full dump, so the halt cost nothing.

**Offline analysis of `gsp-dump-7802.bin` (verified word-for-word against the file):**

1. **Retail IMEM == debug image, modulo a 16-byte prologue:** live `IMEM[0x100010..0x105bff]` vs `automatic-scheduler.text.dec.bin` = **23536/23536 bytes identical** (no-shift compare only 1752/23536). The leaked debug files are missing their first 16 bytes (IV-offset bug in the original decryption script); live retail prologue = `0093a009 01130000 01930000 02130000` (RV64C jump + register clears). `IMEM[0x105c00..0x105fff]` = all zero. **Verdict: zero retail-only commands, zero hidden code.**
2. **DMEM landmarks at +0x10:** `DMEM[0x180018] = 0xf1f2f3f4`, `DMEM[0x18001c] = 0x3b9aca00` (the debug landmarks). `0x180010..0x180017` = per-boot random words incl. the live 64-bit stack canary `0xa7e543eb_7f4edce3` (verified idx4..5 = `7f4edce3 a7e543eb`). Live `.data` vs debug `data.dec.bin`: 5777/6128 bytes same — the 351 diffs are live runtime state (counters, ring pointers).
3. **Retail PKC manifest recovered unscrubbed from high DMEM `0x185800..0x185fff` — and it is the `automatic-scheduler` manifest, identical to the debug manifest in every policy byte:** live RSA-3072 signature (382/384 bytes nonzero), manifest header at `0x185980` = `aa010301 00000400 0018005c 00000000`, 48-byte SHA-384 digest (48/48 nonzero). Live `0x1859c0..0x185fff` vs **`automatic-scheduler.manifest.dec.bin[0x1b0..]`** (same +16-byte IV-offset shift as `.text`/`.data`): **1593/1600 bytes identical; the only 7 differing bytes are the 12-byte print-ring footer at `0x185ff4..0x185fff`** (`00000021 00000ff0 f007ba11` live vs zeros in the static debug manifest — live print-ring state). The signature/header/digest region `0x185800..0x1859bf` differs entirely (0/448) — expected, that is the retail signature. *(Earlier note in this section compared against the wrong reference — `acr-gsp.manifest.dec.bin` — which showed ~150 diffs; those were the genuine retail-vs-acr-gsp differences in `secretMask` and `deviceMap`, see below.)*
   - **`secretMask` = `0x00000000`** for the retail automatic-scheduler (vs `0x80000001` for acr-gsp: SCP secrets enabled there) — the retail scheduler has **zero SCP secrets enabled**.
   - **`deviceMap`** (`0x185a10..0x185a1b`, 4-bit nibbles: `0xb`=locked RW, `0x9`=locked RO, `0x8`=locked NO-ACCESS): retail = `038bbb8b 89898888 8888888b 00000088` (vs acr-gsp `33b8bb8b 8b89bb8b bbbbbbbb 000000bb`) — **almost every upper device group is locked NO-ACCESS even from M-mode, including SE/SCP `0x0144xxxx`**.
4. **BROM-locked corePmp hardware map (verified by arithmetic: stored pmpaddr == (base+size-1)>>2):** `DMEM[0x185a20] = 0x9b9b9b9d` (cfg bytes `9d,9b,9b,9b`), addr regs `0x185a40..`: `IMEM 0x00100000..0x0013ffff R+X (L,NAPOT,0x9d) · DMEM 0x00180000..0x001bffff R+W · EMEM 0x01200000..0x0123ffff R+W · "gsp" GVA 0xa0000000_00000000..0xa000ffff_ffffffff R+W · PRGNLCL 0x01400000..0x014fffff R+W (1 MiB, `0x0053ffff`) · BAR0 PRIV 0x20000000_00000000..0x20000000_03ffffff TOR R+W (`0x8b`) with a no-perm boundary entry (`0x80`)`. **Consequences:** BROM `0x00080000`, `0x01280000`, and the `0x6060/0x8060` DMA ranges are outside the locked map → any M-mode `lw` there traps (`mcause=5`) — fully explaining `GSP-READ-SYS` and the `0x01456000` halt (that region is unmapped; the real DMA/CCC registers sit at `0x01455c00/d00/e00` per the scheduler's lui+offsets). The B2 PLM trap (`0x111320`) is NOT PMP (PMP allows the whole PRIV TOR window) — it is the PRI privilege gate enforced above PMP. ioPmp words verified live: `DMEM[0x185bc0] = 0x0004ffff`, `DMEM[0x185bc4] = 0x000615ff` (both in `automatic-scheduler.manifest.dec.bin` at file offsets `0x3b0`/`0x3b4`; the manifest page is hardware-locked against external DMA/IO). **Combined with `secretMask=0` and the locked `deviceMap`, the retail automatic-scheduler has no access to SE/SCP/key material even from M-mode — the GSP key-material track is closed offline.**
5. **Live runtime state:** DMEM Window-#2 GPU channel/runlist PAs verified at `0x1803e8/0x18042c/0x180470/0x1805c0/0x180604/0x180648` (+ repeats at `0x1812bc..`): `0xd72ff000, 0xd7302000, 0xd7304000, 0xd730c000, 0xd730e000, 0xd7310000`. Live falcon mailbox mirror `DMEM[0x181380] = 0x7394` vs Phase-5's `0x01401040` read `0x0000739d`. EMEM reply area 91/512 words nonzero; the command area holds live nvservices scheduling packets (boot-time `command 0x10` had already rotated out; Window-#2 GPU PA `0xd730c000` embedded at EMEM `0x838`); `EMEM 0x1000..0x1fff` = power-on SRAM noise (entropy 7.897 bits/byte, popcount ratio 0.5031).

**GSP track status after B3 (offline):** the retail scheduler == debug image (zero retail-only code), the retail manifest is policy-identical to the debug manifest (secretMask=0, locked deviceMap, identical corePmp/ioPmp modulo the two verified ioPmp words), and every trap seen this campaign is explained by PMP/PRI/AV checks. **B4 (mode 41) is therefore demoted to an optional trap-confirmation only — there is no key material behind `0x0144xxxx`** (deviceMap locks SE/SCP NO-ACCESS even from M-mode; secretMask=0), and BROM/`0x01280000` are PMP-blocked by the manifest itself. The mode-41 donor build remains staged but a run adds only confirmation, not new access. The `"gsp"` VM syncpoint question moves to the untouched EMEM packets already in `gsp-dump-7802.bin` (boot-time `command 0x10` had rotated out; the live scheduling packets are in the dump for offline decode).

---

## 4. Track C — `nvkernel` Untriaged IPC Surface & `Class3` Lifetimes

### 4.1 Complete Static Triage of Untriaged `KDriverSession` Commands (`nvkernel_mem.bin`)

Verified directly from `nvkernel_mem.bin` (`SHA-256 33338b00...4c409`) and `evidence/modules/nvkernel/TIPC-COMMANDS.md`:

| Cmd | Handler | Wire In → Out | Call Targets | Verified Role & Security Verdict |
|---:|---|---|---|---|
| **103** | `0x112500` | 16 B → 8 B | `0x3d3d0`, `0x25c80`, `0x25b80` | Allocates a `0x02000000\|...` token backed by an already-owned carveout pool (`0x82050000` 16 MiB pool). Checks `0x1000 <= size <= 0x7fffff000`, page-aligned, `device <= 7`. No `SVC 0x81`, no arbitrary PA. |
| **104** | `0x113160` | 8 B → 4 B | `0x11f270`, `0x199e0` | Releases `KDrv 103` carveout-backed token. |
| **203** | `0x114d30` | 32 B → 4 B | `0x120910`, `0x80320`, `0x6f120` | Driver-AS VA reservation create (non-present PTE `0x8`, mirrors `KGsv 203`). Level-0 GMMU only. |
| **204** | `0x115370` | 20 B → 4 B | `0x120910`, `0x8c560`, `0x6f120` | Driver-AS VA reservation remove (mirrors `KGsv 204`). |
| **208** | `0x116df0` | 28 B → 4 B | `0x136b80`, `0x14700`, `0x136fc0/e60`, `0xd7a00` | Driver-AS range-guarded (`0x14700` 2 MiB) PTE attribute/unmap helper. Level-0 GMMU only. |
| **209** | `0x117870` | 56 B → 4 B | `0x138030` | Driver-AS mapping/remap helper. Level-0 GMMU only. |
| **256** | `0x1179c0` | 8 B → 4 B | `0xac90`, `0x120910`, `0x6f120` | Driver-AS epoch synchronization / TLB-invalidation completion barrier on event slot. |
| **271** | `0x118300` | 12 B → 20 B | *(inline)* | Validates nonzero 8 B tag + `as_idx <= 7` (`tst w23, #0xf8`), returns 16 B AS geometry metadata. Read-only. |
| **501** | `0x11a2c0` | 8 B → 8 B | `0x10b4c0` | Creates a Driver GPU Address Space (`AS`). |
| **502** | `0x11a5b0` | 4 B → 4 B | `0x10bc80`, `0x10bf20` | Destroys a Driver GPU Address Space. |
| **504** | `0x11a7a0` | 4 B → 12 B | `0xf6bc0`, `0xf6d60` | Queries root PDB physical address (`0x11aa94`) of a Driver AS. |
| **505** | `0x11ac70` | 52 B → 4 B | `0x138320` | Validates region selector `(w7 - 8) <= 7` (carveout/fixed regions) and maps into Driver AS. |
| **506** | `0x11adb0` | 32 B → 4 B | `0xf6bc0/d60`, `0x20ea0`, `0x21400` | Validates 40-bit page-aligned `[start, end]` (`lsr x10, x9, #40`), nonzero token, aligned offset `<= 0x7fffffffffff000`; unmaps/updates Driver AS entry. |
| **507** | `0x11b4c0` | 12 B → 20 B | `0xf6bc0/d60`, `0x6f5a0` | Queries Driver AS PDB / page-table descriptor info. |

- **Strategic verdict on `KDriverSession` fuzzing:** Because `nvkernel` is an **EL0 process** (and we already hold 100% of `nvkernel`'s KAC capabilities directly through `nvkernel-probe.nso`), memory-safety fuzzing of `KDriverSession` commands `203–507` has **zero privilege-escalation value** over what our `nvkernel` donor already executes cleanly. This closes the `KDriverSession` fuzzing rationale completely.

### 4.2 `KUserWorkerSession 103 / 104` (`Class3` Memory Lifecycle) — The One Useful Track C Surface

**C1 result (2026-12-28, static only, no console run): Class3 releases memory at least as carefully as Class1.**

| Question | Class1 (`101/102`) | Class3 (`103/104`) |
|---|---|---|
| Overlapping registrations | refused (`200f3`) | allowed; shared segments with a reference count (`+0x88`, max 255), split at the edges (`0x55a40`) |
| Pins | one `SVC 0x81` per extent, `0x82` on release | every registration pins its whole range again and unpins the same range (`0x471cc`, `0x562a4`) |
| Unmap leaves a "flush pending" stamp on the object | yes, `+0x58/+0x5c` (`0x7f400`) | **no** (`0x7fac0`) |
| Wait before unpinning | depends on the stamp (`0x54e60`): none, one address space, or global | **always global**: record kind 2 (`0x572f0`), all 64 slots, command `0x80000003` (`0x11134..0x11540`) |
| Release while still mapped | `304f3` if the count at `+0x60` is nonzero | `304f3` if the count at `+0x38` is nonzero (`0x488a4`) |

- The missing stamp looked like a bug, but the unconditional global wait covers it.
- `Worker 213` ignores a failed `0x7fac0`. That is safe here: the page count only drops on success, so `104` then refuses the release.
- Type 7 GPU regions count mappings per page (`0x9ed40`). Mapping needs a live Class3 token, and `104` removes the token first. Release then unmaps any pages left (`0x56840`) and stops nvkernel if a page counter is not zero (`0x55fe0`).
- Registration and release of overlapping ranges exclude each other through the interval guard (`0x24ec0`), which is held across the whole wait.
- `103` undoes a failed registration with matching pin and unpin ranges.
- Owner teardown (`0x21960`) removes all address spaces first, then drains both classes.
- Not proven: real GPU flush timing, and kernel behaviour when a pinned page is remapped (`PIN-REMAP`, 2026-12-28: every removal or remap it could try was refused; audit §5). Class3 does not compare the new physical address with the stored one for a shared segment. `SVC-PIN` saw heap shrink refused on a pinned page; other remap calls were not tested.

- `Worker 103` (`0x46aa0..0x481e0`) is the **only** other user-reachable `SVC 0x81` (`0x320`) / `SVC 0x82` path (`0x471cc` / `0x475fc` / `0x47674` / `0x47a28`) besides `Worker 101` / `KGsv 101`.
- It creates **`Class3`** memory objects (`owner+320/+330` registry, mapping-node `type=1`, `+38` refcount/claims, `+40` links, `+60` token), using a 32-slot event array (`cmp w27, #0x20`) and inserting physical extents into the shared physical-interval RB-tree (`0xf640`). `Worker 104` (`0x481e0`) tears them down via `0x548b0` / `0x199e0`.
- **Why it matters for EL1 / isolation testing (and not `nvkernel` fuzzing):**
  - `HANDOVER-NVKERNEL-UNMAP.md` documented that `Worker 213` ignores `7f400`/`7fac0` failure codes and that `Class3` unmap/epoch retirement was never tested live (and `NVKERNEL-DMA-AND-MMIO-AUDIT.md` §5 explicitly noted *"Class3 mappings were not checked"* in `GPU-RACE`!).
  - **Track C Test Plan (optional, after Track A & Track B):**
    1. Offline static trace of `Worker 103` (`0x46aa0..0x481e0`) vs `Worker 101` (`0x45ce0`) to document the exact difference in `SVC 0x81`/`0x82` arguments, pinning behavior, and `Class3` epoch retirement (`7fac0 -> 7fea0`).
    2. If `Class3` uses a different invalidation/retirement path than `Class1`, run a single `GPU-UNMAP`/`GPU-RACE`-style check on a `Class3` mapping to confirm whether GPU TLB invalidation and `SVC 0x82` unpinning hold identically.

---

## 5. Master Execution Order (Recommended Priority)

| Priority | Track | Action | Risk / Console Impact | Key Question Settled |
|---:|---|---|---|---|
| **1** | **B1** | **DONE 2026-12-28** (run tag `146e`, §3.4). Pure read-only BAR0 snapshot (`0x82074c`, `0x1fa7d8..f8`, `0x111320..28`, `0x111668..84`, `0x11010c..28`) | **Minimal** (pure RO MMIO, no queue write) | PLMs readable (`0x0004eb8f` uniform), GSP debug fuse = production, BCR DMA all zero (no boot PAs); L0-blocked: PMC_BOOT_42/GSP_PLM/PRISCV PLM |
| **2** | **A1** | **DONE 2026-12-28** (64 KiB window, closes at unregister; audit §5.1). Fix alignment blind spot in `GPU-GRANULE` (64 KiB control or known-PA via `SVC 0x81`), then run `GPU-GRANULE` | **Low** (own buffer, erpt report, reboot if exposed) | What opens GPU SMMU, 4 KiB vs 64 KiB granule, whether teardown closes it |
| **3** | **A2** | **DONE 2026-12-28:** `0x90` has no memory to give (`0xd001`), so real releases are untestable from here; audit §5. Query `InfoType 34`/`35` + `chat` donor `SVC 0x90`/`0x91` test | **Low** (read-only + own ASLR page) | Confirms `SVC 0x87` pool semantics and `SVC 0x90`/`0x91` `0xd7` Window #2 origin |
| **4** | **B2** | **DONE 2026-12-28** (run tag `940c`, §3.5; first attempt `5b8e` blocked by ring position, zero writes). Live-scheduler reads of `DMEM[0x180008]`, `IMEM[0x100000]`, ACR tail, 2 L0-blocked PRIV regs | **Medium** (writes live GSP queue; reboot required and done) | **Production GSP IMEM/DMEM readable without keys** (`0x0b22d482` / `0x0093a009`); ACR tail zero; L2-PRIV **not** confirmed — PLM registers trap the scheduler's `lw` (same failure mode as `GSP-READ-SYS`) |
| **5** | **A3** | (The pool question is answered by `GRANULE-415`, audit §5.1.) Two-process `nvkernel` donor test of cross-process `SVC 0x81`/`0x82` + live `SVC 0x84`/`0x85` | **Medium** (EL1 lifetime edge cases; may crash/reboot) | Closes the largest untested EL1 SVC lifetime gap + resolves `FECS-D11` pool confounder |
| **6** | **C1** | **DONE 2026-12-28: no lifetime gap found, no hardware check needed (§4.2).** Static diff of `Worker 103/104` (`Class3`) vs `Worker 101/102` (`Class1`) | **Zero** (offline) | Decides whether `Class3` warrants a `GPU-RACE` hardware check |
| **Parked** | Boot | Wait for older FW zip (22.x) to check XMSS leaf reuse against leaves `2703`/`2704` | **Zero** (offline) | Boot ROM signing statefulness check |
