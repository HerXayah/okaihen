# Switch 2 Research Execution Plan — Agent Handoff (2026-12-28)

> **Purpose:** Self-contained, verified execution plan for an implementing/testing agent working in `/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/`.
> **Target:** Nintendo Switch 2 (Tegra239 / GA10F), FW 23.0.1, `kaiHEN` donor runtime.
> **Companion reference:** [README.md](README.md) (full offline fact-check & binary evidence).

---

## 0. Non-Negotiable Ground Rules (Read First)

1. **NEVER write to NAND.** Read-only NAND discipline applies everywhere outside explicitly authorized `erpt:c` donor telemetry. Do not touch BIS, PRODINFO, boot partitions, or system saves.
2. **NEVER write to MC, PMC, or Fuse MMIO registers.** Read-only inspection only.
3. **NEVER guess offsets, SVCs, or wire layouts.** Verify every register, SVC, and IPC struct against `Documentation/SystemDump/`, `Documentation/npdm-matrix.json`, `Documentation/ns2research/`, or the local binaries in `kaihen/re/`.
4. **One stage / one test at a time.** Do not batch risky console runs together. Reboot after any run that modifies live GPU/GSP state or leaves a pinned/exposed page behind.
5. **Do not push to the Switch without user approval.** Build locally, stage artifacts in `kai-local/` (or report exact `build/` paths + SHA-256), and let the user copy and run on hardware.
6. **Build cleanly:** `export DEVKITPRO="${DEVKITPRO:-/opt/devkitpro}"`. `nvgpu-probe` compiles with `-Wall -Wextra -Werror`. Keep files small and modular.
7. **Mode numbering note:** `nvgpu-probe` (`programs/donors/nvgpu-probe/source/fecs_audit.cpp`) already uses modes `1..39` (`36 = GPU-GRANULE`, `37 = PAGE-EXPOSE`, `38 = GSP-BAR0-RO`, `39 = GSP-READ-MEM`). Start the next `nvgpu-probe` mode (`B3` `GSP-DUMP`) at **`40`**.
8. **Update Hindsight & docs** after each verified hardware result (and record any discrepancy against prior claims).

---

## 1. Verified Corrections — Do NOT Repeat These Earlier Mistakes

Every item below was independently verified against `Documentation/npdm-matrix.json`, `Documentation/SystemDump/`, `kaihen/re/`, and `splprobe/more/gsp-debug-probe-bundle/decrypted_debug/`. Treat these as ground truth:

1. **`0x00807fff` in 11 NPDMs is NOT WPR1:** In Horizon KAC encoding, 15 trailing 1-bits (`0x7fff`, bit 15 = 0) is **`HandleTableSize = 0x80` (128 handles)**, not a memory-map entry (`0x3f`/`0x7f`). Ignore `HANDOFF-WPR1-CAMPAIGN-2026-12-25-GEMINI-CORRECTIONS.md` §1 on `00807fff`.
2. **Exact Switch 2 private SVC KAC grants (`>= 0x80`, all 90 NPDMs):**
   - `nvkernel` (`040000000000004f`, `acid.flags=0x49`): `0x80, 0x81, 0x82, 0x84, 0x85, 0x90` (**no `0x91`**)
   - `nvservices` (`0400000000000019`, `acid.flags=0x49`): `0x80, 0x84, 0x85, 0x90` (**no `0x91`**)
   - `gsv1` (`0400000000000081`, `acid.flags=0x49`): `0x80, 0x84, 0x85, 0x87, 0x88` (**no `0x90`, no `0x91`**)
   - `chat` (`040000000000004a`, `acid.flags=0x09`): **`0x80, 0x90, 0x91`** (**only sysmodule with `0x91`**)
   - `gsv3` (`0400000000000083`): `0x80` only; `gsv4` & `vi2.autogen`: **none**.
   - Exactly the 3 `SVC 0x84/0x85` modules (`nvservices`, `nvkernel`, `gsv1`) have `acid.flags` bit 6 (`0x40`) set.
3. **`gsv1` `SVC 0x87` (`0x10801`) root cause:** At `gsv1 0x356a8..0x35950`, `gsv1` queries **`svcGetInfo(&size, InfoType=35 [0x23], handle=0, sub=0)`** and maps that entire global secure pool in one `SVC 0x87(va, size)` call (`0x35950 -> 0xc92c0`). Stock `gsv1` already holds that pool at runtime, which is why a second `gsv1` donor gets `0x10801` (`LimitReached`). (`gsv1` `0xa48ec` also queries **`InfoType=34 [0x22]`**.)
4. **GSP apertures, `g+0xf90` `"gsp"` VM, and `command 0x10`:**
   - `nvservices` `0x926e0 -> 0x715d0` and `0x93640` prove **`g+0xf90` (`"gsp"` VM, bit 7) IS active on stock firmware** and maps Host1x syncpoints into GSP's GMMU for `command 0x10`.
   - `automatic-scheduler.text.dec.bin` (`0x103db4`) adds **`0xa000000000000000`** (Peregrine's GVA/GMMU aperture) to `read_address` and executes `lw` (writing the result to BAR0 `0x110808`).
   - `0x10537c`'s `0x6060...`/`0x8060...` ranges are T239 DMA/CCC physical bus ranges (not discrete-GPU `0x6180...`/`0x8180...` and **not** `lw`-readable in M-mode—which is why `GSP-READ-SYS` trapped to `0x10319e -> 0x104da4`).
   - **Overwrite trap:** `0x103dc2` writes the new pointer into `DMEM[0x1814b0]` *before* executing `lw` at `0x103dc4`, so do **not** try to read `nvservices`'s previous pointer from `DMEM[0x1814b0]` via opcode `0x10`.
   - `automatic-scheduler` configures **zero** MPU CSRs (full CSR scan verified).
5. **`FECS-D11` & `GPU-GRANULE` blind spot (RESOLVED 2026-12-28, audit §5.1):**
   - `FECS-D11` pinned System-pool pages (`0x00aac00000`, `0x00a2a00000`, `0x00bc200000`), and **0 of 1,651** readable blocks in `new/newnew` lie in `[0x83400000..0xd7000000)`. Do not treat `FECS-D11` as proof that `SVC 0x81` never opens the GPU SMMU.
   - `GPU-GRANULE` (`probe_gpu_granule.c` + `fecs_ext_read_audit.cpp` mode 36) scans only offset `0x0000` of each 64 KiB block (`pa = b << 16`), so a non-64 KiB-PA-aligned `memalign(2M, 2M)` under a 4 KiB SMMU granule would falsely return `INCONCLUSIVE`.
6. **Already-completed probes (do not re-run):** `CUBIN-RUN` (4/4 pass), `BAR0-FALCON v2` (`d9c6`), `ACTMON-GATE` (removed), `GSP-SCHED`, `GSP-EMEM` (`f748`), `GSP-READ` (`7f07`), `SVC-SECURE`, `SVC-PIN`, `FUSE-DUMP` (all safe words + `+0x1c0`), and the 32,256-call SPL package2 oracle are all **done**.
7. **`nvkernel` is EL0:** We already hold `nvkernel`'s full KAC via `nvkernel-probe.nso`. `KDriverSession` commands `501–507` are Driver AS lifecycle / carveout mapping / PDB PA queries (not clock/power/diag). Do not spend cycles fuzzing `KDriverSession`.

---

## 2. Ordered Execution Plan (`B1 ✓ · A1 ✓ · A2 ✓ · B2 ✓ · C1 ✓ → B3 → A3`)

Execute **one step at a time**, verify logs and verdicts, and update `kaihen/docs/README.md` + Hindsight before moving to the next step. **Coordinate so only one agent edits `nvgpu-probe/` or `gpu-cmpt-probe/` at a time.**

---

### Step 1 — `B1`: Pure Read-Only BAR0 Security/PLM/BCR/DMA Snapshot

> **STATUS: DONE 2026-12-28** (run tag `146e`, `FECS RESULT: OK`, no reboot needed). Results recorded in `docs/README.md` §3.4: PFB client PLMs readable and uniform (`0x0004eb8f`), WPR_ALLOW_READ/WRITE `0xcc0`/`0x08000cc0` (matches 2026-12-27), GSP debug fuse bit0=1 (production), BCR DMA words all zero (no boot PAs), L0-blocked set = PMC_BOOT_42 `0x108`, GSP_PLM `0x110b84`, PRISCV_STATUS `0x111240` + PLM `0x111320..28`, FUSE_CTRL `0x820000`. `RESET_PLM 0x1103c4` read `0xffffffff` (inconclusive). B2 candidate correction: `PFB_MMU_GSP_PLM 0x1fa7ec` is readable — use `0x108` or `0x111320` as the L0-blocked B2 test instead.

- **Goal:** Capture the remaining pure read-only BAR0 security registers (PLM masks, GSP debug fuse, PRISCV BCR/PLM, GSP DMA config) without writing to any command queue or port latch.
- **Risk:** Minimal (pure 32-bit BAR0 reads, zero writes, no reboot expected). Guard every read with sentinel decoding (`0xbadfxxxx`, `0xbad0xxxx`, `0xdeadxxxx`, `0xffffffff`).
- **Files to edit:**
  - `kaihen/programs/donors/nvgpu-probe/source/gsp_mem_audit.cpp` (add `probeGspBar0RoSnapshot`, or extend a clean new mode **`38`** in `fecs_audit.cpp` / `fecs_audit.hpp`)
  - `kaihen/programs/gpu-cmpt-probe/source/probe_donor.c`, `probe_common.h`, `main.c` (menu entry **`GSP-BAR0-RO`**)
- **Exact BAR0 offsets to read (32-bit RO only, verified in `splprobe/more/e0sh5i.md` & `nvservices`):**
  1. **GPU Fuse:** `0x00820000` (`FUSE_CTRL`), `0x0082074c` (`OPT_SECURE_GSP_DEBUG_DIS`), `0x00820754` (`FUSE_PKC_GSP_ALGO_DIS`)
  2. **PFB MMU Client PLMs:** `0x001fa7d8` (`PMU`), `0x001fa7dc` (`SEC`), `0x001fa7e0` (`NVDEC`), `0x001fa7e4` (`NVENC`), `0x001fa7e8` (`NVJPG`), `0x001fa7ec` (`GSP`), `0x001fa7f0` (`FECS`), `0x001fa7f4` (`GPCCS`), `0x001fa7f8` (`FBFALCON`)
  3. **PFB VPR/WPR control:** `0x001fa800` (`VPR_MODE`), `0x001fa814` (`WPR_ALLOW_READ`), `0x001fa818` (`WPR_ALLOW_WRITE`)
  4. **GSP Falcon DMA / PLM:** `0x0011010c` (`DMACTL`), `0x00110110..0x00110128` (`DMATRF*` / DMA regs, step 4), `0x00110240` (`SCTL`), `0x001103c4` (`RESET_PLM`), `0x00110b84` (`GSP_PLM`), `0x00110a00` (`SCHED_CTRL_A00`), `0x00110a24` (`SCHED_A24`), `0x00110a98` (`SCHED_A98`)
  5. **PRISCV PLM / BCR:** `0x00111240` (`STATUS`), `0x00111320/324/328` (`PLM`), `0x00111380/384/388` (`BOOT_VEC`/`CPUCTL`), `0x0011165c` (`BR_RETCODE`), `0x00111668..0x00111684` (`BCR_CTRL`, `BCR_DMACFG`, `BCR_DMA_PKC/FMCCODE/FMCDATA_LO/HI`)
  - *Do NOT read* `0x0140xxxx`/`0x0145xxxx` in this first pass unless verified safe against `nvservices` (those are GSP-local offsets, not guaranteed host BAR0 offsets).
  - Publish an `erpt:c` snapshot (`nvgpuAuditPublishSnapshot()`) between register groups so if any single offset faults/hangs, the last printed group pins it.
- **Success criteria:** Clean `FECS RESULT: OK` with full register table logged to `sdmc:/kaihen/logs/fecs-probe.txt`.
- **Decision gate:** Record whether `PFB_MMU_*_PLM` and `GSP_DMATRF*`/`PRISCV_BCR_*` are readable or `0xbadfxxxx`-gated, and note any boot PAs retained in `BCR_DMA_*`.

---

### Step 2 — `A1`: Fix Alignment Blind Spot in `GPU-GRANULE` & Run It

**DONE 2026-12-28:** 64 KiB window, opened by registration (SVC `0x81`), closed at release. The alignment fix was not needed. `GRANULE-415` and `PAGE-EXPOSE` then showed that system-pool pages stay shut. Results in audit §5.1.

- **Goal:** Determine definitively (1) which exact call opens the GPU's untranslated SMMU window (`SVC 0x80` vs `gsvGpuRegisterMemory`/`SVC 0x81` vs `gsvGpuMap`), (2) whether exposure is 4 KiB or 64 KiB granular, and (3) whether release closes the window cleanly.
- **Risk:** Low (operates only on launcher's own 2 MiB buffer; leaks buffer and requests reboot if window stays open; uses `erpt:c` per step).
- **Files to inspect/edit:**
  - `kaihen/programs/gpu-cmpt-probe/source/probe_gpu_granule.c`
  - `kaihen/programs/donors/nvgpu-probe/source/fecs_ext_read_audit.cpp` (mode 36)
  - Also check the newly added `mode 37` (`probeGpukExposePage`) in `fecs_audit.cpp` to ensure no duplicated work and to see if `mode 37` already resolves part of the PA alignment question.
- **Required fix before running `GPU-GRANULE`:**
  - Currently `probe_gpu_granule.c` registers only page `0` (`buf + 0`) and relies on Phase A (`pa = b << 16`) finding `marker | 0` at offset `0x0000` of some 64 KiB block.
  - **Fix:** Add a brief **alignment pre-check** on a separate 64 KiB slice of `t.buf` (e.g., `t.buf + 0x100000`, 16 consecutive pages): set attr `0x20`, register 64 KiB, map 64 KiB, run one FECS mode-36 pass to find a block `b` where `pages[0]` matches `marker | (256 + k)`. That gives the exact page index `k` that sits at physical offset `0x0000` of a 64 KiB physical block (`pa_aligned_page = t.buf + (k & 0xf) * 0x1000`). Unmap, unregister, clear attr `0x20` on the pre-check slice, confirm it is blind, and then run the 6-step single-4 KiB-page `GPU-GRANULE` test on `t.buf + (k & 0xf) * 0x1000` (guaranteed physically 64 KiB-aligned!).
- **Decision criteria:**
  - `EXACT`: 4 KiB SMMU window that opens cleanly and closes on release → SMMU isolation holds; offline `sweep_exposure.py` hits came from multi-page registrations or uncaptured ASes.
  - `OVER-EXPOSED WHILE REGISTERED, closed after release`: 64 KiB SMMU granule confirmed for 4 KiB registration. Log exact `own/16` count and which step (`registered` vs `mapped`) opened it.
  - `WINDOW STAYED OPEN`: Real isolation anomaly—stop immediately, save logs, and reboot before running anything else.

---

### Step 3 — `A2`: `InfoType 34/35` Query + `chat` Donor (`SVC 0x90`/`0x91`) Lifecycle Probe

> **STATUS: DONE 2026-12-28** (run tag `5968`, `SVC-CHAT`, donor svc-lifetime as chat `040000000000004a`; results in `docs/README.md` §2.5 items 2–3 and audit §5). Verdicts: `InfoType 34` refused under chat for both `self` and `handle=0` (`0xe401`) — **gsv1 disassembly confirms the cause: at `gsv1_text.bin 0xa48a0..0xa49f8` the `w1` passed to `svcGetInfo(34, w1, 0)` is a TransferMemory handle** (mapped right after via `svcMapTransferMemory`, `0x11b8`), so the self/0 forms were never valid queries. `InfoType 35` refused for `self` (`0xe401`), **succeeds with `handle=0` (rc=0) returning `0`** — `handle=0` is the *global* query form, and the cleanest fit is that InfoType 35 returns the **remaining free bytes of the global `SVC 0x87` secure pool** (`0` because stock gsv1 already mapped it — matching gsv1 `0x356c0`'s size==0→`0x80f3` check and SVC-SECURE's `0x10801`). All seven `0x90`/`0x91` negative checks refused cleanly. `SVC 0x90` **fails `0xd001` (out of memory) at `0x4000` and `0x1000` for chat** — same as nvservices — so the positive lifecycle (MemoryInfo type/attr, Window #2 landing, mismatched `0x91` releases) is untestable on stock firmware. No anomaly, no crash; the optional FECS Window #2 check is void (nothing mapped).

- **Goal:**
  1. Read `svcGetInfo(InfoType=34 [0x22])` and `svcGetInfo(InfoType=35 [0x23], handle=0, sub=0)` live to verify the `gsv1` `SVC 0x87` secure-pool discovery.
  2. Test `SVC 0x90` / `SVC 0x91` (`MapInsecurePhysicalMemory` / `UnmapInsecurePhysicalMemory`) under **`chat` (`040000000000004a`)**—the **only** sysmodule with both `0x90` and `0x91` in its KAC—and verify whether `SVC 0x90` succeeds on `0x1000`/`0x10000` in ASLR space, what `MemoryInfo` type/attr it produces, and whether mismatched `SVC 0x91` calls are properly refused.
- **Risk:** Low (read-only `svcGetInfo` + `SVC 0x90`/`0x91` on own unmapped ASLR space; reports over `srepo:u` with zero NAND writes; checkpointed before each call like `svc-lifetime`).
- **Files to inspect/create:**
  - `kaihen/programs/donors/svc-lifetime/source/main.cpp` (can add a `ChatId = 0x040000000000004aULL` branch alongside `NvkernelId`/`Gsv1Id`/`Vi2Id`, since `chat` SAC includes `srepo:u` and `svc-lifetime` already uses `SrepoTextRelay` with checkpoint-before-call!)
  - `kaihen/programs/gpu-cmpt-probe/source/probe_svc_lifetime.c`, `main.c` (menu entry **`SVC-CHAT-90`**)
- **Exact test sequence inside `chat` branch:**
  1. Log `svcGetInfo`: `InfoType 6/7` (Total/Used memory), `12/13` (ASLR), `20/21` (SystemResource), `29/30` (RemoteRegion), **`34 (0x22)`** (with self handle), **`35 (0x23)`** (with `handle=0` and `handle=self`), `37/38`.
  2. Negative checks (expect refusal): `SVC 0x91` on unmapped ASLR VA, on normal BSS page, size `0`, wrapping size `0 - 0x1000`, `SVC 0x90` over normal BSS page.
  3. Positive lifecycle: find aligned free ASLR VA (`freeRange`), call `SVC 0x90(va, 0x1000)` (and if `0xd001`, also try `0x4000`/`0x10000` and log `InfoType 6/7` before/after).
  4. If `SVC 0x90` succeeds: log `svcQueryMemory` (`type/attr/perm`), write a marker word, test `SVC 0x91` with wrong size (`2*size`), unaligned VA, then clean `SVC 0x91(va, size)`, then double-`SVC 0x91` (expect refusal), and verify `svcQueryMemory` returns `MemType_Unmapped`.
  5. *(Optional follow-up if `SVC 0x90` succeeds and `A1` is done)*: check via FECS whether the `SVC 0x90` page appears in Window #2 (`0xd7000000..0xd7ffffff`) while mapped and disappears after `SVC 0x91`.
- **Success criteria:** Clean log in `sdmc:/kaihen/logs/svc-chat.txt` with exact `InfoType 34/35` values and `SVC 0x90/0x91` verdicts.

---

### Step 4 — `B2`: Targeted Single-Word GSP Opcode-`0x10` Visibility Check (IMEM, DMEM, L2-PRIV)

> **STATUS: DONE 2026-12-28** (run tag `940c`, first attempt `5b8e` was a zero-write block by ring position; results in `docs/README.md` §3.5). Verdicts: controls matched; **live decrypted production GSP IMEM/DMEM readable without keys** (`DMEM[0x180008] = 0x0b22d482`, `IMEM[0x100000] = 0x0093a009` = RV64C `c.j 0x100002` + low half of `li ra, 0`, both differing from debug landmarks); ACR tail zero (`IMEM[0x105c00]`, `DMEM[0x181800]`); **`PRISCV_PLM_320` (`0x111320`) trapped GSP** (`MAILBOX0` froze at `0x4c30`, detach failed) — Level-3 PRI gate holds against GSP M-mode `lw` (note: `GSP_PLM` ran after GSP was already halted). Console rebooted after the run.

- **Prerequisite:** Step 1 (`B1`) completed and reviewed.
- **Goal:** Verify whether the live retail GSP scheduler's already-proven opcode `0x10` read path (`GSP-READ`, mode 34) can read:
  1. GSP DMEM landmark `0x180008` (expected `0xf1f2f3f4` if retail matches debug);
  2. GSP IMEM entry `0x100000` (expected `0x02930000` if retail shares debug prologue);
  3. One BAR0 register that returned `0xbadfxxxx` to CPU PL0 in `B1` (e.g., `NV_PMC_BOOT_42` `0x00000108` or `PFB_MMU_GSP_PLM` `0x001fa7ec`), testing whether GSP reads BAR0 at privilege Level 2.
- **Risk:** Medium — writes to the live GSP command queue (same proven mechanism as `GSP-READ` mode 34). **Reboot console immediately after the run** (GPU scheduling pauses after detaching `nvservices`'s sync counters).
- **Files to edit:**
  - `kaihen/programs/donors/nvgpu-probe/source/gsp_mem_audit.cpp` (add mode **`39`**, reusing `sendCounterCommand` and `gspReadMatches` with the exact proven `read_address = target - 0xa000000000000000ULL` arithmetic)
  - `kaihen/programs/gpu-cmpt-probe/source/probe_donor.c`, `main.c` (menu entry **`GSP-READ-MEM`**)
- **Exact test sequence (stop on first timeout/error, detach, restore EMEM port 3):**
  1. Control #1 (proven): own packet marker (`arg = 0`, expect `0x4b485631`).
  2. Control #2 (proven): PRIV `GSP_HWCFG` (`target = 0x20000000_00110108`, expect CPU BAR0 value).
  3. Test #1 — **DMEM**: `target = 0x00000000_00180008` (`arg = 0x60000000_00180008`), log raw 32-bit word (compare vs `0xf1f2f3f4`).
  4. Test #2 — **IMEM**: `target = 0x00000000_00100000` (`arg = 0x60000000_00100000`), log raw 32-bit word (compare vs `0x02930000`).
  5. Test #3 — **ACR tail check** (only if Tests #1 & #2 succeed): `IMEM[0x105c00]` (`0x60000000_00105c00`) and `DMEM[0x181800]` (`0x60000000_00181800`) to check whether ACR remnants survive or were scrubbed/zeroed.
  6. Test #4 — **L2-PRIV**: one register that returned `0xbadfxxxx` in `B1` (`target = 0x20000000_00000000 + off`, `arg = 0x80000000_00000000 + off`).
  7. Detach (`read_enabled = 0`) + sample `MAILBOX0` counter to confirm GSP stayed alive.
- **Remember:** Do **NOT** read `0x8060...`, `0x6060...`, `0x8180...`, or `0x6180...` via opcode `0x10`—those trap M-mode `lw`. Do **NOT** try to read `DMEM[0x1814b0]` for `nvservices`'s previous pointer (`0x103dc2` overwrites it before `lw`).
- **Decision criteria:**
  - If `IMEM[0x100000]` and `DMEM[0x180008]` return valid code/data words: live decrypted production GSP scheduler IMEM/DMEM is readable (and ACR tail scrub status is known).
  - If Test #4 returns non-`0xbadf` where CPU PL0 got `0xbadf`: confirms Level-2 PRIV visibility from GSP.

---

### Step 5 — `B3` (**DONE 2026-12-28**, run tag `7802`): Full Live Decrypted Retail GSP Dump (`GSP-DUMP`, mode 40)

> **STATUS: DONE 2026-12-28** (results in `docs/README.md` §3.6). The **entire 56 KiB retail dump succeeded**: `sdmc:/kaihen/dumps/gsp-dump-7802.bin`, exact expected size `57,392 B` (collect-all, 25 erpt reports). EMEM 8192/8192 B (1347/2048 words nonzero; nvservices's original `command 0x10` `"gsp"` VM packet preserved by first-capture), IMEM 24,576/24,576 B, DMEM 24,576/24,576 B — full live decrypted retail scheduler, read via the ring-wrap protocol with MSG_HEAD/TAIL in lockstep (~70 s). Self-check: `IMEM[0]=0x0093a009` matches tag `940c` (deterministic code); `DMEM[0x180008]=0xb640d72f` differs from `940c`'s `0x0b22d482` — **live runtime state**. Phase 5 partial map: **`0x01401040` readable (`0x0000739d`)**, **`0x01410000` readable (`0`)**, **`0x01456000` TRAPS GSP** (halted; probes 4–9 skipped untested: `0x01280000`, `0x01440000`, **BROM `0x00080000`**, past-IMEM `0x00106000`, past-DMEM `0x00186000`, `GSP_PLM 0x110b84`). The text checkpoint had already published the dump, so the halt cost nothing. Console rebooted after.
>
> **Offline analysis (verified word-for-word against the file; see README §3.6):** retail IMEM == debug text byte-for-byte after a 16-byte prologue (the leaked debug files are missing their first 16 bytes — IV-offset bug); zero retail-only code; retail PKC manifest + RSA-3072 signature recovered unscrubbed from high DMEM; **the 7 BROM-locked corePmp entries decode the entire Peregrine M-mode address map** (IMEM/DMEM/EMEM/"gsp" GVA/PRGNLCL 1 MiB/BAR0-PRIV TOR 64 MiB) — explaining every trap seen so far (BROM, `0x01280000`, `0x6060/0x8060`, `0x01456000`=unmapped; the B2 PLM trap is the PRI gate above PMP, not PMP itself). **B4 (mode 41), narrowed by the PMP map:** probe the PMP-allowed PRGNLCL apertures at their *verified* offsets — `0x01455c00/d00/e00` (DMA/CCC), `0x01458800` (ACR), `0x01440100..0x0144c700` (SE/SCP/crypto), plus `0x01401040`/`0x01410000` regions already proven readable; BROM `0x00080000` and `0x01280000` are PMP-blocked (one confirmatory probe each, expected trap; run them LAST since they halt GSP); GSP_PLM is the PRI-gate class (also last).

- **Prerequisite:** `B2` (`tag=940c`) proved `IMEM[0x100000]` (`0x0093a009` = RV64C `c.j +2` + `li ra, 0`), `DMEM[0x180008]` (`0x0b22d482`), `IMEM[0x105c00]` (`0`), and `DMEM[0x181800]` (`0`) all read cleanly via opcode `0x10` without trapping GSP.
- **Goal:** Dump **everything safely readable** from the live retail 23.0.1 production GSP scheduler in a single run, streamed cleanly to `sdmc:/kaihen/dumps/gsp-dump-<tag>.bin` + summary log in `sdmc:/kaihen/logs/fecs-probe.txt`:
  1. **EMEM (`0x01200000 .. +emem_bytes`, 8 KiB = `0x2000` per `0x110abc = 0x20`):** captured **FIRST via pure read-only EMEM port 3** *before* sending any command `0x10` (preserves `nvservices`'s untouched command/message rings, including `nvservices`'s real `command 0x10` `"gsp"` VM syncpoint GPU VAs before we overwrite them!).
  2. **GSP IMEM (`0x00100000 .. +imem_bytes`, 24 KiB = `0x6000` = 6,144 words, clamped to `(HWCFG & 0x1ff) << 8`):** entire live decrypted retail production scheduler `.text`.
  3. **GSP DMEM (`0x00180000 .. +dmem_bytes`, 24 KiB = `0x6000` = 6,144 words, clamped to `((HWCFG >> 9) & 0x1ff) << 8`):** entire live retail production scheduler `.data`, BSS, runtime globals, and stack (note: `DMEM[0x1814b0]` / retail equivalent reflects our own pointer because `0x103dc2` stores before `lw`; all other words are untouched live retail state).
- **Risk:** Medium — writes to the live GSP command queue (same proven opcode-`0x10` mechanism as `B2`, strictly within `HWCFG`-verified IMEM/DMEM bounds). **Reboot console immediately after the run.**
- **Files to edit:**
  - `kaihen/programs/donors/nvgpu-probe/source/gsp_mem_audit.cpp` (add `probeGspFullDump`, mode **`40`**)
  - `kaihen/programs/donors/nvgpu-probe/source/fecs_audit.cpp`, `fecs_audit.hpp` (dispatch mode `40`)
  - `kaihen/programs/gpu-cmpt-probe/source/probe_donor.c`, `main.c` (menu entry **`GSP-DUMP`**)
- **Critical Verified Engineering Requirements (DO NOT SKIP ANY):**
  1. **Exact Ring-Wrap Protocol (verified from `nvservices 0xa6ae0..0xa6b60` & `automatic-scheduler 0x100ade..0x100b08`):**
     - Existing `sendCounterCommand()` refuses to wrap after ~56 packets (`offset + 0x24 + 4 > 0x1000`), which would abort after 56 words!
     - Implement `sendCounterCommandWrap(port, command, quiet)` for mode `40`:
       - Require `head == tail`, `(pending & 1) == 0`, `offset = head - 0x01000000u` in `[0x800..0xffc]`, `(offset & 3) == 0`.
       - **If `offset + sizeof(CounterCommand) + 4u > 0x1000u` (needs rewind):**
         1. Write the single 32-bit rewind marker word **`0x00000400u`** (`opcode = 0x00`, `size = 0x04`, little-endian bytes `00 04 00 00`) at `offset` via EMEM port 3 and verify readback.
         2. Set `pkt_offset = 0x800u` (command ring base).
       - **Else:** `pkt_offset = offset`.
       - Write `CounterCommand` (9 words = `0x24` B) at `pkt_offset`, verify readback, confirm `CMD_HEAD` still equals `head` (no race with `nvservices`), then write **`CMD_HEAD = 0x01000000u + pkt_offset + sizeof(CounterCommand)`** (`0x01000824` on wrap).
       - *(Bonus: this also works regardless of starting ring position, eliminating the `5b8e` no-room failure.)*
  2. **Exact Completion Wait & Speed (verified from `automatic-scheduler 0x100ac4..0x100ac6`):**
     - **WAIT on `MSG_HEAD` advancing + matching reply `seq` in `findReply` — NEVER on `CMD_TAIL` alone**, because `0x100ac4` writes `CMD_TAIL` *before* `jal 0x63c` executes `lw` and writes `0x110808`.
     - Rotate `seq` (`u8 seq = (word_idx % 255u) + 1u`, never 0) on every word so `findReply` never matches a stale reply.
     - Use **`port.setVerbose(false)`** and **`svcSleepThread(100'000ull)`** (100 µs poll, up to `10,000` tries = 1 s timeout) inside the dump loop — **zero per-word text logs and zero per-word `erpt` publishes!**
     - Expected runtime at ~180 Hz scheduler tick: `~34 s` for 24 KiB IMEM + `~34 s` for 24 KiB DMEM ≈ **`~70 s`** total.
     - Log one compact progress line every 1,024 words (4 KiB) with `MSG_HEAD`/`MSG_TAIL` so if `nvservices` ever stops draining the reply queue, the exact stall point is recorded.
     - Stop cleanly on the first timeout/refusal and publish whatever was read so far.
  3. **Exact Binary Streaming via Proven `probe_donor.c` `collect_all` Pipeline (`nvgpuAuditPublishRaw`):**
     - `probe_donor.c` (`fetch_nvgpu_attachment`, lines 215–220) automatically routes every `erpt` chunk whose first `u32` has `(magic & 0xff000000u) == 0x5a000000u` into the binary `.bin` file in oldest-first order, and writes the final text report into `sdmc:/kaihen/logs/fecs-probe.txt`.
     - Use a **16-byte section header** before each raw binary payload:
       - `hdr[0] = 0x5a000000u | section_id` (`1 = EMEM`, `2 = IMEM`, `3 = DMEM`)
       - `hdr[1] = base_addr_lo` (`0x01200000u`, `0x00100000u`, `0x00180000u`)
       - `hdr[2] = base_addr_hi` (`0x00000000u`)
       - `hdr[3] = byte_length` (actual bytes captured, e.g. `0x2000`, `0x6000`, `0x6000`)
     - Publish **3 raw chunks** immediately as each phase finishes (so IMEM is safely saved before DMEM even starts!):
       1. Chunk 1 (`0x5a000001u`): **8 KiB EMEM** (`8,208 B` total, captured pure RO via port 3 before any command write)
       2. Chunk 2 (`0x5a000002u`): **24 KiB IMEM** (`24,592 B` total)
       3. Chunk 3 (`0x5a000003u`): **24 KiB DMEM** (`24,592 B` total)
     - Total binary dump ≈ **`57,392 B`** (~56 KiB), well inside `probe_donor.c`'s 256 KiB `payload_buf`!
  4. **Required `probe_donor.c` Updates for Mode `40`:**
     - `update_screen`: add **`&& fecs_mode != 40u`** (prevent `consoleUpdate(NULL)` hang while GSP is busy/paused!).
     - `poll_step_s`: set to **`3u`** for `fecs_mode == 40u` (same as mode `20`, avoids saturating `erpt:r` during the ~70 s dump).
     - `kMaxElapsedS`: set to **`300u`** for `fecs_mode == 40u` (plenty of headroom over ~70 s).
     - `collect_all` & `bin_path`: add `fecs_mode == 40u` alongside `20u`/`23u`, saving binary chunks to **`sdmc:/kaihen/dumps/gsp-dump-%04x.bin`** and final text summary to `sdmc:/kaihen/logs/fecs-probe.txt`.
  5. **Phase 5 — Post-Dump Extra-Aperture & BROM Probes (ONLY AFTER Phases 0–3 Are Published!):**
     - **Hard ordering rule:** First publish all 3 raw binary chunks (EMEM, IMEM, DMEM) AND a text checkpoint (`nvgpuAuditPublishSnapshot()`), so the entire 56 KiB retail dump is **100% safely saved in `erpt`** even if Phase 5 halts GSP!
     - Then probe these Peregrine M-mode targets (every base verified in `automatic-scheduler.text.dec.bin`, `acr-gsp.text.dec.bin`, or `B1`), **publishing a snapshot after each hit and STOPPING IMMEDIATELY on the first 1 s timeout** (do not hammer a halted GSP!):
       1. `0x00000000_01401040` (`PRGNLCL_FALCON_MAILBOX0` — `automatic-scheduler` accesses `0x01401xxx`)
       2. `0x00000000_01410000` (`PRGNLCL_RISCV`, 14× LUI in `automatic-scheduler`)
       3. `0x00000000_01456000` (`PRGNLCL_01456000`, 21× LUI in `automatic-scheduler`)
       4. `0x00000000_01280000` (`0x01280000`, LUI in `automatic-scheduler`)
       5. `0x00000000_01440000` (`PRGNLCL_01440000`, `acr-gsp` SE/SCP local block)
       6. **`0x00000000_00080000`** (**Peregrine BROM `PRISCV_BOOT_VEC_LO`** — if readable, opens a full BROM dump in `B4`!)
       7. `0x00000000_00106000` (1 word past 24 KiB IMEM — tests actual hardware IMEM ceiling)
       8. `0x00000000_00186000` (1 word past 24 KiB DMEM — tests actual hardware DMEM ceiling)
       9. `0x20000000_00110b84` (`GSP_PLM` — L0-blocked `0xbadf5040` in `B1`, untested alive in `B2`)
     - If Phase 5 completes without trapping, send `detach` (`read_enabled = 0`); if it halts on probe `#k`, log which probe halted GSP, restore `EMEM port 3`, sample `MAILBOX0`, and **still emit `FECS RESULT: OK (dump complete; phase5 halted at <name>)`** so `probe_donor.c` exits polling cleanly and saves `sdmc:/kaihen/dumps/gsp-dump-<tag>.bin` + `fecs-probe.txt`!
     - **Reboot immediately after `erpt_fetch` completes.**
- **Success criteria:**
  - `sdmc:/kaihen/dumps/gsp-dump-<tag>.bin` exists and has exact size `16 + emem_bytes + 16 + imem_bytes + 16 + dmem_bytes` (`57,392 B` for 8K + 24K + 24K).
  - `IMEM[0x100000] == 0x0093a009`, `DMEM[0x180008] == 0x0b22d482` (or live retail value), Phase 5 stops cleanly at the first trapping aperture (or finishes all 9), `FECS RESULT: OK`.
  - **Offline follow-up + `B4` trigger:**
    - Split the 3 sections from `gsp-dump-<tag>.bin`, disassemble the full 24 KiB retail `automatic-scheduler` `.text` with `llvm-objdump --mattr=+c,+m,+a`, diff against `automatic-scheduler.text.dec.bin`, inspect `nvservices`'s untouched EMEM command `0x10` packet (extracting the live `"gsp"` VM syncpoint GPU VAs!), and inspect all live retail DMEM globals.
    - If Phase 5 shows **BROM (`0x00080000`)**, **beyond-24K IMEM/DMEM (`0x106000`/`0x186000`)**, **`0x01280000`**, **`0x01440000`**, or **`"gsp"` VM (`0xa0000000_...`)** is readable, follow up with **`B4` (mode 41)** to dump those newly-opened regions in full!

---

### Step 6 — `A3`: Cross-Process `SVC 0x81`/`0x82` & Live `SVC 0x84`/`0x85` Lifetime Probe

- **Prerequisite:** Steps `A1` and `A2` (both done).
- **Still open.** Only the System-pool question is settled (`GRANULE-415`). Cross-process `0x81`/`0x82` mismatches and live `0x84`/`0x85` teardown are untested.
- **Goal:** Test the two highest-value EL1 contracts that `SVC-PIN` skipped because it only had `CUR_PROCESS_HANDLE`:
  1. **Cross-process `SVC 0x81`/`0x82`** from an `nvkernel` donor on a copied **Application/Applet `KProcess` handle**.
  2. **Live `SVC 0x84`/`0x85` (`RemoteRegion`, `InfoType 29/30`) lifecycle** on a real client `KProcess` handle (partial unmap, double unmap, `SVC 0x80(0x20)` + `SVC 0x81` on the `RemoteRegion` VA, and behavior if client/donor exits cleanly).
- **Risk:** Medium (EL1 lifetime edge cases; checkpoint every call to SD via `srepo:u` before executing, exactly like `svc-lifetime`; reboot after).
- **Handle delivery checked 2026-12-28, no ready route through SM:** nvkernel may use only `fatal:u`, `lm`, `set:sys`, `srepo:u`, and stock holds both names it may register. nvservices (has `0x84`/`0x85`, not `0x81`/`0x82`) may register six names and gsv1 none; stock nvservices contains all six name strings (`nvdrv:s/t/v`, `nvdrvdbg`, `nvgem:c/cd`), so they are probably all taken; not each was checked live. HEN's own handoff (`plugin_launcher.cpp`, `pluginPutHandoff`) goes through an FS session, and none of nvkernel, nvservices and gsv1 may use `fsp-srv`, so it does not fit as it is. A3 needs a new handover path first.
- **Transport design (updated 2026-12-28, after the SM routes were closed on console):**
  - **Dead routes (verified on console, do not build on these):** SM space-2 lookup from the launcher got `0xf601` (SM has no lookup by space); SM rejects space-2 registration for some identities; `pluginPutHandoff` needs `fsp-srv` in the target process and none of nvkernel/nvservices/gsv1 may use it; nvkernel SAC only allows connecting `fatal:u`/`lm`/`set:sys`/`srepo:u` and the stock holders already own its registrable names.
  - **New route — kernel named ports — needs a rework after the KAC decode (2026-12-28):** `svcManageNamedPort` (SVC `0x71`) is **not permitted for ANY of the 90 decoded NPDMs** (nor `0x70` CreatePort / `0x72` ConnectToPort) — only boot KIPs (sm/fs/pm/loader, not in the matrix) hold it. nvkernel's KAC (decoded from `Documentation/npdm-matrix.json`, cross-checked against the known private-SVC ground truth 0x80/81/82/84/85/90-yes, 0x91-no): `0x1f` ConnectToNamedPort ✓, `0x40` CreateSession ✓, `0x41` AcceptSession ✓, `0x70/0x71/0x72` ✗. **And an unpermitted SVC is NOT a refusal — EL1 terminates the process immediately (fatal SvcNotPermitted).** A donor-side `svcManageNamedPort` would therefore kill the donor outright, not log a finding.
  - **Remaining route (fs-side named port), gated on verification:** the fs KIP (where `kaihen/layeredfs` already runs) would host the named port via `svcManageNamedPort` and the donor would connect with `0x1f` (verified permitted) to receive a `KProcess` handle relayed from the launcher over the existing launcher↔fs channel. **GATE: fs's own KAC is not in the matrix and no fs NPDM dump exists offline — `0x71`-for-fs is unverified, and a wrong guess kills fs (console crash). Verify the fs NPDM first (the Permissions workflow that dumps fs via the flag patch) before any attempt.**
  - **A3 is PARKED until that verification exists.** Every other plan item (B1, A1, A2, B2, B3, C1, PIN-REMAP) is done.
  - **Pre-implementation check:** Verify the exact handle-delivery path into the `nvkernel` donor first (do not guess SM space-2). Once a copied `KProcess` handle of the launcher applet reaches the `nvkernel` donor:
    1. Test `SVC 0x81(client_proc, client_buf, 0x1000)` with `attr 0x20` set on `client_buf` (expect `rc=0`, Application-pool PA `>= 0xd7000000`).
    2. While pinned, optionally run a single read-only FECS check at that exact PA (settles whether `SVC 0x81` alone opens the GPU SMMU for Application-pool pages!).
    3. Test mismatched `SVC 0x82` (wrong handle = `CUR_PROCESS_HANDLE` instead of `client_proc`, partial range, double unpin, `attr 0x20` clear on client while pinned).
    4. Test `SVC 0x84(client_proc, remote_va, 0x10000)` inside `nvkernel` `RemoteRegion` (`InfoType 29/30`), log `svcQueryMemory`, test mismatched `SVC 0x85` (wrong handle, partial size, double unmap), then clean `SVC 0x85`.
- **Success criteria:** Every negative check refused or any anomaly pinned to exact checkpoint line in `srepo:u` log; reboot after completion.

---

### Step 7 — `C1`: Offline Static Diff of `nvkernel` `Worker 103/104` (`Class3`) vs `Worker 101/102` (`Class1`)

**DONE 2026-12-28:** no lifetime gap found, no hardware check needed. Result in `README.md` §4.2.

- **Goal:** Determine purely offline whether `Class3` mappings (`Worker 103` `0x46aa0`, `Worker 104` `0x481e0`, removal `7fac0 -> 7fea0`, `Worker 213` unchecked result tally) use any different `SVC 0x81`/`0x82` pinning or GPU TLB epoch-retirement path than `Class1` (which already passed `GPU-UNMAP`/`GPU-FREE`/`GPU-RACE`).
- **Risk:** Zero (100% offline static analysis on `kaihen/re/nvkernel_mem.bin` + `Documentation/ns2research/HANDOVER-NVKERNEL-UNMAP.md`).
- **Deliverable:** A short section appended to `kaihen/docs/README.md` stating the exact differences between `Class3` and `Class1` (if any), and a GO/NO-GO recommendation on whether a `Class3` `GPU-RACE` run is warranted.

---

### Step 8 — Post-Plan Offline Surface Audit (2026-12-28): one target left with unread hardware

Verified against SystemDump NSOs/NPDMs, `nvservices_mem.bin`, `gsp-dump-7802.bin` and live logs — every other surface is closed offline:

| # | Target | Verdict |
|---|---|---|
| 4 | **Tegra239 fuses `0x03810000` (FUSE-DUMP)** | **GO — the only surface with genuinely unread silicon.** 133 words read; the run crashed mid-line at `0x9bc` (now auto-skipped); 155 words in `FuseRanges[]` never read (`0x9c0..0x9cc`, `0x8e8..0x91c`, `0x9d8..0xbc8`, `0x5b0..0x5b8`, `0x5f0..0x5f4`, `0x4e0..0x4fc`). Secret keys are HW-blocked — expect config/ODM/SKU/ratchet words, and a crash/reboot per bad offset (auto-skip cap 16). |
| 3 | Host1x media falcons | MIXED — VIC (`nvhost_vic050.fw`, RV64C) and NVENC (`nvhost_nvenc081.fw`) already plaintext in `host1x/exefs/main`; only NVDEC (`nvdec_t239_c_prod.fw`, encrypted, EL3-GSC-locked at `0x80c00000`) is not — optional low-odds RO PLM check of `0x15480000` only (never `0x80c00000`, which SErrors 2162-0004). |
| 5 | Window #2 / vi2 `0x60000000` 28 MiB | Mostly closed — Window #2 swept by FECS-D11/D20C (nvkernel GPU blocks only); the 28 MiB display/GPU surface aperture holds only live framebuffers. |
| 2 | APE/ADSP (`audio`) | NO-GO — AdspOs0 is plaintext Thumb-2 inside `audio/exefs/main` `.rodata` (~`0x1e2000`/`0x1e5000`); all 86 SVC 0x55 calls map standard APE registers; ADMA/ADSP behind the EL1 SMMU. |
| 1 | PMU Peregrine RISC-V | NO-GO — PMU-DEEP/BAR0-FALCON already captured the readable state (CPUCTL/SCTL `0xbadf5720`); no command queue like GSP's; encrypted ucode already dumped in the WPR2 head. |
| 6 | GSP PRGNLCL (mode 41) & "gsp" VM | NO-GO — retail manifest closes it offline (secretMask=0, deviceMap NO-ACCESS, corePmp); "gsp" VM holds only two syncpoint/counter VA ranges. |

**Action:** resume **FUSE-DUMP** — zero new code: the launcher auto-appends `9bc` to the SD skip list from the `9bc: ` crash signature in `fuse-last.txt`; the donor re-reads all readable words and stops at the next bad offset (each crash = reboot + rerun, auto-skip grows, cap 16). Optional zero-console-risk offline work meanwhile: extract AdspOs0 / VIC / NVENC firmware from the NSOs.

---

## 3. Build & Staging Reference

```bash
export DEVKITPRO="${DEVKITPRO:-/opt/devkitpro}"

# Build nvgpu-probe (nvservices KAC donor, -Wall -Wextra -Werror)
make -C /home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/programs/donors/nvgpu-probe
# Output: kaihen/programs/donors/nvgpu-probe/build/nvgpu-probe.nso
# SD path: /kaihen/bin/donors/nvgpu-probe.nso

# Build svc-lifetime (nvkernel/gsv1/vi2/chat KAC donor)
make -C /home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/programs/donors/svc-lifetime
# Output: kaihen/programs/donors/svc-lifetime/build/svc-lifetime.nso
# SD path: /kaihen/bin/donors/svc-lifetime.nso

# Build gpu-cmpt-probe launcher
make -C /home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/programs/gpu-cmpt-probe
# Output: kaihen/programs/gpu-cmpt-probe/gpu-cmpt-probe.nro
```

After every build, report the **exact file paths, byte sizes, and SHA-256 hashes** to the user and wait for console output before proceeding to the next step.
