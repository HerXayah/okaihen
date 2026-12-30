# Switch 2 `nvkernel` DMA / EL1 Boundary Walkthrough & MMIO-to-DMA Architecture Audit

> **Status:** Static disassembly proven across `SystemDump` (`nvkernel`, `nvservices`, `Bus`, `pcie`, `host1x`, `gsv1/3/4`, `vi2.autogen`, `audio`, `sdcard`, `gc`, `usb.gen2`, `tsec.autogen`, `hid`, `ptm.prod`) + `ns2research/evidence/modules/`. Live hardware confirmation noted explicitly where verified.
> **Rules:** Zero guesses; every offset, SVC, and KAC entry cited directly from firmware binaries or live logs.

---

## 1. Executive Architectural Answer

1. **Two completely separate DMA translation planes exist on Switch 2 (Tegra239 / GA10F):**
   - **Plane 1 — GPU GMMU (EL0-managed by `nvkernel`, raw 37-bit PAs from EL1 `SVC 0x81`):**
     `nvkernel` (`040000000000004f`) is the **only** sysmodule on Switch 2 authorized for `SVC 0x81` / `SVC 0x82`. Despite its KAC authorizing `SVC 0x56..0x5c`, `nvkernel` contains **zero** ARM SMMU (`DevAS`) traps. Instead, `nvkernel` asks EL1 to pin client or self pages via `SVC 0x81`, receives raw physical extents `(PA_base, VA_base, size)`, writes those **raw 37-bit physical addresses** directly into GA10F's 5-level 49-bit GPU page tables (`5eb20`), hands PDB physical addresses (`KDriverSession 504/507`) and NVRM carveout PAs (`0x82000000..0x83400000`, `KDriverSession 406/407/408`) to `nvservices`, and executes all GPU L2/FB flush, MMU TLB invalidate, and CBC clear operations through its 4 private BAR0 pages (`0x17070000`, `0x17100000`, `0x17140000`, `0x1717e000`).
     **`nvkernel` is therefore the EL0 GMMU hypervisor for GA10F:** GPU DMA engines (PGRAPH, 4× LCE copy engines, Host FIFO) traverse `nvkernel`'s GMMU page tables directly to MC/GSC physical addresses, while `nvservices`'s `DeviceName 0x10` `DevAS` (`0x116e2c`) is the shared `/dev/nvmap` / Host1x SMMU space passed to `host1x` via TIPC cmd 2.
   - **Plane 2 — ARM SMMU (EL1-managed, `SVC 0x56..0x5c`, MMIO `0x12000000` EL1-only):**
     **100% of non-GPU bus-master DMA engines** reachable from EL0 (`Bus` GPCDMA, `pcie` RP/NVMe/WLAN/Eth, `host1x` CDMA/VIC/NVDEC/NVENC, `gsv1/3/4`, `vi2` NVDISPLAY, `audio` APE ADMA+ADSP, `sdcard` SDMMC, `gc`, `usb.gen2` XHCI, `tsec`) bind an EL1 `DeviceAddressSpace` via `SVC 0x57` (`AttachDeviceAddressSpace`) and map DMA buffers into IOVA space via `SVC 0x59` (`MapDeviceAddressSpaceByForce`) or `SVC 0x5a` (`MapDeviceAddressSpaceAligned`). **Zero** non-GPU MMIO modules expose an un-SMMU'd bus-master DMA path.

---

## 2. `nvkernel` (`040000000000004f`) Complete EL1 & DMA Walkthrough

### 2.1 Private SVCs (`0x80`–`0x91`) & Transfer Memory (`0x51`/`0x52`)

All private SVC wrappers live at `nvkernel` `.text` `0x248..0x344` (`SHA-256 33338b00…4c409`):

| SVC | Wrapper | Exact ABI (Observed from Disassembly) | Caller Count | Exact Role in `nvkernel` |
|---|---|---|---|---|
| `0x80` | `0x318` | `svc #0x80(x0=va, x1=size, w2=mask, w3=value) -> w0` | 8 | Sets/clears Switch 2 memory attribute bit `0x20` (pin/DMA-eligible attribute). Verified live on BSS/Heap (`attr 0x0 -> 0x20 -> 0x0`). |
| `0x81` | `0x320` (`0x324`) | `svc #0x81(w1=proc_handle, x2=va, x3=size) -> w0, x1=pa_base, x2=va_base, x3=extent_size` | **6** | **Pins & queries contiguous physical run** in EL1. Accepts **either `0xffff8001` (self) OR a copied client `KProcess` handle**! Actual PA at `req_va` is `pa_base + (req_va - va_base)`. Refcounted/pinned in EL1 until `SVC 0x82`. |
| `0x82` | `0x340` | `svc #0x82(w0=proc_handle, x1=va, x2=size) -> w0` | **17** | **Unpins / releases** EL1 physical extent acquired by `SVC 0x81` for the matching `(proc_handle, va, size)`. Failure during rollback/free is fatal (`0x40034`, `0x40110`). |
| `0x84` | `0x248` | `svc #0x84(w0=client_proc_handle, x1=remote_va, x2=size) -> w0` | **1** (`0x148cd4`) | Maps client-donated memory into `nvkernel`'s **`RemoteRegion`** (`svcGetInfo` ids `29/30`, 4 GiB ASLR window). Error map (`0x148ce8`): `0xce01`→`0x1203`, `0xd001`/`0x10801`→`0x1003`, `0xd401`→`0x3ec03`, `0xe401`→`0x3ea03`, `0xfa01`→`0x40603`. |
| `0x85` | `0x250` | `svc #0x85(w0=client_proc_handle, x1=remote_va, x2=size) -> w0` | **15** (`0xdd860..0xe780c`, `0x148da4`) | Unmaps `RemoteRegion` mapping created by `SVC 0x84`. Nonzero return asserts (`0x148dbc`). |
| `0x90` | `0x308` | `svc #0x90(x0=aslr_va, x1=size) -> w0` | 1 (`0x146d14`) | `MapInsecurePhysicalMemory`: allocates insecure physical RAM into ASLR region (used at startup `c160 -> 0x146a20` for 6 MiB `0x395000` physical pool). |
| `0x91` | `0x310` | `svc #0x91(x0=aslr_va, x1=size) -> w0` | 1 (`0x146db4`) | `UnmapInsecurePhysicalMemory`. **The `svc #0x91` thunk (`0x310`) is in nvkernel's binary, but nvkernel's KAC does NOT grant `0x91`** (verified 2026-12-28 from NPDM bytes; `0x146db4`→`0x310` is shared-allocator code nvkernel never reaches — its startup pool is mapped once via `0x90` and never unmapped). Only `chat` (`040000000000004a`) is KAC-granted `0x91`. |
| `0x51`/`0x52` | `0x2d8`/`0x2e0` | `MapTransferMemory` / `UnmapTransferMemory` | 1 / 2 (`0x148bec`, `0x148650`, `0x148744`) | Used by `KTransferedInsecureMemoryAllocator` / `KTransferedSecureMemoryAllocator` for client-donated TransferMemory pools. |

### 2.2 All Six `SVC 0x81` (`PinAndQueryPhysicalExtent`) Paths in `nvkernel`

Every single physical address that ever enters a GA10F GPU page table (outside the fixed `0x82000000` / `0x60000000` reserved ranges) originates from one of these **six** call sites:

1. **`0xc500` (`c160` startup — 6 MiB insecure pool):**
   `SVC 0x90(va, 6 MiB)` → `SVC 0x80(va, 6 MiB, 0x20, 0x20)` → loop `SVC 0x81(0xffff8001, cur_va, rem)` → retains up to 16 largest contiguous extents in `0x395000` + 1536-bit page bitmap `0x395298`.
2. **`0x3fecc` (`3fe40` concrete page-table backing allocator, `vtable 0x180180`):**
   Caps requests at 64 KiB (`0x10000`), allocates page-aligned CPU heap → `SVC 0x80(va, sz, 0x20, 0x20)` → `SVC 0x81(0xffff8001, va, sz)` → trims suffix if `extent_size < requested` → returns `{cpu_base, len, pa_group0}` to `3e080` (4 KiB page pool) and `61b80` (256 B subpage pool for 64 KiB leaves).
3. **`0xdf41c` (`KRemoteMemoryAllocator`, `0xdf260..0xdf660` — client-donated page-table backing):**
   - Calls `0x148de0(0x185778, &va, stub_0xa80 -> 0x148cc0 -> SVC 0x84, client_proc_handle, size [64K..256K], align 0x40000)` to map client pages into `nvkernel`'s `RemoteRegion` (`InfoType 29/30`).
   - Pins with `SVC 0x80(remote_va, size, 0x20, 0x20)` (`0xdf3e4`).
   - Loops `SVC 0x81(0xffff8001, remote_va + off, rem)` (`0xdf41c`), requiring each returned `extent_size` to be **64 KiB aligned** (`and x9, x8, #0xffff`, storing up to 4 × 64 KiB PA group bases at `[x29, #-32..#-8]`).
   - Rollback/free calls `0xe28d0` (`SVC 0x82`), `SVC 0x80(mask=0x20, val=0)`, and `SVC 0x85`.
4. **`0x53eac` (`53c60` client memory registration — `Worker 101`, `KGsv 101`, `KDriver 101`):**
   - **Key finding:** `nvkernel` does **NOT** map client DMA buffers into `nvkernel`'s own VA space and does **NOT** call `SVC 0x80` on them.
   - Instead, `0x53ea0..0x53eac` loads the **copied client `KProcess` handle** (`ldr w1, [x8]`) and loops `SVC 0x81(client_proc_handle, client_va, rem)`.
   - For each contiguous physical run `(pa_base, va_base, extent_size)`, it computes `pa_start = pa_base + (cur_va - va_base)` (`0x53ec4`/`0x53ee0`), allocates a `0x60`-byte extent node, and inserts `[pa_start, pa_end]` into the global physical-interval RB-tree via `0xf640` (rejecting overlapping registrations with `0x200f3` and rolling back via `SVC 0x82(client_proc_handle, ...)` at `0x53f3c`).
5. **`0x32ea4` (`KGsvSession` cmd 32, `0x32c80`):**
   Loads client `KProcess` handle (`ldr w1, [x27]` at `0x32ea0`), calls `SVC 0x81(client_proc_handle, va, rem)` to pin/query physical extents for GSV surface/context backing, with `SVC 0x82` cleanup at `0x33120`.
6. **`0x471cc` (`KUserWorkerSession` cmd 103, `0x46aa0`):**
   Secondary/sub-range client memory registration path calling `SVC 0x81` on client process extents (with `SVC 0x82` rollback at `0x475fc`/`0x47674`/`0x47a28`).

### 2.3 All Four `nvkernel` BAR0 MMIO Pages — 100% Decoded

Scanning all 19 non-ISH `dsb sy` sites in `nvkernel` recovers **every single hardware register** `nvkernel` touches across its 4 `SVC 0x55` BAR0 pages (`0x187188..0x1871a0`):

| KAC PA (`0x1000` RW) | Global | Hardware Block | Exact Offsets & Operations (Proven from Disassembly) |
|---|---|---|---|
| **`0x017070000`** | `0x187188` | **`NV_UFLUSH`** (`BAR0 + 0x070000`, FB/L2 Sysmem Flush) | `0x10a98..0x10b2c`: Write `w24` → `dsb sy` → poll `(val & 3) == 0` (5 µs `SVC 0x0b` sleep) sequentially on **`+0x000`** (`FB_FLUSH`), **`+0x010`** (`L2_SYSMEM_INVALIDATE`), **`+0x004`** (`L2_FLUSH_DIRTY`). |
| **`0x017100000`** | `0x187190` | **`NV_PFB_PRI_MMU_INVALIDATE`** (`BAR0 + 0x100000`) | `0x113d4..0x11550`: Poll **`+0xc80`** (`(val & 0x00ff0000) != 0`), write **`+0xcb8`** (`(pdb_pa >> 8) | 2` for specific AS), write **`+0xcbc`** (`0x80000001` specific / `0x80000003` global), poll **`+0xc80`** (`(val & 0x8000) != 0`). |
| **`0x017140000`** | `0x187198` | **`NV_PLTCG_LTC0..3_LTSS_CBC_CTRL`** (`BAR0 + 0x140000`) | `0x139a0..0x13a6c`: Polls all 4 LTC partitions **`+0x46c`**, **`+0x66c`**, **`+0x86c`**, **`+0xa6c`** (stride `0x200`) until `(val & mask) == 0`. |
| **`0x01717e000`** | `0x1871a0` | **`NV_PLTCG_LTCS_LTSS_CBC_CTRL`** (`BAR0 + 0x17e000`, Broadcast CBC) | `0x13560..0x135b0`: Writes `start & 0xfffff` to **`+0x270`** (`CBC_CTRL_2` MIN), `(end-1) & 0xfffff` to **`+0x274`** (`CBC_CTRL_3` MAX) → `dsb sy` → RMW sets bit 2 (`0x4`, CLEAR) in **`+0x26c`** (`CBC_CTRL_1`) → `dsb sy` → calls `0x139a0(..., 0x4)` to poll LTC0..3 completion. |

### 2.4 NVRM Carveout (`0x82000000`) & Shared `0x60000000` Aperture

- **`0x082000000..0x083400000` (20 MiB, `nvkernel` KAC `1871b0..187290`):**
  Split into **8 numbered regions (`1..8`)**: `0x82000000+0x40c00` (WPR2 ACR/GPCCS/FECS), `0x82041000+0x1000`, `0x82042000+0x1000` (ctxsw desc), `0x82050000+0x1000000` (16 MiB pool, 256 B units, RB-tree node #449), `0x83050000+0x40000`, `0x83090000+0x1000` (NVRM header), `0x83091000+0x2000`, `0x83093000+0x10000`.
  - `nvservices` does **not** map `0x82000000` in its KAC; it queries region physical bases via **`KDriverSession 406`** (`0x119560`, returns `[x8, #392]` = PA) and reads/writes contents via **`KDriverSession 407`/`408`** (`0x119830`/`0x119b70`, `DC CIVAC` + `dsb sy` + `memcpy`).
- **`0x060000000..0x061bfffff` (28 MiB = 448 × 64 KiB blocks):**
  - `nvkernel` `c160` (`0xd020..0xd080`) populates 448 RB-tree interval records (`0x1872e0`, stride `0x40`) covering `0x60000000..0x61bfffff` (physical range below DRAM base `0x80000000`, alongside the 16 MiB pool `0x82050000..0x8304ffff`).
  - `vi2.autogen` (`0400000000000063`) maps the **exact same 28 MiB** in its KAC (`MapRange PA=0x060000000 sz=0x01c00000 RW`) and initializes its display/memory range descriptor at `0x269c54` (`0x60000000`). This is Tegra239's shared **28 MiB Display / GPU physical memory aperture** (e.g., SysRAM / framebuffer / CBC-adjacent carveout tracked in `nvkernel`'s physical-interval tree so GPU mappings can target display/reserved surfaces without colliding with DRAM extents).
- **GPU DMA End-to-End (`nvservices` ↔ `nvkernel`):**
  - `nvkernel` `KDriverSession 501..507` (`0x11a2c0..0x11b4c0`) manage GPU Address Spaces (`AS` class-2 / class-4 tokens) and return root PDB physical addresses (`0x11aa94` / `0x11ab10`), which `nvservices` writes into GPU channel Instance Blocks (in `0x82000000` via `KDriverSession 408` or GPU-mapped buffers).
  - `nvkernel` `KDriverSession 1001` (`0x11ba80`) triggers GPU flush/TLB/CBC hardware state machines (`0x10a60` / `0x11080` / `0x13560`).
  - `nvkernel` PTEs (`5eb20`) encode `(PA >> 4) & 0x1ffffff00` (37-bit raw PA, `PA >> 37 == 0` checked on publication). `nvservices` never calls `SVC 0x59` in its BAR0 GPU driver (`0x50000..0xf0000`) — its only `SVC 0x57`/`0x59` path (`0x116a00..0x116fd0`) attaches `DeviceName 0x10` for `/dev/nvmap` and donates the `DevAS` handle to `host1x` via TIPC cmd 2.

---

## 3. Complete Switch 2 MMIO-to-DMA Architecture Survey (All 16 KAC-MMIO Sysmodules)

Decoding all **68** `SystemDump/*/exefs/main.npdm` KAC descriptors proves that **exactly 16 sysmodules** map any hardware MMIO or reserved physical RAM. Every MMIO-programmed DMA surface is accounted for below:

| # | Module (TID) | MMIO / RAM KAC Apertures | DMA Engine(s) | Exact MMIO-to-DMA Mechanism & EL1 Isolation |
|---:|---|---|---|---|
| 1 | **`nvkernel`** (`0x4f`) | `0x17070/100/140/17e000` (4 BAR0 pages) + `0x82000000` (20 MiB) | **GA10F GMMU** (owns page tables, flush, TLB inv, CBC) | **Zero SMMU calls.** EL0 GMMU hypervisor: all PTE PAs come from EL1 `SVC 0x81` (`PinAndQueryPhysicalExtent`) or reserved `0x82000000`/`0x60000000`. EL3 GSC blocks CPU/GPU access to TZ/NVDEC/TSEC carveouts. |
| 2 | **`nvservices`** (`0x19`) | `0x17000000` (`144 MiB` BAR0) + `0x13e40000` (Host1x ch) + 22 HWPM/MC pages (`0x1f2..1fa`, `0x2b8..2bb`, `0x2c1..2c5`, `0xf10a..f14d`, `0x1381e`) | **PGRAPH, 4× LCE Copy Engines, Host FIFO, `NV_PGSP` (`0x110000`)** | BAR0 schedules GPU engines via GMMU (PDBs from `nvkernel` `KDrv 504/507`) & GSP (`CMDQ`/`MSGQ` `+0x110c00..+0x110c84`). ACR LS-mode locks Falcon DMEM PLM (`0xbadf5488` live-proven on FECS). `DevAS 0x10` (`4 GiB`, `SVC 0x57/59`) handed to `host1x` TIPC cmd 2. |
| 3 | **`Bus`** (`0x0a`) | **`0x02610000..0x02640000`** (4× GPCDMA ch) + GPIO (`0x0220/221/c2f`) + pinmux + I2C/UART/SPI (`0x0318..32d`, `0x0c24..c37`) + `SVC 0x4e` | **Tegra GPCDMA (4 channels: mem↔mem & MMIO↔mem)** | **Direct MMIO-programmed DMA controller** (`0x13044`, `0x17954..0x17c10`): `+0x00 CSR`, `+0x04 STATUS` (bit 31 BUSY), `+0x08 CSRE`, `+0x0c SRC_PTR`, `+0x10 DST_PTR`, `+0x14 HIGH_ADDR`, `+0x18 MC_SEQ`, `+0x1c MMIO_SEQ`, `+0x20 WCOUNT`, `+0x28 WORD_XFER`. **Strictly behind EL1 SMMU `DeviceName 0x02`** (`0x15694`/`0x156b0`, 4 GiB `DevAS`, `SVC 0x59` at `0x158e8`). |
| 4 | **`pcie`** (`0x1d`) | RP 0/1/2 `0x1410/1412/14140000` (`0x11000` ea), ECAM/BAR `0x30/32/34000000` (`+0/40k/80k`), **`0x56600000` (8 MiB)**, `0x03e1..3e8000` | **PCIe RP iATU/eDMA + Endpoint Bus-Master DMA (WLAN `0x0d`, Eth `0x0e`, NVMe microSD Express `0x0f`)** | Attaches `DeviceName 0x0c..0x0f` (`ctrl \| 0xc`, `0x1f7f8`) to **320 MiB `DevAS` (`0x54000000..0x68000000`, `0x1f8b8`)**. Identity-maps 6 MiB of KAC `0x56600000` into IOVA `0x56600000` in 64 KiB `SVC 0x59` chunks (`0x24034..0x2405c`); dynamic client DMA (`cmd 11/12`) allocates from `0x58000000+0x10000000` (256 MiB) via `SVC 0x59`. |
| 5 | **`host1x`** (`0x65`) | `0x13e00000` (Host1x), `0x15340000` (VIC), `0x15480000` (NVDEC), `0x154c0000` (NVENC), `0x80c00000` (1 MiB NVDEC GSC) | **Host1x CDMA pushbuffers, VIC (`0x23`), NVENC (`0x2b`), NVDEC** | Owns 16 MiB `DevAS` (`SVC 0x56/57/5a`) for VIC/NVENC fw & pushbuffers; receives `nvservices` 4 GiB `DevAS` via TIPC cmd 2. Locks `0x80c00000` in EL3 via `spl:nv` cmd 6000(1). |
| 6 | **`gsv1`** (`0x81`) | `0x13e50000` (`0xb000`, Host1x channels) | **Media/Codec Host1x GSV engines (`DeviceName 0x1c+8k`)** | Attaches `0x1c/24/2c/34` to 4 GiB `DevAS` (`SVC 0x56..0x5c`). **Unique private SVCs:** sole sysmodule with **`SVC 0x87` (`0xc9584`) / `SVC 0x88` (`0x43058`/`0xc9604`)** — 2-arg `(x0=VA, x1=size)` wrappers with `0xce01/0xd001/0xd401` mapping for 0x87 and panic-on-error for 0x88; allocator `0xc92c0` maps VA ranges from gsv1's pool object `0xc57988` (secure/protected counterpart of `SVC 0x90/91`), release `0x42f20` waits for `MemoryInfo.device_refcount==0` before SVC 0x88; see [GSV1-SVC87-88-AUDIT.md](GSV1-SVC87-88-AUDIT.md). Plus `SVC 0x80/84/85` (KAC, verified 2026-12-28). **Not `0x90/0x91`** — gsv1's secure pool is the `0x87/0x88` pair, not the insecure `0x90/0x91` one. |
| 7 | **`gsv3` / `gsv4`** (`0x83`/`0x84`) | `0x13e70000` / `0x13e80000` (`0xb000` ea) | **GSV engines (`0x1e+8k`, `0x1f+8k`)** | 4 GiB `DevAS` (`SVC 0x56..0x5c`), Host1x channel pushbuffers strictly IOVA-translated via SMMU. |
| 8 | **`vi2.autogen`** (`0x63`) | `0x13800000` (`0xf0000` NVDISPLAY), `0x13e90000` (Host1x), `0x155c0000`, **`0x60000000` (`0x1c00000` = 28 MiB)**, `0x03990000`, 4 aux pages | **NVDISPLAY DMA pushbuffers/notifiers/scanout (`0x09/0x0a`, `0x20+8k`, `0x21+8k`)** | Attaches display engines via `SVC 0x56..0x5c` (`tegra-smmu`). **The `0x90/0x91` insecure-map pair is NOT in vi2's KAC** (verified 2026-12-28; vi2 holds none of `0x84/85/87/88/90/91`) — any insecure mapping is done for it by `nvkernel` (`0x90`). Shares `0x60000000..0x61bfffff` aperture tracked in `nvkernel` `0x1872e0`. |
| 9 | **`audio`** (`0x14`) | **`0x0a000000` (`0xd40000` = 13.25 MiB APE)** — includes ADMA (`0x0a930000`), ADSP (`0x0a9f0000`), AHUB/AMISC/SRAM | **APE ADMA (`DeviceName 0x01`, 24+ channels) + ADSP (`DeviceName 0x06`, Cortex/DSP core)** | 2× `SVC 0x56/57/58`, 3× `SVC 0x59`, 5× `SVC 0x5c`. Both ADMA channels and the ADSP coprocessor are strictly behind EL1 SMMU `DevAS` (`0x01` & `0x06`). |
| 10 | **`sdcard`** (`0x89`) | `0x03400000` (SDMMC), `0x00104000`, `0x0c360000` | **SDMMC ADMA2 (`DeviceName 0x12`)** (+ NVMe client over `pcie` IPC for microSD Express) | Uses `SVC 0x56/57/5a` (`Aligned` DevAS) for SDMMC DMA; NVMe microSD Express DMA goes through `pcie` `DeviceName 0x0f`. |
| 11 | **`gc`** (`0x62`) | `0x03460000` (GameCard ctrl), `0x02436000` | **GameCard DMA (`DeviceName 0x13`)** | Uses `SVC 0x56/57/5a/5c` (SMMU-isolated). |
| 12 | **`usb.gen2`** (`0x06`) | `0x03610000` (`0x40000` XHCI), `0x03600000` (FPCI), `0x03650000`, `0x0352..0x03558000` (XUSB pad), `0x02d02000`, `0x03810000` RO | **XHCI Host/Device DMA (`DeviceName 0x19/0x1a`)** (`nn::usb::platform::DmaSpace`) | Uses `SVC 0x56/57/58/59/5c` (`0x80000000+0x70000000` SMMU `DevAS`). |
| 13 | **`tsec.autogen`** (`0x8d`) | `0x15500000` (`0x3000` TSEC Falcon), `0x80d00000` (1 MiB TSEC GSC) | **TSEC Falcon DMA (`DeviceName 0x16`)** | `DevAS` at `0xd0000000` (`SVC 0x56/57/59`). Locks `0x80d00000` in EL3 via `spl:nv` cmd 6000(4) (CPU read = fatal `2162-0004` SError). |
| 14–16 | **`hid`** (`0x13`), **`ptm.prod`** (`0x10`) | `hid`: `0x03230000` (UART/I2C); `ptm`: `0x0d280000` RO (`soctherm`), `0x039c0000` | **None** | Zero `SVC 0x56..0x5c` traps in binaries; no bus-master DMA engines mapped. |

### 3.1 Key Takeaway for "MMIO → DMA Access"

- **No EL0 MMIO aperture bypasses EL1/hardware DMA translation.**
  - Every non-GPU MMIO-controlled DMA engine (**GPCDMA** in `Bus`, **PCIe** in `pcie`, **Host1x/VIC/NVDEC/NVENC/GSV/NVDISPLAY** in `host1x`/`gsv*`/`vi2`, **ADMA/ADSP** in `audio`, **SDMMC/GC/XHCI/TSEC**) has its bus transactions forced through the **EL1-only ARM SMMU (`0x12000000`)**. Writing an arbitrary physical address into GPCDMA `SRC_PTR`/`DST_PTR` or a PCIe/Host1x descriptor produces an SMMU translation fault unless that IOVA was explicitly mapped into that device's `DevAS` by EL1 via `SVC 0x59`/`0x5a`.
  - The **only** EL0 process that ever handles raw physical DRAM addresses for DMA is **`nvkernel`** (`SVC 0x81`/`0x82`), which converts EL1-pinned client/self VAs into **GA10F GMMU PTEs** — and even GPU DMA cannot touch EL3-locked MC/GSC carveouts (`0x080000000..0x080e00000`) or ACR-locked Falcon DMEM (`0xbadf5488`).
  - **Highest-value targets for further EL1/DMA research:**
    1. **EL1 `SVC 0x81`/`0x82` & `SVC 0x80`/`0x84`/`0x85` edge cases** under `nvkernel-probe` (pinning requirements, unpinned `SVC 0x81` behavior, multi-extent fragmentation, `x2` VA-base rounding, `TransferMemory`/`IO`/carveout rejection codes).
    2. **EL1 `SVC 0x87`/`0x88` (`gsv1` only)** — Switch 2's private secure physical memory map/unmap pair.
    3. **Live read-only inspection** of `nvkernel`'s 4 BAR0 pages (`0x17070000` `NV_UFLUSH`, `0x17100000` `PFB_MMU`, `0x17140000` `PLTCG`, `0x1717e000` `LTCS_CBC`) and `Bus`'s 4 GPCDMA channels (`0x02610000..0x02640000` `+0x00..+0x28`).

---

## 4. Live Hardware Validation (`nvkernel-probe` `pid=261` & `bus-probe` `pid=262`, 2026-12-23)

Both strictly read-only Phase 4 donor probes completed on retail Switch 2 hardware with **zero crashes, zero SErrors, and zero hardware/NAND writes**.

### 4.1 `nvkernel-probe` (`pid=261`) — EL1 `SVC 0x80`/`0x81`/`0x82` & 4× BAR0 Proof

- **EL1 `SVC 0x80` (`attr 0x20`) is a strict prerequisite for `SVC 0x81`:**
  - `bss_unpinned` (`type=4 CodeMutable`, `attr=0x0`) → `SVC 0x81 = 0x0000d401` (`InvalidCurrentMemory`).
  - `heap_unpin+4k` (`type=5 Heap`, `attr=0x0`) → `SVC 0x81 = 0x0000d401` (`InvalidCurrentMemory`).
  - `rsvd_82000000` (`type=2`, `attr=0x0`) → `SVC 0x81 = 0x0000d401`.
  - `io_17100000` (`type=1`, `attr=0x0`) → `SVC 0x81 = 0x0000d401`.
  - `tmem_unpin` (`TransferMemory` backing `type=4`, `attr=0x1` locked) → `SVC 0x81 = 0x0000d401` and `SVC 0x80(0x20) = 0x0000d401`.
  - `bss_invalid_h` (`INVALID_HANDLE`) → `SVC 0x81 = 0x0000e401` (`InvalidHandle`).
  - **Architectural conclusion:** `attr 0x20` is EL1's explicit `PhysicalAddressQueryable` / GPU-pin-eligible memory attribute. That explains why `nvkernel 53c60` calls `SVC 0x81(client_KProcess_handle, ...)` without calling `SVC 0x80` itself — the client sysmodule (`nvservices`, `gsv1`, `gsv3`, `MiiEdit`, `chat`, etc., which carry `SVC 0x80` in their own KAC) sets `attr 0x20` on its own pages first, and EL1 refuses `SVC 0x81` on any un-attributed, locked `TransferMemory`, IO, or reserved page.
- **Mid-extent `SVC 0x81` `x2` (`VA_base`) contract (`[heap_64k_walk]`):**
  - After `svcSetHeapSize(2M)` (`0x723dc00000`) and `SVC 0x80(0x723dc00000, 0x10000, 0x20, 0x20) = 0x0`, querying at mid-allocation **`0x723dc01000` (`+0x1000`, `size=0xf000`)** returned 1 contiguous run: `rc=0x0`, **`PA=0x00bd801000`**, **`V=0x00723dc01000`**, **`len=0xf000`** (`svc82_fails=0`, `svc80(clr)=0x0`). EL1 starts `V` at the exact requested page and offsets `PA` accordingly within the 2 MiB-aligned physical heap block (`0x00bd800000`).
- **Live read-only snapshot of all 4 `nvkernel` BAR0 pages (zero SError, confirms static decode):**
  - `NV_UFLUSH   (0x17070000)`: `+0x000=0x00000000`, `+0x004=0x00000000`, `+0x010=0x00000000` (all flush bits idle).
  - `NV_PFB_MMU  (0x17100000)`: `+0xc80=0x02018001`, `+0xcb8=0x01ea4012` (PDB PA `0x1ea401000`), `+0xcbc=0x00000001`.
  - `NV_PLTCG    (0x17140000)`: `+0x46c/+0x66c/+0x86c/+0xa6c = 00000000 00000000 00000000 00000000` (all 4 LTC slices idle).
  - `NV_LTCS_CBC (0x1717e000)`: `+0x26c=0x00000000` (`CBC_CTRL_1` idle), **`+0x270=0x0000c001`** (`CBC_CTRL_2` MIN line `0xc001`), **`+0x274=0x0000ffff`** (`CBC_CTRL_3` MAX line `0xffff`) — directly confirming the `0x1717e26c/270/274` broadcast CBC register decode on retail silicon.

### 4.2 `bus-probe` (`pid=262`) — Live GPCDMA Channel Snapshot & `SVC 0x4e`/`0x56`

- **All 4 Tegra GPCDMA channels (`PA 0x02610000..0x02640000`) read cleanly at PL0 (idle, identical reset/default state):**
  - `ch0..ch3`: `CSR=0x08008400`, `STA=0x00000000 (busy=0)`, `CSRE=0x00080000`, `SRC=0x00000000`, `DST=0x00000000`, `HI=0x00000000`, `MC_SEQ=0x03800000`, `MMIO_SEQ=0x2381007f`, `WCNT=0x00000000`, `XFER=0x00000000`.
- **Isolated `Bus` `DevAS` (`SVC 0x56`):** `svcCreateDeviceAddressSpace(0, 4 GiB) = 0x00000000`, `svcAttachDeviceAddressSpace(0xffffffff) = 0x0000f201` (live `DeviceName 0x02` untouched).
- **`SVC 0x4e` (`ReadWriteRegister`, `mask=0`):** PMC (`0x0c360000..+0x2c0`, `0x0c370014`) and MC (`0x02c00050`, `0x02c10050`) all returned `0x00004201` (`KernelError_NotImplemented`; probably a stubbed SVC, not an address-whitelist denial — see `ACTMON-CAR-TRACKER.md` §4.2).

---

## 5. Lifetime tests (built 2026-12-26)

Console results so far:
- `KIP-WATCH` started (tag `8f00`): pids 1-5 and 7-9 `0xfa01`, pid 6 `0x40a01`.
- `GPU-UNMAP`, first build: inconclusive. The positive control read 1/32 words, before any unmap. Cause: SASS-POC's hand-written fallback shader has invalid scheduling fields (`nvdisasm`: undefined value `0x1f`). The 32/32 console proof used `cubin.bin`, not that shader. Both GPU tests now embed that proven kernel.
- `GPU-UNMAP`, fixed build (launcher `615684a8a17666d7`): **`BLOCKED`**. Three controls read 32/32 words with different patterns. While mapped, `0x80` clear was refused (`0xd401`) and unregister was refused (`0x304f3`). After unmap completed, the GPU read faulted (`done=0 fault=1`, 8.9 ms) and returned none of the page. Cleanup reported no error. Covers one 64 KiB uncached mapping read after the completion event; not reads racing the unmap, GPU writes, or other mapping types.
- `GPU-FREE` (same launcher build staged): **`BLOCKED`**. Three controls 32/32. Unmap, unregister and `0x80` clear all returned 0, so nvkernel had dropped its pin by then. The GPU read then faulted (`done=0 fault=1`, 8.9 ms) with no page data. Same limits as above.
- `SVC-SECURE` (pid 218, tag `55f0`): **no anomaly, but the release test did not run.** `0x88` on a normal page, on an unmapped range and with a wrapping size, and `0x87` over a normal page, all returned `0xd401` (InvalidMemoryState). `0x87` on free ASLR space returned `0x10801` for 0x4000, 0x10000 and 0x200000, so there was no real mapping to release wrongly.
  - `0x10801` is kernel result 132, `LimitReached` in Atmosphere (`svc_results.hpp:69`); libnx names it `OutOfResource`. That points to a resource limit rather than a bad address or size. Which limit is not known.
  - Static check (2026-12-26, `re/gsv1_text.bin`): stock gsv1 calls `0x87` only on demand, from one IPC path (`0x35950` → `0xc92c0`), for a page-aligned client size of 2 GiB or less. It picks the VA itself (`0x19160`, alignment 4 KiB/64 KiB/2 MiB by size) and calls `0x87(va, size)` through wrapper `0xc9570`. The wrapper retries up to 64 times on `0xd401` (address in use) and aborts on any other error, including `0x10801`, so stock gsv1 never expects a limit here. gsv1's policy has no `0x30`/`0x31`, so the donor cannot read its resource limit directly.
  - Next build (donor sha `fdcb6d75be984463`) logs the quota through `svcGetInfo` 6/7 (physical memory total/used) and 20/21 (system resource) before `0x87`, after the first refusal and while mapped. It also tries `0x1000`, gsv1's smallest size. Plenty of free quota with `0x10801` even at `0x1000` would point to a separate secure pool (probably held by the running gsv1), not this process's memory limit.
  - Result (pid 220, tag `5b81`): **no anomaly; the release test still could not run.** Quota before `0x87`: 0x53000 of 0xb429000 used (about 179 MiB free), system resource 0/0. `0x87` returned `0x10801` for `0x1000`, `0x4000`, `0x10000` and `0x200000`, and the quota did not change. A process memory limit is ruled out: the limit is a separate secure pool that this process cannot get any of. That fits the running gsv1 holding it, or a pool granted to the real gsv1 only. Without a successful `0x87`, the mismatched-release checks cannot run, and from this identity the test is closed.
- `SVC-PIN` (pid 217, tag `5db4`): **no anomaly, console survived.** Refused: double release, releasing a never-pinned or neighbouring page, too large, zero, unaligned or wrapping sizes, bad handles, `0x80` clear while pinned, and shrinking the heap with a page pinned. `0x85` with nothing mapped and `0x84`/`0x85` on heap addresses were refused too.
  - Pins are counted per page: two pins need two releases, and part of a range can be released on its own. A range with an unpinned hole is refused.
  - The donor exited with PA `0xaa0a0000` pinned; the console still ran 3 s later. What the kernel did with that page is unknown.
  - Not tested: a release through another process's handle, and mismatched release of a successful `0x84` mapping. The launcher's 12-byte space-2 lookup got `0xf601`. SM has no lookup by space (already shown with `am-helper`), so that part was removed.
- `PIN-REMAP` (pid 238, tag `564d`, 2026-12-28): **no anomaly; 1 of 3 removal tests could run.**
  - Transfer memory mapping, pinned (PA `0xb2010000`): unmap refused (`0xd401`), and so was `0x82` through the source address. After the correct release, unmap worked. The unmap was not tried with attribute `0x20` alone, so the pin and the attribute are not separated as the reason.
  - Alias and shared memory mappings: `0x80` set was refused (`0xd401`), so they could not be prepared for a pin. Earlier tests on other memory types found that `0x81` needs that attribute, so these two kinds most likely cannot be pinned at all (`0x81` itself was not tried on them).
  - Pinned heap page: read-only, alias and transfer memory were refused (`0xd401`), also with only `0x20` set. Uncached (`0x03`) was accepted in both cases; it keeps the page, and the PA after undoing it was unchanged.
  - Everything was released cleanly. Not tested: another process's handle, and live `0x84` mappings.
- `SVC-CHAT` (chat donor, pid 244, tag `5968`, 2026-12-28): **no anomaly, but no release of a real mapping could be tested.**
  - `0x90` returned `0xd001` (out of memory) for `0x4000` and `0x1000`, as it did earlier for nvservices. Memory used was 0x263000 of 0xb429000, so the process limit is not the cause: the kernel's own pool had no page to give. Who holds it is not known.
  - All seven bad calls without a mapping were refused: `0x91` on an unmapped range and with a wrapping size `0xd401`, on heap `0xdc01`, size 0 `0xca01`, unaligned `0xcc01`; `0x90` over heap `0xdc01`, wrapping `0xd401`.
  - Not tested: wrong size, double or partial release, release while aliased or shared, clearing of new pages.
  - `svcGetInfo` 35 with handle 0 gave **0**; with a process handle `0xe401` (invalid handle). 34 gave `0xe401` both times: it is `TransferMemoryHint` (libounce `svc.h`) and needs a transfer memory handle. It is not about the secure pool.
- `GPU-RACE` (launcher `15df6ba1f571760f`): **`BLOCKED`, one round only.** 24 workers were reading (898 reads, live control passed). The unmap completed after 166 us, 778 us into the job. No worker reported another read after that, none saw the new data, and the job faulted. Round 2 did not start: `gsvGpuCreateSlotEvent` gave `0x200f3` because the launcher reused an event slot (fixed: a new slot for each session).
  - Second run (launcher `b524c598bb5129e3`): **`BLOCKED` in 5 of 5 rounds**. The unmap completed after 84-99 us, 695-1713 us into the job; 712-849 reads before it. No worker reported a read afterwards or saw the new data. A new GPU session after a fault works.
  - Back-to-back unmaps sharing one invalidation: not worth a console test, by static reading of ordinary mappings (nvkernel sha256 `33338b00...`). Removal clears the PTEs (`0x14c10`), executes `dmb ish` (`0x14c20`) and only then samples the epoch (`0x7f5d0`). An odd sample means an invalidation is already running; per `nvkernel-epoch.md` the completion gate and state 4 then require the next one. Class3 mappings: checked statically 2026-12-28, no gap found (`README.md` §4.2).
- `FUSE-DUMP`, first build (pid 217, tag `53e5`): the vi2 donor started, mapped the page and read `+0x1f0`, `+0x350`, `+0x6b0` and `+0x000..0x01c`. **The run ended in the row `+0x020..0x03c`; the user reported a crash.** The next build reads only the four offsets that stock modules use and the words outside Linux's `tegra234_fuse_keepouts` (289 words, base `0x100`), one at a time, and skips the 16-byte group of any word that crashed earlier (`fuse-skip.txt`). Tegra239 may differ from Tegra234.
  - Second build (pid 217, tag `5b80`): 45 reads worked, `+0x068` to `+0x284`; the log ends at `+0x288`. That word is allowed on Tegra234. The next run skips `+0x280..0x28c`. Third build (tag `5506`): CpuSpeedo0 `0x5c8`, SocSpeedo0 `+0x134` = `0x5d4`, SocIddq `+0x140` = `0x3b3`, CpuIddq `+0x478` = `0x28e`. The last three are blocked by Linux on Tegra234 but read fine here, so its list does not match Tegra239. The log ends at `+0x288` again: the launcher logged `none`, so it had not detected the earlier crash (the next run logged the file as missing). It now keeps its own copy, `fuse-last.txt`, and logs the last line it found. Fourth build (tag `5ccb`): new reads `+0x298..0x40c`, then the log ends at `+0x4d8`. Apb2JtagDisable `+0x298` = 1, OdmInfo `+0x29c` = 0, TpcDisable `+0x30c` = 0, `+0x3f0..0x3fc` all ones (unnamed). OdmId `+0x408/0x40c` is set and not copied here. Fifth build (tag `5224`, log in `kai-local/audit/fuse-last.txt`): the skip list `4d8` reached the donor. It reads `+0x64c..0x678` and `+0x520..0x540` first. PublicKeyHash second half `+0x65c..0x678` is set, so all 512 bits are known. `+0x520..0x53c` (SysFwRatchet0-3, CcplexUcode and Mb1 field ratchets) are all 0, IntegrityCheckEnable `+0x540` = 1, Usb2NvJtagDisable `+0x590` = 1. The log ends at `+0x5a4`; the sixth build leaves out `+0x4d8/0x4dc` and `+0x5a4..0x5ac`, and reads `+0x920..0x9a4` (PkcPubkeyHash1/2, RevokePkH0/1) and `+0xbd4` (PscBlFieldRatchet) first. Sixth build (tag `5152`, log in `kai-local/audit/fuse-dump.txt`): PkcPubkeyHash1 `+0x920..0x95c` and PkcPubkeyHash2 `+0x960..0x99c` are both set and differ from PublicKeyHash. **RevokePkH0 `+0x9a0` = 1**, RevokePkH1 `+0x9a4` = 0: by name, PublicKeyHash is revoked and PkcPubkeyHash1 is the current key (inference, not tested). **PscBlFieldRatchet `+0xbd4` = `0x7f`** (7 bits set), although Linux blocks it on Tegra234. ZeroizeDis `+0x9a8` = 1, unnamed `+0x9b8` = 1. The log ends at `+0x9bc`. Reads that ended a run so far: `+0x020` row, `0x288`, `0x4d8`, `0x5a4`, `0x9bc`. Not read yet: `+0x5b0..0x5b8`, `+0x5f0/0x5f4`, `+0x8e8..0xbc8`. The fourth build leaves out `+0x288/0x28c` and prints the list it received. T23x names: https://switchbrew.org/wiki/Switch_2:_Fuses (from the Tegra234 fskp). There `+0x288` is OptGpcDisable, `+0x164..0x180` is the first half of the 512-bit PublicKeyHash (second half `+0x65c..0x678`), and SecureBootKey, Kdk0, OemK1/K2 and the FSKP keys have no MMIO address listed. Values are not copied here: `+0x200..0x218` hold the chip's unique ID.
  - Limit: a fault stops the whole job, so a late read whose result was never written back would be missed.

| Entry | Question | Expected if the firmware is sound |
|---|---|---|
| `KIP-WATCH`, `KIP-WATCH-GET` | Does a crashed boot process stay attachable? Start the watcher **before** any crash test: kaiHEN's launch path still goes through PM and Loader. Reports use erpt (NAND). | all resident pids `0xfa01` at start |
| `GPU-UNMAP` | Can the GPU read our page after unmap? Also: can a page be unregistered, or lose attr `0x20`, while mapped? | both refused, then `BLOCKED` by a GPU fault |
| `GPU-FREE` | Same, after unregister and clearing attr `0x20` | `BLOCKED` |
| `GPU-GRANULE` | One 4 KiB page is registered: which pages can FECS read (no GPU page tables involved), and does that end after release? See §5.1 | `OVER-EXPOSED`: all 16 pages of the 64 KiB block while registered, nothing after unregister |
| `GPU-RACE` | Unmap while a GPU job is reading the page: can a read still return data written after the completion event? Up to 5 rounds. `nvkernel-unmap.md` leaves pending GPU access and real invalidation timing open. | `BLOCKED` by a GPU fault in each round |
| `FUSE-DUMP` | Read-only dump of the allowed words of fuse page `0x03810000` as `vi2.autogen`, whose policy maps it and may use `srepo:u`. Stock vi2 (`0x33bd70`, `0x270ee8`) and usb.gen2 (`0x9e0c4`) read this page. Replaces `USB-FUSE`: usb.gen2 has no free service name to report through, and no SVC `0x4e`. | all allowed words in `fuse-dump.txt` |
| `SVC-SECURE` | Mismatched `0x87`/`0x88` as gsv1 | every bad release refused |
| `SVC-PIN` | Mismatched `0x81`/`0x82`, `0x84`/`0x85` as nvkernel, own process only; ends by exiting with a page pinned | every bad release refused, console survives |
| `SVC-CHAT` (run 2026-12-28, result above) | Mismatched `0x90`/`0x91` as chat, own memory only: wrong ranges, double and partial release, release while an alias or transfer memory still uses the page, and whether new pages arrive cleared (counts only). Also logs `svcGetInfo` 34/35. Reports through `srepo:u` RAM to SD (`svc-chat.txt`) | every bad release refused. `0x90` may fail with `0xd001` as it did for nvservices; then only the calls without a mapping are tested |
| `PIN-REMAP` (run 2026-12-28, result above) | Can the memory behind a pin be taken away? Pins our own alias, transfer memory and shared memory mappings and tries to unmap them; then reprotects, aliases and shares pinned heap pages. Each has a control without a pin. Reports through `srepo:u` RAM to SD (`pin-remap.txt`), no NAND write by the probe | every unmap refused while pinned |

- `svc-lifetime.nso` waits for each step to be saved to SD before running it. After a crash, the last log line is the call that caused it.
- Static research says nvkernel refuses to unregister a mapped page (`0x304f3`, `nvkernel-translation.md`, Worker102).
- NPDM kernel policy (ground truth decoded from the NPDM KAC bytes, 2026-12-28): `0x91` is held by
  `chat` **only**; `0x90` by `nvservices`, `nvkernel`, `chat`; `0x87/0x88` by `gsv1` only; ACID flags
  bit 6 (`0x40`) by exactly `nvservices`, `nvkernel`, `gsv1` (the three `0x84/0x85` holders). nvkernel's
  binary contains an `svc #0x91` thunk (`0x310`) but its KAC does not grant it.

### 5.1 SMMU window size and teardown (`GPU-GRANULE`, run 2026-12-28: OVER-EXPOSED, closes)

**Result (one run, all controls passed).** Registering one 4 KiB page opens its whole
64 KiB physical block to FECS. The window closes at unregister.

| Step | Our pages readable in block `0x342c00000` | Readable 64 KiB blocks, 0..14 GiB |
|---|---|---|
| attr `0x20` only | 0 | 4,891 |
| registered (0x1000 bytes) | **16 of 16** | 4,892 |
| mapped | 16 of 16 | 4,892 |
| unmapped, still registered | 16 of 16 | 4,892 |
| unregistered | 0, all 16 blocked | 4,891 |
| attr cleared | 0, all 16 blocked | 4,891 |

- Registration opens the window, not the GPU mapping. `Unmap` alone does not close it.
- Exactly one block opened; the buffer's other 31 blocks stayed closed.
- The marker changed every step, so these are live reads, not stale cache data.
- Not tested: the short time around unregister (each look comes seconds later), and
  registrations larger than one page.

**Can a neighbour belong to another process? Still open.** Offline, 2026-12-28:
- In the `new/newnew` sweep, block `0xf03d` holds pages of two GPU address spaces (roots
  `0xf0756000` and `0xfd967000`). Their private ranges differ (`0x59...` against
  `0x38...`/`0x39...`), so they are probably two processes. But all these pages are mapped
  at `0xc002......` in both, which looks like driver memory, so one driver process may own
  the whole block. This does not prove mixed ownership.
- NPDM pool field (ACID flags bits 2-5, Switch 1 layout assumed): 68 system programs have
  2, including nvservices, gsv1 and nvkernel; 22 applets have 1. If pools are separate, a
  launcher or applet page cannot sit next to system-process memory; a donor's page could.
  Which pool the KIPs use was not checked.

**`PAGE-MAP`** (run 2026-12-28, tag `519d`: `PARTLY OWNED`). `svc-lifetime.nso` with the argument
`map`, as nvkernel (pool field 2, the only program allowed `0x81`). It looks up the
physical address of each of its own data, stack and heap pages (`0x80` set, `0x81`, `0x82`,
`0x80` clear, one page at a time) and lists 64 KiB blocks that it owns only partly. No
GPU, no read of other memory, report through the srepo RAM relay to SD (no erpt).

| Verdict | Meaning |
|---|---|
| `ALL OURS` | no partly owned block in this run; route looks closed for this donor |
| `PARTLY OWNED` | other pages in the block are free **or** someone else's; ownership needs a follow-up |
| `UNDECIDED` | the only gaps are probably our own code pages, which are not looked up |

**`PAGE-MAP` result (one run).** 562 of the donor's pages were found: 34 blocks are all
ours, 1 holds our data and probably our code, 4 are partly owned:

| Block | Our pages (`O`) |
|---|---|
| `0xa0680000` | `.O..O..O......O.` |
| `0xa0750000` | `......O.........` |
| `0xa81a0000` | `...............O` |
| `0xa81d0000` | `.........O......` |

- The process image is 87 pages: 5 whole 64 KiB blocks from `0xa07b0000`, then 7 leftover
  4 KiB pages in these 4 blocks. A fresh block would have given 7 pages in a row, so the
  leftovers were filled from blocks that were already broken up.
- If the allocator merges free pages as on Switch 1, a broken-up block has at least one page
  in use. So other owners in these blocks are likely. **Not proven:** nothing was read, and
  the owner could be the kernel, a system process or an applet.
- 57 pages in the 4 blocks are not known to be ours. The 4 stack pages could not be looked
  up (`0x80` = `0xd401`), so at most 4 of the 57 are our stack.
- Heap is no use here: all 32 heap blocks are ours. Only image leftovers land in such blocks.
- Not done yet: registering such a page with the GPU. The launcher cannot do it for its own
  pages (applet pool). It needs a pool-2 donor that has SVC `0x80` and a GPU service: `chat`
  (`gsv:s3`), kept alive while the nvservices donor reads through FECS, or nvservices itself
  through `gpuk:drv`. `am`, `capsrv2`, `lrp`, `adraw`, `vi2` and `gsv4` have no `0x80`.

**`PAGE-EXPOSE`** (donor mode 37, run 2026-12-28, tag `f04f`: NOT EXPOSED). The whole chain in the one
process that can do it: the `nvservices` donor. Stock `nvkernel`'s `gpuk:drv`
`KDriverSession` command `415` (handler `0x119ea0` → `0x11eda0` → `0x53c60`, the client
memory-registration routine) pins a single page's physical extent and returns its PA. The
donor:

1. picks its own highest writable image page (`CodeMutable`, RW — the leftover kind
   `PAGE-MAP` found in partly owned blocks), writes the mode-36 marker to it, SVC `0x80`
   sets attr `0x20`;
2. opens `gpuk:drv`, `KDriverRoot` cmd 1 → session, cmd 12 → event;
3. cmd `415` on that one page → PA + token (this is the registration);
4. runs the mode-36 granule read of that PA's 64 KiB block;
5. cmd `102` unregisters, SVC `0x80` clears the attr.

Only the one registration changes state; no write touches memory that is not the donor's
own, and it is undone before exit. The report is through `erpt` (**NAND**), like
`GPU-GRANULE`.

First run (tag `7a17`, 2026-12-28): no result. `open('gpuk:drv')`=0, then `KDriverRoot` cmd 1
returned `0xf601` (SessionClosed). Cause: the donor used `smGetService`, which sends a CMIF
`QueryPointerBufferSize` (type 5) to each new session. `gpuk:drv` is TIPC only and closes the
session on it, so cmd 1 never arrived; ids 2 and 3 were sent on the same dead session. Fixed
with `smGetServiceOriginal` (raw handle). The second
run confirmed the fix. The id was not the problem: it is any nonzero key, unique among two slots
(duplicate `0x200f3`, full `0x80f3`), and id 1 already worked in `GPUK-FUZZ`. Stock nvservices
holds the key `'nvgp'` (`0x7067766e`), so do not reuse it. The layouts of cmd 12, 102 and 415
match the stock nvservices senders (`0xffe40`, `0x1005c0`, `0x1008b0`).

**Result (second run, tag `f04f`).** Cmd 1, 12, 415 and 102 all returned 0. Cmd 415 registered
our page at PA `0xa0681000`, in block `0xa0680000`, which `PAGE-MAP` had also found partly owned.
While it was registered: `own=0 blind=16 other=0`. The 0..14 GiB sweep found 4,891 readable
blocks, the same count as `GPU-GRANULE` with nothing registered, and none in
`0x83400000..0xd7000000`. The FECS self-test passed, so the reads worked.

Repeated twice (tags `b7e9`, `1ed0`), same result: pages `0xa81a1000` and `0xa81a6000`, both in
block `0xa81a0000` (also partly owned in `PAGE-MAP`), `own=0 blind=16 other=0`, 4,891 readable
blocks. So three runs, three pages, two blocks, none opened.

- The nvkernel routine is not what differs from `GPU-GRANULE`. Worker, driver and GSV
  registration (`0x45ed0`, `0x11ee80`, `0xe84bc`) all call `0x53c60` with the same SVC `0x81`;
  only a session-type tag differs (`0x1000000`, `0x2000000`, `0x3000000`).
- What differs: the memory (system-pool image page here, applet heap at `0x342c00000` there),
  the calling process, and the service in front of nvkernel. `FECS-D11` also saw system-pool
  pages stay blocked after a pin.
- Control `GRANULE-415` (`probe_gpu_granule.c`, run 2026-12-28, verdict `CMD 415 OPENS HEAP
  MEMORY`). The launcher's own heap page, block `0x342c00000`, new marker for each look:

  | Step | Our pages readable | Readable blocks, 0..14 GiB |
  |---|---|---|
  | attr `0x20` only | 0 | 4,901 |
  | registered with cmd 415 | **16 of 16** | 4,902 |
  | released with cmd 102 | 0, all 16 blocked | 4,901 |
  | registered through gsv (positive control) | 16 of 16 | 4,902 |

- So cmd 415 does open a window, and the `PAGE-EXPOSE` blocks stayed shut because of the memory
  or its owner. The command and the service in front of nvkernel are ruled out as the cause.
- Page type is an unlikely cause: `FECS-D11` pinned a system-pool **heap** page (`0xaac00000`) and
  it stayed blocked, like the image pages here. Pool and owning process are not separated, because
  the process decides the pool. The physical range fits best: no sweep found a readable block in
  `0x83400000..0xd7000000`.
- cmd 415 is SVC `0x81` plus bookkeeping (static, `0x119ea0` -> `0x11eda0` -> `0x53c60`): no other
  memory SVC in that call tree, and nvkernel has no SMMU SVC (`0x56..0x5c`) in its code. So the
  kernel itself most likely opens the window inside `0x81` and closes it inside `0x82`, and leaves
  system-pool memory out. That may also be why GPU services use SVC `0x90` for buffers in
  `0xd7xxxxxx`; not tested.
- **Route closed on this evidence:** three registered system-pool pages in two partly owned
  blocks exposed nothing. Applet blocks do open, but their neighbours should be applet memory.

| Granule line | Meaning |
|---|---|
| `own=1 other=0 blind=15` | the window opened for our page only; neighbours stay blocked. Route closed |
| `own=1 other>0` | **foreign pages in our block are readable** — the exposure this whole section is about. `???` pages hold data we never wrote |
| `own=0 blind=16` | the window did not open for this page. **This is what all three runs gave**; `GRANULE-415` shows that the command itself works |

A neighbour's content could still be free memory or another copy of our own image; `other>0`
with recognisable foreign data is what would matter. No result here reaches kernel or KIP
memory by itself.

**Gap in the earlier tests.** `GPU-UNMAP`, `GPU-FREE` and `GPU-RACE` read through a GPU
virtual address, so a removed GPU page-table entry was enough to block them. FECS method
`0x67` does not use those tables. Whether the SMMU window closes had not been tested before this run.

**Offline evidence for a 64 KiB window** (`kai-local/tools/sweep_exposure.py new/newnew`,
2026-12-25 sweep, 1,651 blocks):
- 164 blocks are only partly mapped by the captured GPU page tables. They hold 1,079
  4 KiB pages with no captured mapping. **None reads as blocked** (`0xffffffff`), and
  631 hold data: HOME menu text, layouts, cubin metadata.
- Clearest case: in `0xdc5a` only page 0 is mapped, but all 16 pages are readable. The
  next block, `0xdc5b`, is fully blocked.
- Other explanations are not excluded: memory registered in larger pieces than it is
  mapped, or an address space the sweep did not capture. Selection limit: a block whose
  first word is blocked is never captured.
- Everything identified in those pages is userland heap. No kernel or KIP data was found.

**What opens the window is the pin, but not for system-pool memory.** In `FECS-D11` the donor's
own system-pool page stayed blocked while pinned by `0x81`. Applet heap pinned by the same SVC
(through gsv or cmd 415) was readable.

**How `GPU-GRANULE` worked (done, results above).** The launcher marks all 512 pages of its own 2 MiB buffer and registers only
page 0. FECS maps memory after each step: attr set, registered, mapped, unmapped,
unregistered, attr cleared. The marker changes each time. No GPU job, no writes to
other memory. Each of the 6 steps launches the nvservices donor, which reports through
erpt (**NAND**).

| Verdict | Meaning |
|---|---|
| `EXACT` | 4 KiB windows that close; the offline evidence has another cause and this route ends |
| `OVER-EXPOSED ...` | neighbours are readable while registered. Useful only if a neighbour can belong to someone else |
| `WINDOW STAYED OPEN` | our released page is still readable: a real isolation bug. Reboot before anything else |
| `INCONCLUSIVE` | a control failed; says nothing |

Heap normally comes in large blocks, so the neighbours of a heap page are usually our
own. No result here gives kernel access by itself.

**Also checked 2026-12-28:** of 90 NPDMs, only `creport` has debug flags, and only
`ForceDebugProd` (2). The `0xfa01` on running KIPs cannot be avoided with another donor.
