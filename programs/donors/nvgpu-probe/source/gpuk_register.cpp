// SPDX-License-Identifier: GPL-2.0-only
// Mode 37 (PAGE-EXPOSE): does registering ONE of the donor's own image pages
// open its whole 64 KiB physical block to FECS, and does a neighbour page that
// the donor does NOT own then read back?
//
// GPU-GRANULE proved registering one page opens its 64 KiB block, but on a
// fresh 2 MiB buffer whose whole blocks are all ours. PAGE-MAP proved a system
// process's leftover image pages land in blocks it owns only partly. This test
// joins the two: as nvservices (pool 2, a client of gpuk:drv), it registers one
// of its own writable image pages through KDriverSession cmd 415 (handler
// 0x119ea0 -> 0x11eda0 -> 0x53c60: pins the page's physical extent and returns
// its PA), then runs the mode-36 granule read of that block.
//
// Registration is the only state change and it is reboot-safe: no write to any
// memory that is not the donor's own, and cmd 102 unregisters before exit.
#include "fecs_audit.hpp"

#include <cstdio>
#include <cstring>
#include <switch.h>

extern "C" {
Result svcNvSetMemoryAttr80(u64 va, u64 size, u32 mask, u32 value);
}

namespace nvgpu_audit {

// Defined in fecs_ext_read_audit.cpp: mode 36 = coarse SMMU map + per-page
// granule read of the block at custom_pa, matching first words to custom_expected.
extern u32 g_dense_cursor;
void probeFecsExternalReadMethod(u64 va_bar0, u32 mode, u64 custom_pa,
                                 u32 custom_expected, AppendFn append);

namespace {

constexpr u64 Page = 0x1000;

// Highest writable image page (CodeMutable, RW). The donor's .data/.bss tail is
// where its last partial 64 KiB block sits, so this page is the one most likely
// to share its block with whatever was allocated after the image.
u64 highestWritableImagePage() {
    u64 best = 0;
    for (u64 addr = 0;;) {
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(svcQueryMemory(&mi, &pi, addr)))
            break;
        if ((mi.type & 0xffu) == MemType_CodeMutable && (mi.perm & Perm_Rw) == Perm_Rw &&
            mi.attr == 0 && mi.size >= Page)
            best = mi.addr + mi.size - Page;
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            break;
        addr = next;
    }
    return best;
}

} // namespace

void probeGpukExposePage(u64 va_bar0, AppendFn append) {
    char line[256];
    append("\n[PAGE-EXPOSE (mode 37): register one own image page via gpuk:drv 415, read its block]\n");

    const u64 va = highestWritableImagePage();
    if (va == 0) {
        append("  no writable image page found\n  FECS RESULT: NOT OK (no page)\n");
        return;
    }
    // Marker: low 9 bits zero so the granule reader matches (v & 0xfffffe00) and
    // reports the page index in the low bits. k = the page's index in its block.
    const u32 k = static_cast<u32>((va >> 12) & 0xfu);
    const u32 marker = 0x4b370000u;
    *reinterpret_cast<volatile u32*>(va) = marker | k;
    armDCacheFlush(reinterpret_cast<void*>(va), Page);

    const Result s80 = svcNvSetMemoryAttr80(va, Page, 0x20u, 0x20u);
    std::snprintf(line, sizeof(line), "  page va=0x%012llx idx=%u svc80(set 0x20)=0x%08x\n",
                  static_cast<unsigned long long>(va), k, s80);
    append(line);
    if (R_FAILED(s80)) {
        append("  FECS RESULT: NOT OK (attr refused)\n");
        return;
    }

    // gpuk:drv is TIPC only. smGetService() sends a CMIF QueryPointerBufferSize to
    // every new session; nvkernel closes the session on it, and the next request
    // gets 0xf601 (SessionClosed). Take the raw handle instead.
    Handle root_h = INVALID_HANDLE;
    Result rc = smGetServiceOriginal(&root_h, smEncodeName("gpuk:drv"));
    std::snprintf(line, sizeof(line), "  open('gpuk:drv')=0x%08x\n", rc);
    append(line);

    TipcService root = {};
    TipcService drv = {};
    Handle sess = INVALID_HANDLE;
    Handle ev_h = INVALID_HANDLE;
    u32 token = 0;
    u64 pa = 0;
    bool registered = false;

    if (R_SUCCEEDED(rc)) {
        tipcCreate(&root, root_h);
        // The id is a nonzero key, unique among KDriverRoot's two slots. Stock
        // nvservices holds 'nvgp'; reusing it would fail as a duplicate (0x200f3).
        const struct { u32 id; u8 flag; u8 pad[3]; } in = { 1, 0, {0, 0, 0} };
        const Result crc = tipcDispatchIn(&root, 1, in,
            .in_num_handles = 1,
            .in_handles = { CUR_PROCESS_HANDLE },
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &sess);
        std::snprintf(line, sizeof(line), "  KDriverRoot cmd1(id=1)=0x%08x sess=0x%x\n",
                      crc, sess);
        append(line);
        if (R_FAILED(crc))
            sess = INVALID_HANDLE;
    }

    if (sess != INVALID_HANDLE) {
        tipcCreate(&drv, sess);
        const u32 ev_idx = 0;
        const Result erc = tipcDispatchIn(&drv, 12, ev_idx,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &ev_h);
        std::snprintf(line, sizeof(line), "  cmd12(ev=0)=0x%08x h=0x%x\n", erc, ev_h);
        append(line);

        struct __attribute__((packed)) {
            u64 start; u64 end_incl; u8 flag; u8 pad0[3]; u8 device; u8 pad1[3];
        } in415 = { va, va + 0xfffULL, 0, {0, 0, 0}, 0, {0, 0, 0} };
        struct __attribute__((packed)) { u32 token; u64 pa; } out415 = {};
        const Result rc415 = tipcDispatchInOut(&drv, 415, in415, out415);
        token = out415.token;
        pa = out415.pa;
        std::snprintf(line, sizeof(line),
                      "  cmd415(VA->PA)=0x%08x token=0x%x PA=0x%010llx block=0x%010llx\n",
                      rc415, token, static_cast<unsigned long long>(pa),
                      static_cast<unsigned long long>(pa & ~0xffffULL));
        append(line);
        registered = R_SUCCEEDED(rc415) && token != 0;
    }

    if (registered) {
        // Reuse the proven mode-36 granule read: coarse map, then read the 16
        // pages of this PA's block and classify each as own / foreign / blind.
        g_dense_cursor = 0xffffffu;
        probeFecsExternalReadMethod(va_bar0, 36, pa, marker, append);

        const struct { u32 token; u32 ev; } in102 = { token, 0 };
        const Result rc102 = tipcDispatchIn(&drv, 102, in102);
        Result wrc = 0;
        if (R_SUCCEEDED(rc102) && ev_h != INVALID_HANDLE) {
            s32 idx = -1;
            wrc = svcWaitSynchronization(&idx, &ev_h, 1, 2000000000ULL);
        }
        std::snprintf(line, sizeof(line), "  cmd102(unregister)=0x%08x wait=0x%08x\n", rc102, wrc);
        append(line);
    } else {
        append("  registration failed; nothing read\n");
    }

    if (ev_h != INVALID_HANDLE)
        svcCloseHandle(ev_h);
    if (sess != INVALID_HANDLE)
        tipcClose(&drv);
    if (root.session != INVALID_HANDLE)
        tipcClose(&root);

    const Result c80 = svcNvSetMemoryAttr80(va, Page, 0x20u, 0u);
    std::snprintf(line, sizeof(line), "  svc80(clear)=0x%08x\n", c80);
    append(line);
    append(registered ? "  FECS RESULT: OK\n" : "  FECS RESULT: NOT OK (register)\n");
}

} // namespace nvgpu_audit
