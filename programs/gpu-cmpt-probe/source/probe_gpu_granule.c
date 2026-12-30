// SPDX-License-Identifier: MIT
// GPU-GRANULE: when one 4 KiB page is given to the GPU, which physical pages can
// the GPU's untranslated path (FECS method 0x67) read, and does that access end
// when the page is taken back?
//
// GPU-UNMAP/GPU-FREE read through a GPU virtual address, so the GPU's own page
// tables stopped them. FECS skips those tables; only the SMMU is in the way.
//
// Every page of the buffer starts with marker | page index. Only page 0 is ever
// registered. The buffer belongs to this process for the whole test, the marker
// is new in each step (so a match is live data), and no GPU job is started.
#include "gpu_session.h"

#include <inttypes.h>
#include <malloc.h>
#include <string.h>

#define BUF_SIZE   0x200000ULL
#define PAGE       0x1000ULL
#define PAGES      (BUF_SIZE / PAGE)
#define GRANULE_VA (GPU_BASE + 0x01000000ULL)

typedef struct {
    bool ran;         // the donor finished its map
    u32 blocks;       // 64 KiB blocks that start with one of our pages
    u32 own;          // our pages readable in the block that holds page 0
    u32 blind;
    u64 pa;           // that block
} Seen;

typedef struct {
    Service *hen, *sm;
    Gpu g;
    u8* buf;
    u32 marker;
    u64 pa;           // block of page 0, once a step has found it
} Test;

static void mark_pages(Test* t) {
    t->marker += 0x10000u;
    for (u32 i = 0; i < PAGES; i++)
        *(volatile u32*)(void*)(t->buf + i * PAGE) = t->marker | i;
    gpu_flush(t->buf, BUF_SIZE);
}

static long log_size(void) {
    FILE* r = fopen(PROBE_FECS_LOG_PATH, "rb");
    if (!r)
        return 0;
    fseek(r, 0, SEEK_END);
    const long size = ftell(r);
    fclose(r);
    return size;
}

// Re-marks the buffer, runs the FECS map and reads the donor's result lines.
static Seen look(Test* t, const char* step) {
    Seen s = {};
    mark_pages(t);
    gpu_say(t->g.f, "[GRANULE] step: %s (marker 0x%08x)", step, t->marker);
    consoleUpdate(NULL);
    const long start = log_size();
    probe_run_nvgpu_donor_granule(t->hen, t->sm, t->pa, t->marker, t->g.f);

    FILE* r = fopen(PROBE_FECS_LOG_PATH, "rb");
    if (r) {
        static char text[1024];
        fseek(r, start, SEEK_SET);
        while (fgets(text, sizeof(text), r)) {
            u64 pa = 0;
            u32 own = 0, blind = 0, other = 0, first = 0, count = 0, done = 0;
            if (sscanf(text, " [granule] block=0x%" SCNx64 " own=%u blind=%u other=%u pages: %x",
                       &pa, &own, &blind, &other, &first) >= 4) {
                text[strcspn(text, "\r\n")] = '\0';
                gpu_say(t->g.f, "[GRANULE] %s", text);
                // Page 0 starts the block it was found in; a known block is
                // reported even when nothing in it is readable any more.
                if (pa == t->pa || (t->pa == 0u && own != 0u && first == 0u)) {
                    s.pa = pa;
                    s.own = own;
                    s.blind = blind;
                }
            } else if (sscanf(text, " [granule] marked_blocks=%u map_done=%u", &count, &done) == 2) {
                s.blocks = count;
                s.ran = done != 0u;
            }
        }
        fclose(r);
    }
    if (t->pa == 0u)
        t->pa = s.pa;
    gpu_say(t->g.f, "[GRANULE] => ran=%u blocks=%u own=%u/16 blind=%u pa=0x%010" PRIx64,
            s.ran, s.blocks, s.own, s.blind, s.pa);
    return s;
}

static bool ok(Test* t, const char* what, Result rc) {
    gpu_say(t->g.f, "[GRANULE] %s = 0x%08x", what, rc);
    return R_SUCCEEDED(rc);
}

void probe_gpu_granule(Service* hen, Service* sm_proxy, FILE* f) {
    static Test t;
    memset(&t, 0, sizeof(t));
    t.hen = hen;
    t.sm = sm_proxy;
    t.g.f = f;
    t.g.name = "GRANULE";
    t.marker = 0x4b000000u | ((u32)(armGetSystemTick() & 0xffu) << 16);

    const char* verdict = "INCONCLUSIVE: setup failed";
    bool attr = false, reg = false, mapped = false, exposed = false;
    u32 range = 0;
    Seen pin = {}, last = {};

    if (!gpu_open(&t.g))
        goto out;
    t.buf = memalign(BUF_SIZE, BUF_SIZE);
    if (!t.buf) {
        gpu_say(f, "[GRANULE] not enough memory");
        goto out;
    }
    memset(t.buf, 0, BUF_SIZE);

    // Must be unreadable before registration, or the later steps mean nothing.
    if (!(attr = ok(&t, "attr 0x20 on page 0", gpu_set_uncached(t.buf, PAGE, true))))
        goto out;
    const Seen before = look(&t, "attr 0x20 only");
    if (!before.ran || before.blocks != 0u) {
        verdict = before.ran ? "INCONCLUSIVE: pages readable before registration"
                             : "INCONCLUSIVE: FECS map did not finish";
        exposed = before.blocks != 0u;
        goto out;
    }

    if (!(reg = ok(&t, "register page 0",
                   gsvGpuRegisterMemory(&t.g.gpu, (u64)t.buf, PAGE, t.g.client, &range))))
        goto out;
    pin = look(&t, "registered");

    const GsvGpuMapping map = { .vm_id = t.g.vm_id, .va = GRANULE_VA, .size = PAGE,
                                .range_id = range, .client = t.g.client };
    u8 kind = 0xff;
    if (!(mapped = ok(&t, "map page 0", gsvGpuMap(&t.g.gpu, &map, t.g.slot, &kind))) ||
        !ok(&t, "map completion", eventWait(&t.g.slot_ev, 5000000000ULL)))
        goto out;
    const Seen live = look(&t, "mapped");
    if (!live.ran || live.own == 0u) {
        // Without this control a later "blocked" would prove nothing.
        verdict = "INCONCLUSIVE: page 0 not found while mapped";
        goto out;
    }
    gpu_say(f, "[GRANULE] window opened by %s; 1 page given, %u of 16 readable, %u block(s)",
            pin.own ? "registration" : "mapping", live.own, live.blocks);

    if (!ok(&t, "unmap", gsvGpuUnmap(&t.g.gpu, t.g.vm_id, GRANULE_VA, PAGE, t.g.slot)) ||
        !ok(&t, "unmap completion", eventWait(&t.g.slot_ev, 2000000000ULL)))
        goto out;
    mapped = false;
    look(&t, "unmapped");
    if (!ok(&t, "unregister", gsvGpuUnregisterMemory(&t.g.gpu, range, t.g.slot)) ||
        !ok(&t, "unregister completion", eventWait(&t.g.slot_ev, 2000000000ULL)))
        goto out;
    reg = false;
    look(&t, "unregistered");
    if (!ok(&t, "attr 0x20 cleared", gpu_set_uncached(t.buf, PAGE, false)))
        goto out;
    attr = false;
    last = look(&t, "attr cleared");

    exposed = !last.ran || last.own != 0u || last.blocks != 0u;
    if (!last.ran)
        verdict = "INCONCLUSIVE: last FECS map did not finish";
    else if (exposed)
        verdict = "WINDOW STAYED OPEN: FECS still reads our released page";
    else if (live.own > 1u || live.blocks > 1u)
        verdict = "OVER-EXPOSED WHILE REGISTERED, closed after release";
    else
        verdict = "EXACT: only the registered page was readable, closed after release";

out:
    gpu_say(f, "[GRANULE] VERDICT: %s", verdict);
    // Pages the GPU side may still reach must never go back to the heap.
    if (attr || reg || mapped || exposed) {
        gpu_say(f, "[GRANULE] buffer kept (attr=%u reg=%u mapped=%u exposed=%u); reboot",
                attr, reg, mapped, exposed);
        t.g.leaked = reg || mapped;
    } else {
        free(t.buf);
    }
    gpu_close(&t.g);
}

// GRANULE-415: control for PAGE-EXPOSE, which registered a system-pool page with
// gpuk:drv cmd 415 and saw its block stay blocked. Here the same command gets our
// own heap page; afterwards that page is registered the GPU-GRANULE way, which is
// known to open the block. Both looks read the block cmd 415 reported.
typedef struct {
    TipcService drv;
    Handle ev;
    u32 token;
} Drv;

static bool drv_open(Test* t, Drv* d) {
    Handle h = INVALID_HANDLE, sess = INVALID_HANDLE;
    if (!ok(t, "open gpuk:drv", probe_open_via_proxy(t->sm, "gpuk:drv", &h)))
        return false;
    TipcService root = {};
    tipcCreate(&root, h);
    const struct { u32 id; u8 flag; u8 pad[3]; } in = { 1, 0, {0, 0, 0} };
    const Result rc = tipcDispatchIn(&root, 1, in,
        .in_num_handles = 1,
        .in_handles = { CUR_PROCESS_HANDLE },
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = &sess);
    tipcClose(&root);
    if (!ok(t, "open driver session", rc))
        return false;
    tipcCreate(&d->drv, sess);
    const u32 index = 0;
    return ok(t, "get event", tipcDispatchIn(&d->drv, 12, index,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = &d->ev));
}

static bool drv_register(Test* t, Drv* d, u64 va) {
    const struct __attribute__((packed)) {
        u64 start, end_incl;
        u8 flag, pad0[3], device, pad1[3];
    } in = { .start = va, .end_incl = va + PAGE - 1 };
    struct __attribute__((packed)) { u32 token; u64 pa; } out = {};
    if (!ok(t, "cmd 415 register page 0", tipcDispatchInOut(&d->drv, 415, in, out)))
        return false;
    d->token = out.token;
    t->pa = out.pa & ~0xffffULL;
    gpu_say(t->g.f, "[GRANULE] cmd 415: token=0x%x pa=0x%010" PRIx64, out.token, out.pa);
    return true;
}

static bool drv_unregister(Test* t, Drv* d) {
    const struct { u32 token, event; } in = { d->token, 0 };
    s32 index = -1;
    return ok(t, "cmd 102 unregister", tipcDispatchIn(&d->drv, 102, in)) &&
           ok(t, "unregister completion", svcWaitSynchronization(&index, &d->ev, 1, 2000000000ULL));
}

void probe_gpu_granule_415(Service* hen, Service* sm_proxy, FILE* f) {
    static Test t;
    memset(&t, 0, sizeof(t));
    t.hen = hen;
    t.sm = sm_proxy;
    t.g.f = f;
    t.g.name = "GRANULE";
    t.marker = 0x4b000000u | ((u32)(armGetSystemTick() & 0xffu) << 16);

    const char* verdict = "INCONCLUSIVE: setup failed";
    bool attr = false, reg = false, exposed = false;
    u32 range = 0;
    Drv d = {};

    if (!gpu_open(&t.g))
        goto out;
    t.buf = memalign(BUF_SIZE, BUF_SIZE);
    if (!t.buf) {
        gpu_say(f, "[GRANULE] not enough memory");
        goto out;
    }
    memset(t.buf, 0, BUF_SIZE);
    if (!drv_open(&t, &d) ||
        !(attr = ok(&t, "attr 0x20 on page 0", gpu_set_uncached(t.buf, PAGE, true))))
        goto out;

    const Seen before = look(&t, "attr 0x20 only");
    if (!before.ran || before.blocks != 0u) {
        verdict = "INCONCLUSIVE: no clean start";
        exposed = before.blocks != 0u;
        goto out;
    }

    if (!(reg = drv_register(&t, &d, (u64)t.buf)))
        goto out;
    const Seen drv = look(&t, "registered with cmd 415");
    if (!drv_unregister(&t, &d))
        goto out;
    reg = false;
    if (drv.own != 0u) {
        const Seen after = look(&t, "cmd 415 registration released");
        exposed = !after.ran || after.own != 0u || after.blocks != 0u;
        if (exposed) {
            verdict = "INCONCLUSIVE: block not seen closed after cmd 102";
            goto out;
        }
    }

    // Positive control on the same page.
    if (!(reg = ok(&t, "register page 0 (GPU-GRANULE way)",
                   gsvGpuRegisterMemory(&t.g.gpu, (u64)t.buf, PAGE, t.g.client, &range))))
        goto out;
    const Seen gsv = look(&t, "registered with gsv");
    if (!ok(&t, "unregister", gsvGpuUnregisterMemory(&t.g.gpu, range, t.g.slot)) ||
        !ok(&t, "unregister completion", eventWait(&t.g.slot_ev, 2000000000ULL)))
        goto out;
    reg = false;

    if (!drv.ran || !gsv.ran)
        verdict = "INCONCLUSIVE: FECS map did not finish";
    else if (gsv.own == 0u)
        verdict = "INCONCLUSIVE: the positive control did not open the block";
    else if (drv.own != 0u)
        verdict = "CMD 415 OPENS HEAP MEMORY: the memory or its owner decides";
    else
        verdict = "CMD 415 OPENS NOTHING: PAGE-EXPOSE says nothing about the system pool";

out:
    gpu_say(f, "[GRANULE] VERDICT: %s", verdict);
    if (attr && !reg && !exposed)
        attr = !ok(&t, "attr 0x20 cleared", gpu_set_uncached(t.buf, PAGE, false));
    // Pages the GPU side may still reach must never go back to the heap.
    if (attr || reg || exposed) {
        gpu_say(f, "[GRANULE] buffer kept (attr=%u reg=%u exposed=%u); reboot", attr, reg, exposed);
        t.g.leaked = reg;
    } else {
        free(t.buf);
    }
    if (d.ev != INVALID_HANDLE)
        svcCloseHandle(d.ev);
    if (d.drv.session != INVALID_HANDLE)
        tipcClose(&d.drv);
    gpu_close(&t.g);
}
