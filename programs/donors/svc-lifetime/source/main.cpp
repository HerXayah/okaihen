// SPDX-License-Identifier: GPL-2.0-only
// svc-lifetime: mismatched releases for the Switch 2-only kernel calls.
//   under nvkernel (040000000000004f): SVC 0x80/0x81/0x82, 0x84/0x85
//                  with the argument "map": no release tests; looks up where
//                  this process's own pages are in physical memory
//                  with the argument "remap": can a pinned page be unmapped,
//                  aliased or reprotected?
//   under gsv1     (0400000000000081): SVC 0x87/0x88
//   under chat     (040000000000004a): SVC 0x90/0x91
//   under vi2      (0400000000000063): no release tests; a read-only dump of
//                                      the fuse page that this policy may map
// Only this process's pages are used: SM has no lookup by service space, so a
// second process cannot hand over its handle. Every risky call is saved to SD before it runs, so after a console crash the last
// log line names the call. The first unexpected acceptance ends the run.
//
// Each identity may use only the calls in its kernel policy: nvkernel has no
// 0x91, gsv1 has no 0x90/0x91. A forbidden call would just end this process.
#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <switch.h>

#include "../../../../common/srepo_text_relay.hpp"
#include "../../../../common/svc_lifetime_protocol.h"

namespace {

constexpr u64 Page = 0x1000;
constexpr u64 Block = 0x10000;
constexpr u64 NvkernelId = 0x040000000000004fULL;
constexpr u64 Gsv1Id = 0x0400000000000081ULL;
constexpr u64 ChatId = 0x040000000000004aULL;
constexpr u64 Vi2Id = 0x0400000000000063ULL;

char g_report[12 * 1024];
size_t g_pos;
SrepoTextRelay g_relay;
u32 g_seq;
bool g_anomaly;
bool g_stop;

__attribute__((format(printf, 1, 2))) void say(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int n = std::vsnprintf(g_report + g_pos, sizeof(g_report) - g_pos, fmt, ap);
    va_end(ap);
    if (n > 0)
        g_pos = g_pos + n < sizeof(g_report) ? g_pos + n : sizeof(g_report) - 1;
}

bool save() {
    // A cut-off report would not name the call that crashed.
    if (g_pos + 1 >= sizeof(g_report) || g_pos > g_relay.capacity() ||
        !g_relay.checkpoint(g_report, g_pos, ++g_seq)) {
        g_stop = true;
        return false;
    }
    return true;
}

struct Ret { u64 x0, x1, x2, x3; };

template <u32 Id>
__attribute__((noinline)) Ret svc(u64 a0, u64 a1, u64 a2 = 0, u64 a3 = 0) {
    register u64 x0 asm("x0") = a0;
    register u64 x1 asm("x1") = a1;
    register u64 x2 asm("x2") = a2;
    register u64 x3 asm("x3") = a3;
    asm volatile("svc %4" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) : "i"(Id)
                 : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
                   "x14", "x15", "x16", "x17", "x18", "cc", "memory");
    return {x0, x1, x2, x3};
}

Result attr(u64 va, u64 size, bool on) {
    return static_cast<u32>(svc<0x80>(va, size, 0x20, on ? 0x20 : 0).x0);
}
struct Extent { Result rc; u64 pa, va, size; };
// 0x81 takes the process in w1 and returns the extent in x1..x3.
Extent pin(Handle proc, u64 va, u64 size) {
    const Ret r = svc<0x81>(0, proc, va, size);
    return {static_cast<u32>(r.x0), r.x1, r.x2, r.x3};
}
Result unpin(Handle proc, u64 va, u64 size) { return static_cast<u32>(svc<0x82>(proc, va, size).x0); }
Result mapRemote(Handle proc, u64 va, u64 size) { return static_cast<u32>(svc<0x84>(proc, va, size).x0); }
Result unmapRemote(Handle proc, u64 va, u64 size) { return static_cast<u32>(svc<0x85>(proc, va, size).x0); }
Result mapSecure(u64 va, u64 size) { return static_cast<u32>(svc<0x87>(va, size, size).x0); }
Result unmapSecure(u64 va, u64 size) { return static_cast<u32>(svc<0x88>(va, size, size).x0); }
// chat 0x4c320/0x4c3c0: address in x0, size in x1.
Result mapInsecure(u64 va, u64 size) { return static_cast<u32>(svc<0x90>(va, size).x0); }
Result unmapInsecure(u64 va, u64 size) { return static_cast<u32>(svc<0x91>(va, size).x0); }

/// Saves the name, runs the call, and logs its result.
template <class F> Result step(const char* name, F&& call) {
    if (g_stop)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    say("  %-46s ", name);
    if (!save())
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    const Result rc = call();
    say("0x%08x", rc);
    return rc;
}

/// A call the kernel must refuse. Acceptance is the finding: stop there,
/// because later results would come from an already damaged state.
template <class F> void refuse(const char* name, F&& call) {
    const Result rc = step(name, call);
    if (g_stop)
        return;
    if (R_FAILED(rc)) {
        say(" refused, OK\n");
    } else {
        say(" ACCEPTED *** ANOMALY ***\n");
        g_anomaly = g_stop = true;
    }
}

/// A call that must work for the test to mean anything.
template <class F> bool need(const char* name, F&& call) {
    const Result rc = step(name, call);
    if (g_stop)
        return false;
    say(R_SUCCEEDED(rc) ? " OK\n" : " FAILED, test skipped\n");
    return R_SUCCEEDED(rc);
}

/// A call whose result is only recorded.
template <class F> Result note(const char* name, F&& call) {
    const Result rc = step(name, call);
    if (!g_stop)
        say("\n");
    return rc;
}

/// Undoes our own setup. After a failure the state is unknown, so stop.
template <class F> void must(const char* name, F&& call) {
    const Result rc = step(name, call);
    if (g_stop)
        return;
    say(R_SUCCEEDED(rc) ? " OK\n" : " FAILED, stopping\n");
    if (R_FAILED(rc))
        g_stop = true;
}

u64 info(u32 id) {
    u64 value = 0;
    svcGetInfo(&value, id, CUR_PROCESS_HANDLE, 0);
    return value;
}

u64 freeRange(u64 base, u64 size, u64 align, u64 want) {
    const u64 end = base + size;
    for (u64 cur = (base + align - 1) & ~(align - 1); cur + want <= end;) {
        MemoryInfo mi = {};
        u32 page = 0;
        if (R_FAILED(svcQueryMemory(&mi, &page, cur)))
            return 0;
        const u64 next = mi.addr + mi.size;
        if ((mi.type & 0xff) == MemType_Unmapped && (next < mi.addr || cur + want <= next))
            return cur;
        if (next <= cur)
            return 0;
        cur = (next + align - 1) & ~(align - 1);
    }
    return 0;
}

//-----------------------------------------------------------------------------
// nvkernel: 0x81/0x82 on our own heap
//-----------------------------------------------------------------------------

void pinTests(u64 heap) {
    constexpr Handle self = CUR_PROCESS_HANDLE;
    // Each group has its own 64 KiB, so one result cannot affect the next.
    const auto at = [heap](u32 group) { return heap + group * 0x10000ULL; };
    for (u64 off = 0; off < 0x100000; off += Page)
        *reinterpret_cast<volatile u32*>(heap + off) = 0x4b480000u + static_cast<u32>(off >> 12);

    u64 a = at(0);
    say("[1] bad arguments to 0x82\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); })) {
        refuse("0x82 page that was never pinned", [=] { return unpin(self, a, Page); });
        refuse("0x82 size 0", [=] { return unpin(self, a, 0); });
        refuse("0x82 unaligned address", [=] { return unpin(self, a + 1, Page); });
        refuse("0x82 wrapping size", [=] { return unpin(self, a, 0 - Page); });
        refuse("0x82 bad handle", [=] { return unpin(INVALID_HANDLE, a, Page); });
        refuse("0x81 wrapping size", [=] { return pin(self, a, 0 - Page).rc; });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(1);
    say("[2] double release\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 pin 1 page", [=] { return pin(self, a, Page).rc; })) {
        refuse("0x80 clear while pinned", [=] { return attr(a, Page, false); });
        note("0x82 first release", [=] { return unpin(self, a, Page); });
        refuse("0x82 second release", [=] { return unpin(self, a, Page); });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(2);
    say("[3] wrong range\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 pin 1 page", [=] { return pin(self, a, Page).rc; })) {
        refuse("0x82 next page, not pinned", [=] { return unpin(self, a + Page, Page); });
        refuse("0x82 2 pages, only 1 pinned", [=] { return unpin(self, a, 2 * Page); });
        note("0x82 correct release", [=] { return unpin(self, a, Page); });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(3);
    say("[4] pinned twice\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 first pin", [=] { return pin(self, a, Page).rc; }) &&
        need("0x81 second pin", [=] { return pin(self, a, Page).rc; })) {
        note("0x82 one release", [=] { return unpin(self, a, Page); });
        refuse("0x80 clear with one pin left", [=] { return attr(a, Page, false); });
        note("0x82 last release", [=] { return unpin(self, a, Page); });
        refuse("0x82 one release too many", [=] { return unpin(self, a, Page); });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(4);
    say("[5] release in parts\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 pin 4 pages", [=] {
            // A shorter extent would make the partial releases meaningless.
            const Extent e = pin(self, a, 0x4000);
            if (R_SUCCEEDED(e.rc) && e.va + e.size < a + 0x4000) {
                unpin(self, a, e.va + e.size - a);
                return static_cast<Result>(MAKERESULT(Module_Libnx, LibnxError_BadInput));
            }
            return e.rc;
        })) {
        // Per-page counts would allow this, so acceptance is not a fault.
        const Result part = note("0x82 middle page only", [=] { return unpin(self, a + Page, Page); });
        refuse("0x80 clear page 0, still pinned", [=] { return attr(a, Page, false); });
        if (R_SUCCEEDED(part)) {
            refuse("0x82 whole range with a hole", [=] { return unpin(self, a, 0x4000); });
            note("0x82 page 0", [=] { return unpin(self, a, Page); });
            note("0x82 pages 2-3", [=] { return unpin(self, a + 2 * Page, 2 * Page); });
        } else {
            note("0x82 whole range", [=] { return unpin(self, a, 0x4000); });
        }
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }
}

//-----------------------------------------------------------------------------
// nvkernel: 0x84/0x85
//-----------------------------------------------------------------------------

void remoteTests(u64 heap) {
    const u64 base = info(29), size = info(30);
    const u64 va = size ? freeRange(base, size, 0x40000, 0x40000) : 0;
    say("[6] 0x85 with nothing mapped (remote region 0x%lx+0x%lx)\n", base, size);
    if (!va) {
        say("  no free remote range, skipped\n");
        return;
    }
    refuse("0x85 own process, free range", [=] { return unmapRemote(CUR_PROCESS_HANDLE, va, 0x10000); });
    refuse("0x85 bad handle", [=] { return unmapRemote(INVALID_HANDLE, va, 0x10000); });
    refuse("0x85 size 0", [=] { return unmapRemote(CUR_PROCESS_HANDLE, va, 0); });
    refuse("0x85 wrapping size", [=] { return unmapRemote(CUR_PROCESS_HANDLE, va, 0 - 0x10000ULL); });
    refuse("0x85 on a heap page", [=] { return unmapRemote(CUR_PROCESS_HANDLE, heap + 0x80000, 0x10000); });
    refuse("0x84 over a heap page", [=] { return mapRemote(CUR_PROCESS_HANDLE, heap + 0x80000, 0x10000); });
}

/// Last: these leave a pin behind on purpose.
void leftoverPinTests(u64 heap) {
    const u64 a = heap + 0xa0000;
    say("[7] freeing pinned memory\n");
    if (need("0x80 set", [=] { return attr(a, Page, true); }) &&
        need("0x81 pin", [=] {
            const Extent e = pin(CUR_PROCESS_HANDLE, a, Page);
            say("(PA 0x%lx) ", e.pa);
            return e.rc;
        })) {
        refuse("shrink heap to 0 with a page pinned", [] {
            void* unused = nullptr;
            return svcSetHeapSize(&unused, 0);
        });
        if (!g_stop)
            say("  the process now exits with that page still pinned\n");
    }
}

//-----------------------------------------------------------------------------
// nvkernel, "remap": can the memory behind a pin be taken away?
//-----------------------------------------------------------------------------
// nvkernel gives the GPU the address that 0x81 returned and releases it later by
// virtual address. Both are only right if the kernel keeps a pinned mapping in
// place. Own pages only. Every operation first runs without a pin (control), so
// a refusal with a pin can be blamed on the pin or on attribute 0x20.

constexpr u32 UnmapTests = 3;
u32 g_unmap_tests; // pinned mappings whose removal was really tried

void* ptr(u64 va) { return reinterpret_cast<void*>(va); }

/// Pins the mapping at va and tries to remove it. The mapping must exist and is
/// still there afterwards, unless the kernel did remove it.
template <class F> void removePinned(const char* name, u64 va, u64 source, F&& unmap) {
    if (!need("0x80 set on the mapping", [=] { return attr(va, Page, true); }))
        return;
    if (need("0x81 pin the mapping", [=] {
            const Extent e = pin(CUR_PROCESS_HANDLE, va, Page);
            say("(PA 0x%lx) ", e.pa);
            return e.rc;
        })) {
        if (source)
            refuse("0x82 through the source address", [=] { return unpin(CUR_PROCESS_HANDLE, source, Page); });
        if (!g_stop)
            g_unmap_tests++;
        refuse(name, unmap);
        if (g_anomaly) {
            // Query only: the page may already belong to someone else.
            MemoryInfo mi = {};
            u32 page = 0;
            const Result rc = svcQueryMemory(&mi, &page, va);
            say("  now at 0x%lx: 0x%08x type %02x perm %x attr %x\n", va, rc, mi.type & 0xff, mi.perm, mi.attr);
        }
        must("0x82 release", [=] { return unpin(CUR_PROCESS_HANDLE, va, Page); });
    }
    must("0x80 clear", [=] { return attr(va, Page, false); });
}

/// Runs an operation that keeps the page itself, so acceptance is not a fault.
/// It is undone, and the pin must still lead to the same physical page.
template <class F, class U> void changePinned(const char* name, u64 va, F&& change, U&& undo) {
    say(" %s\n", name);
    if (!need("control: no attribute, no pin", change))
        return;
    must("undo", undo);
    if (!need("0x80 set", [=] { return attr(va, Page, true); }))
        return;
    if (R_SUCCEEDED(note("with 0x80 set, not pinned", change)) && !g_stop)
        must("undo", undo);
    u64 pa = 0;
    if (need("0x81 pin", [&] {
            const Extent e = pin(CUR_PROCESS_HANDLE, va, Page);
            pa = e.pa;
            return e.rc;
        })) {
        if (R_SUCCEEDED(note("while pinned", change)) && !g_stop)
            must("undo", undo);
        u64 again = 0;
        must("0x81 again", [&] {
            const Extent e = pin(CUR_PROCESS_HANDLE, va, Page);
            again = e.pa;
            return e.rc;
        });
        if (!g_stop && again != pa) {
            say("  PA was 0x%lx, now 0x%lx *** ANOMALY ***\n", pa, again);
            g_anomaly = g_stop = true;
        }
        must("0x82 second pin", [=] { return unpin(CUR_PROCESS_HANDLE, va, Page); });
        must("0x82 first pin", [=] { return unpin(CUR_PROCESS_HANDLE, va, Page); });
    }
    must("0x80 clear", [=] { return attr(va, Page, false); });
}

/// Free space for shared or transfer memory: the kernel refuses to map those
/// inside the heap and alias regions, which lie within the ASLR region.
u64 freeMappingRange(u64 want) {
    const u64 end = info(InfoType_AslrRegionAddress) + info(InfoType_AslrRegionSize);
    const u64 avoid[][2] = {
        {info(InfoType_HeapRegionAddress), info(InfoType_HeapRegionSize)},
        {info(InfoType_AliasRegionAddress), info(InfoType_AliasRegionSize)},
    };
    for (u64 cur = info(InfoType_AslrRegionAddress); cur < end;) {
        const u64 va = freeRange(cur, end - cur, want, want);
        if (!va)
            return 0;
        cur = va;
        for (const auto& r : avoid)
            if (cur < r[0] + r[1] && r[0] < cur + want)
                cur = r[0] + r[1];
        if (cur == va)
            return va;
    }
    return 0;
}

void remapTests(u64 heap) {
    const auto at = [heap](u32 group) { return heap + group * 0x10000ULL; };
    const u64 stack = freeRange(info(InfoType_StackRegionAddress), info(InfoType_StackRegionSize), Block, Block);
    const u64 aslr = freeMappingRange(0x200000);
    say("alias range 0x%lx, mapping range 0x%lx\n", stack, aslr);
    if (!stack || !aslr) {
        say("no free address range\n");
        g_stop = true;
        return;
    }
    for (u64 off = 0; off < 0x100000; off += Page)
        *reinterpret_cast<volatile u32*>(heap + off) = 0x4b480000u + static_cast<u32>(off >> 12);

    u64 a = at(0);
    say("[1] remove a pinned alias (SVC 0x04/0x05)\n");
    const auto mapAlias = [=](u64 src) { return svcMapMemory(ptr(stack), ptr(src), Page); };
    const auto unmapAlias = [=](u64 src) { return svcUnmapMemory(ptr(stack), ptr(src), Page); };
    if (need("control: map", [=] { return mapAlias(a); })) {
        must("control: unmap", [=] { return unmapAlias(a); });
        must("map", [=] { return mapAlias(a); });
        removePinned("unmap while pinned", stack, a, [=] { return unmapAlias(a); });
        must("unmap", [=] { return unmapAlias(a); });
    }

    a = at(1);
    say("[2] remove a pinned transfer memory mapping (SVC 0x51/0x52)\n");
    Handle mem = INVALID_HANDLE;
    // Perm_None: in Atmosphere's kernel only this kind may be mapped for a device.
    if (need("0x15 create", [&] { return svcCreateTransferMemory(&mem, ptr(a), Page, Perm_None); })) {
        const auto map = [=] { return svcMapTransferMemory(mem, ptr(aslr), Page, Perm_None); };
        const auto unmap = [=] { return svcUnmapTransferMemory(mem, ptr(aslr), Page); };
        if (need("control: map", map)) {
            must("control: unmap", unmap);
            must("map", map);
            removePinned("unmap while pinned", aslr, a, unmap);
            must("unmap", unmap);
        }
        must("close", [=] { return svcCloseHandle(mem); });
    }

    say("[3] remove a pinned shared memory mapping (SVC 0x13/0x14)\n");
    mem = INVALID_HANDLE;
    if (need("0x50 create", [&] { return svcCreateSharedMemory(&mem, Page, Perm_Rw, Perm_Rw); })) {
        const auto map = [=] { return svcMapSharedMemory(mem, ptr(aslr), Page, Perm_Rw); };
        const auto unmap = [=] { return svcUnmapSharedMemory(mem, ptr(aslr), Page); };
        if (need("control: map", map)) {
            must("control: unmap", unmap);
            must("map", map);
            removePinned("unmap while pinned", aslr, 0, unmap);
            must("unmap", unmap);
        }
        must("close", [=] { return svcCloseHandle(mem); });
    }

    say("[4] change a pinned heap page (acceptance is only recorded)\n");
    changePinned("read-only (SVC 0x02)", at(2),
        [=] { return svcSetMemoryPermission(ptr(at(2)), Page, Perm_R); },
        [=] { return svcSetMemoryPermission(ptr(at(2)), Page, Perm_Rw); });
    changePinned("uncached (SVC 0x03)", at(3),
        [=] { return svcSetMemoryAttribute(ptr(at(3)), Page, 8, 8); },
        [=] { return svcSetMemoryAttribute(ptr(at(3)), Page, 8, 0); });
    changePinned("alias it (SVC 0x04)", at(4), [=] { return mapAlias(at(4)); }, [=] { return unmapAlias(at(4)); });
    static Handle made;
    changePinned("make transfer memory of it (SVC 0x15)", at(5),
        [=] { return svcCreateTransferMemory(&made, ptr(at(5)), Page, Perm_None); },
        [] { return svcCloseHandle(made); });

    say("pinned mappings whose removal was tried: %u of %u\n", g_unmap_tests, UnmapTests);
    if (g_unmap_tests == 0)
        g_stop = true; // nothing was shown
}

//-----------------------------------------------------------------------------
// nvkernel, "map": does this process share a 64 KiB physical block?
//-----------------------------------------------------------------------------
// Registering one page with the GPU opens its whole 64 KiB block to FECS
// (GPU-GRANULE, 2026-12-28). That matters only if a block can hold pages of
// two owners. This reads no memory of others and uses no GPU.

struct OwnPage { u64 pa, va; };
OwnPage g_own[2048];
u32 g_own_count;

struct Lookup { u32 set, pin, unpin, clear; u64 pa; };

/// Set 0x20, pin, unpin, clear for one page. The page may be the current stack
/// or .bss, so nothing touches memory until the attribute is cleared again.
__attribute__((noinline)) Lookup lookUp(u64 page) {
    register u64 va asm("x19") = page;
    register u64 set asm("x20") = 0;
    register u64 pinned asm("x21") = ~0ULL;
    register u64 unpinned asm("x22") = 0;
    register u64 cleared asm("x23") = 0;
    register u64 pa asm("x24") = 0;
    register u64 pa_va asm("x25") = 0;
    asm volatile(
        "mov x0, x19\n mov x1, #0x1000\n mov w2, #0x20\n mov w3, #0x20\n svc #0x80\n"
        "mov w20, w0\n cbnz w0, 2f\n"
        "mov w1, #0x8001\n movk w1, #0xffff, lsl #16\n mov x2, x19\n mov x3, #0x1000\n svc #0x81\n"
        "mov w21, w0\n mov x24, x1\n mov x25, x2\n cbnz w0, 1f\n"
        "mov w0, #0x8001\n movk w0, #0xffff, lsl #16\n mov x1, x19\n mov x2, #0x1000\n svc #0x82\n"
        "mov w22, w0\n"
        "1: mov x0, x19\n mov x1, #0x1000\n mov w2, #0x20\n mov w3, #0\n svc #0x80\n"
        "mov w23, w0\n"
        "2:\n"
        : "+r"(va), "+r"(set), "+r"(pinned), "+r"(unpinned), "+r"(cleared), "+r"(pa), "+r"(pa_va)
        :: "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
           "x13", "x14", "x15", "x16", "x17", "x18", "cc", "memory");
    return {static_cast<u32>(set), static_cast<u32>(pinned), static_cast<u32>(unpinned),
            static_cast<u32>(cleared), pa + (page - pa_va)};
}

/// Looks up every page of one region. False: a release failed, so stop.
bool lookUpRegion(const MemoryInfo& mi) {
    u32 done = 0, failed = 0;
    Lookup bad = {};
    for (u64 va = mi.addr; va < mi.addr + mi.size && g_own_count < std::size(g_own); va += Page) {
        const Lookup l = lookUp(va);
        if (l.set == 0 && (l.unpin != 0 || l.clear != 0)) {
            say("  va 0x%lx: release failed, 0x82=0x%08x 0x80 clear=0x%08x\n", va, l.unpin, l.clear);
            g_anomaly = g_stop = true;
            return false;
        }
        if (l.set == 0 && l.pin == 0) {
            g_own[g_own_count++] = {l.pa & ~(Page - 1), va};
            done++;
        } else if (failed++ == 0) {
            bad = l;
        }
    }
    say("  type %02x perm %x va 0x%010lx size 0x%06lx: %u of %lu pages found", mi.type & 0xff,
        mi.perm, mi.addr, mi.size, done, mi.size / Page);
    if (failed)
        say(" (first refusal: 0x80=0x%08x 0x81=0x%08x)", bad.set, bad.pin);
    say("\n");
    return true;
}

/// True when this process has memory at va that was not looked up (its code).
bool ownButNotFound(u64 va) {
    for (u32 i = 0; i < g_own_count; i++)
        if (g_own[i].va == (va & ~(Page - 1)))
            return false;
    MemoryInfo mi = {};
    u32 page = 0;
    return R_SUCCEEDED(svcQueryMemory(&mi, &page, va)) && (mi.type & 0xff) != MemType_Unmapped &&
           (mi.type & 0xff) != MemType_Reserved;
}

void mapOwnPages() {
    void* heap = nullptr;
    // Control: heap comes in 2 MiB units, so its blocks should be all ours.
    say("heap 2 MiB: 0x%08x\n[1] own regions\n", svcSetHeapSize(&heap, 0x200000));
    if (!save())
        return;
    for (u64 addr = 0;;) {
        MemoryInfo mi = {};
        u32 page = 0;
        if (R_FAILED(svcQueryMemory(&mi, &page, addr)))
            break;
        const u32 type = mi.type & 0xff;
        // Not executable pages: this code runs from them.
        if ((type == MemType_CodeStatic || type == MemType_CodeMutable || type == MemType_Heap ||
             type == MemType_MappedMemory) && (mi.perm & Perm_R) && !(mi.perm & Perm_X) &&
            mi.attr == 0 && (!lookUpRegion(mi) || !save()))
            return;
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            break;
        addr = next;
    }
    if (g_own_count == 0 || g_own_count == std::size(g_own)) {
        say(g_own_count ? "too many pages for the table\n" : "no page could be looked up\n");
        g_stop = true;
        return;
    }

    std::sort(g_own, g_own + g_own_count, [](const OwnPage& a, const OwnPage& b) { return a.pa < b.pa; });
    say("[2] 64 KiB blocks we own only partly (O ours, c probably our code, . not ours)\n");
    u32 full = 0, code = 0, shared = 0, others = 0;
    for (u32 i = 0; i < g_own_count;) {
        const u64 block = g_own[i].pa & ~(Block - 1);
        char map[17] = "................";
        const u32 first = i;
        for (; i < g_own_count && (g_own[i].pa & ~(Block - 1)) == block; i++)
            map[(g_own[i].pa - block) / Page] = 'O';
        u32 foreign = 0, unsure = 0;
        for (u32 p = 0; p < 16; p++) {
            if (map[p] == 'O')
                continue;
            // Our code is in one run with our data when the block was given to
            // us whole. Then the missing page is where that run continues.
            bool ours = false;
            for (u32 k = first; k < i && !ours; k++)
                ours = ownButNotFound(g_own[k].va + (block + p * Page) - g_own[k].pa);
            if (ours) {
                map[p] = 'c';
                unsure++;
            } else {
                foreign++;
            }
        }
        if (foreign) {
            shared++;
            others += foreign;
        } else {
            unsure ? code++ : full++;
        }
        if ((foreign || unsure) && shared + code <= 40)
            say("  pa 0x%010lx %s first va 0x%010lx\n", block, map, g_own[first].va);
    }
    say("[3] pages %u, blocks: %u all ours, %u with our code, %u PARTLY OWNED (%u pages not ours)\n",
        g_own_count, full, code, shared, others);
    say(shared ? "MAP VERDICT: PARTLY OWNED blocks exist; the other pages are free or someone else's\n"
        : code ? "MAP VERDICT: UNDECIDED, the only gaps are probably our own code\n"
               : "MAP VERDICT: ALL OURS, no partly owned block in this run\n");
}

//-----------------------------------------------------------------------------
// gsv1: 0x87/0x88
//-----------------------------------------------------------------------------

alignas(0x4000) u8 g_page[0x4000];

void secureTests() {
    const u64 page = reinterpret_cast<u64>(g_page);
    const u64 base = info(InfoType_AslrRegionAddress), size = info(InfoType_AslrRegionSize);
    g_page[0] = 1;
    say("[1] 0x88 on memory that 0x87 did not make\n");
    refuse("0x88 normal page", [=] { return unmapSecure(page, 0x4000); });
    refuse("0x88 wrapping size", [=] { return unmapSecure(page, 0 - 0x4000ULL); });
    refuse("0x87 over a normal page", [=] { return mapSecure(page, 0x4000); });
    const u64 empty = freeRange(base, size, 0x200000, 0x400000);
    if (empty)
        refuse("0x88 unmapped range", [=] { return unmapSecure(empty, 0x4000); });

    say("[2] mismatched release of a real 0x87 mapping\n");
    if (!empty) {
        say("  no free address range, skipped\n");
        return;
    }
    // tag 55f0: 0x87 on free space gave 0x10801 (LimitReached) for every size.
    // gsv1's own wrapper (gsv1 0xc9570) retries only on 0xd401 and aborts on
    // anything else, so stock gsv1 never expects a limit here. gsv1's policy
    // has no 0x30/0x31 (resource limit reads), so the quota is read with
    // svcGetInfo: 6/7 = physical memory total/used, 20/21 = system resource.
    const auto quota = [](const char* when) {
        say("  quota %s: memory used 0x%lx of 0x%lx (free 0x%lx), system resource used 0x%lx of 0x%lx\n",
            when, info(InfoType_UsedMemorySize), info(InfoType_TotalMemorySize),
            info(InfoType_TotalMemorySize) - info(InfoType_UsedMemorySize),
            info(InfoType_SystemResourceSizeUsed), info(InfoType_SystemResourceSizeTotal));
    };
    quota("before 0x87");
    bool quota_after = false;
    // 0x1000 is the smallest size gsv1 maps (gsv1 0xc9300).
    for (const u64 want : {0x1000ULL, 0x4000ULL, 0x10000ULL, 0x200000ULL}) {
        char name[48];
        std::snprintf(name, sizeof(name), "0x87 map 0x%lx", want);
        const Result mrc = note(name, [=] { return mapSecure(empty, want); });
        if (R_FAILED(mrc) && !quota_after && !g_stop) {
            quota("after the refused 0x87");
            quota_after = true;
        }
        if (R_FAILED(mrc) || g_stop)
            continue;
        quota("while mapped");
        refuse("0x88 larger than mapped", [=] { return unmapSecure(empty, want * 2); });
        refuse("0x85 (wrong release call)", [=] { return unmapRemote(CUR_PROCESS_HANDLE, empty, want); });
        // A partial release may be allowed, so it is only recorded.
        const Result part = note("0x88 first page only", [=] { return unmapSecure(empty, Page); });
        if (R_SUCCEEDED(part)) {
            refuse("0x88 first page again", [=] { return unmapSecure(empty, Page); });
            note("0x88 the rest", [=] { return unmapSecure(empty + Page, want - Page); });
        } else {
            note("0x88 correct release", [=] { return unmapSecure(empty, want); });
        }
        refuse("0x88 once more", [=] { return unmapSecure(empty, want); });
        return;
    }
    if (!g_stop)
        say("  0x87 never succeeded, so its release could not be tested\n");
}

//-----------------------------------------------------------------------------
// chat: 0x90/0x91
//-----------------------------------------------------------------------------

void sayMemory(const char* when, u64 va) {
    MemoryInfo mi = {};
    u32 page = 0;
    const Result rc = svcQueryMemory(&mi, &page, va);
    say("  %s: 0x%08x type %02x perm %x attr %x, range 0x%lx+0x%lx\n", when, rc, mi.type & 0xff,
        mi.perm, mi.attr, mi.addr, mi.size);
}

/// New pages should hold one fill value. Only counts are logged, no contents.
void sayFill(u64 va, u64 size, u32 marker) {
    const auto* words = reinterpret_cast<const volatile u32*>(va);
    const u32 first = words[0];
    u32 other = 0, ours = 0;
    for (u64 i = 0; i < size / 4; i++) {
        const u32 word = words[i];
        other += word != first;
        ours += word == marker;
    }
    say("  new pages: %u of %lu words differ from the first (%s), %u hold our old marker%s\n", other,
        size / 4, first ? "not zero" : "zero", ours, other || ours ? " *** NOT CLEARED ***" : "");
    if (other || ours)
        g_anomaly = true; // the release tests are still valid, so go on
}

void insecureTests(u64 heap) {
    constexpr u32 Marker = 0x4b484c91;
    const u64 va = freeMappingRange(0x200000);
    const u64 alias = freeRange(info(InfoType_StackRegionAddress), info(InfoType_StackRegionSize), Block, Block);
    if (!va || !alias) {
        say("no free address range\n");
        g_stop = true;
        return;
    }
    say("[1] kernel information (35: secure pool; 34 needs a transfer memory handle)\n");
    say("  memory used 0x%lx of 0x%lx\n", info(InfoType_UsedMemorySize), info(InfoType_TotalMemorySize));
    // Region and quota ids beyond stock libnx's table (Switch 2 kernel). The
    // rc for each shows which the kernel honours under chat's policy.
    for (const u32 id : {2u, 3u, 4u, 5u, 12u, 13u, 16u, 17u, 20u, 21u, 29u, 30u, 31u, 32u, 37u, 38u}) {
        char name[48];
        std::snprintf(name, sizeof(name), "svcGetInfo %u, self handle", id);
        note(name, [=] {
            u64 value = 0;
            const Result rc = svcGetInfo(&value, id, CUR_PROCESS_HANDLE, 0);
            say("(0x%lx) ", value);
            return rc;
        });
    }
    for (const u32 id : {34u, 35u})
        for (const Handle process : {static_cast<Handle>(CUR_PROCESS_HANDLE), static_cast<Handle>(INVALID_HANDLE)}) {
            char name[48];
            std::snprintf(name, sizeof(name), "svcGetInfo %u, handle 0x%x", id, process);
            note(name, [=] {
                u64 value = 0;
                const Result rc = svcGetInfo(&value, id, process, 0);
                say("(0x%lx) ", value);
                return rc;
            });
        }

    say("[2] 0x91 on memory that 0x90 did not make\n");
    refuse("0x91 unmapped range", [=] { return unmapInsecure(va, Page); });
    refuse("0x91 heap page", [=] { return unmapInsecure(heap, Page); });
    refuse("0x91 size 0", [=] { return unmapInsecure(va, 0); });
    refuse("0x91 unaligned address", [=] { return unmapInsecure(va + 1, Page); });
    refuse("0x91 wrapping size", [=] { return unmapInsecure(va, 0 - Page); });
    refuse("0x90 over a heap page", [=] { return mapInsecure(heap, Page); });
    refuse("0x90 wrapping size", [=] { return mapInsecure(va, 0 - Page); });

    say("[3] a real 0x90 mapping at 0x%lx\n", va);
    constexpr u64 Size = 0x4000;
    if (R_FAILED(note("0x90 map 0x4000", [=] { return mapInsecure(va, Size); })) || g_stop) {
        // nvservices got 0xd001 (out of memory) here, so look for a smaller fit.
        if (R_SUCCEEDED(note("0x90 map 0x1000", [=] { return mapInsecure(va, Page); })))
            must("0x91 release", [=] { return unmapInsecure(va, Page); });
        if (!g_stop)
            say("  no 0x4000 mapping, so its release could not be tested\n");
        return;
    }
    sayMemory("mapped", va);
    say("  memory used 0x%lx of 0x%lx\n", info(InfoType_UsedMemorySize), info(InfoType_TotalMemorySize));
    sayFill(va, Size, Marker);
    for (u64 off = 0; off < Size; off += 4)
        *reinterpret_cast<volatile u32*>(va + off) = Marker;
    refuse("0x90 over itself", [=] { return mapInsecure(va, Size); });
    refuse("0x91 larger than mapped", [=] { return unmapInsecure(va, 2 * Size); });
    refuse("0x91 starting before it", [=] { return unmapInsecure(va - Page, 2 * Page); });

    // If 0x91 worked here, the second user would keep a page that was freed.
    if (need("alias page 0 (SVC 0x04)", [=] { return svcMapMemory(ptr(alias), ptr(va), Page); })) {
        refuse("0x91 page 0 while aliased", [=] { return unmapInsecure(va, Page); });
        refuse("0x91 everything while aliased", [=] { return unmapInsecure(va, Size); });
        refuse("0x91 the alias itself", [=] { return unmapInsecure(alias, Page); });
        must("undo alias", [=] { return svcUnmapMemory(ptr(alias), ptr(va), Page); });
    }
    Handle mem = INVALID_HANDLE;
    if (need("transfer memory of page 0 (SVC 0x15)", [&] {
            return svcCreateTransferMemory(&mem, ptr(va), Page, Perm_None);
        })) {
        refuse("0x91 page 0 while shared", [=] { return unmapInsecure(va, Page); });
        refuse("0x91 everything while shared", [=] { return unmapInsecure(va, Size); });
        must("close transfer memory", [=] { return svcCloseHandle(mem); });
    }

    say("[4] release\n");
    // A partial release may be allowed, so it is only recorded.
    if (R_SUCCEEDED(note("0x91 page 1 only", [=] { return unmapInsecure(va + Page, Page); }))) {
        refuse("0x91 page 1 again", [=] { return unmapInsecure(va + Page, Page); });
        refuse("0x91 whole range with a hole", [=] { return unmapInsecure(va, Size); });
        must("0x91 page 0", [=] { return unmapInsecure(va, Page); });
        must("0x91 pages 2-3", [=] { return unmapInsecure(va + 2 * Page, 2 * Page); });
    } else {
        must("0x91 whole range", [=] { return unmapInsecure(va, Size); });
    }
    refuse("0x91 once more", [=] { return unmapInsecure(va, Size); });
    if (g_stop)
        return;
    sayMemory("released", va);
    say("  memory used 0x%lx of 0x%lx\n", info(InfoType_UsedMemorySize), info(InfoType_TotalMemorySize));
    {
        // The plan's gate: the released range must be gone for good.
        MemoryInfo mi = {};
        u32 page = 0;
        const Result rc = svcQueryMemory(&mi, &page, va);
        if (R_SUCCEEDED(rc) && (mi.type & 0xff) != MemType_Unmapped) {
            say("  released range is type %02x, not unmapped *** ANOMALY ***\n", mi.type & 0xff);
            g_anomaly = true; // recorded; nothing further to undo
        }
    }

    say("[5] map again: is our old data gone?\n");
    if (need("0x90 map 0x4000", [=] { return mapInsecure(va, Size); })) {
        sayFill(va, Size, Marker);
        must("0x91 release", [=] { return unmapInsecure(va, Size); });
    }
}

//-----------------------------------------------------------------------------
// vi2: fuse page
//-----------------------------------------------------------------------------

/// Offsets that stock modules read: vi2 0x068 and 0x6b0, usb.gen2 0x1f0 and
/// 0x350. They need no clock change.
constexpr u16 FuseKnown[] = {0x068, 0x1f0, 0x350, 0x6b0};

/// T23x speedo and IDDQ words (switchbrew.org/wiki/Switch_2:_Fuses, from the
/// Tegra234 fskp). That page gives no address for CpuSpeedo1/2 and SocSpeedo1/2.
/// Only 0x114 was read before; Linux blocks the others on Tegra234, so they may
/// crash.
constexpr struct { u16 offset; const char* name; } FuseSpeedo[] = {
    {0x114, "CpuSpeedo0"}, {0x134, "SocSpeedo0"}, {0x140, "SocIddq"}, {0x478, "CpuIddq"},
};

/// Without 0x288 (OptGpcDisable on Tegra234; the console crashed there twice)
/// and 0x28c. The rest of the page outside Linux's tegra234_fuse_keepouts (drivers/soc/
/// tegra/fuse/fuse-tegra30.c, whose offsets start at 0x100). Reading 0x020
/// crashed the console. Tegra239 may differ from Tegra234, so a word can still
/// crash: each is saved before it is read, and the launcher passes the ones
/// that crashed earlier.
/// Untested ranges run first (so a crash hits new offsets immediately instead of
/// re-reading 135+ already-captured words first), followed by the known-safe
/// ranges so a completed run still produces one full dump.
/// Words that already crashed (0x4d8, 0x5a4, 0x9bc) are excluded; 0x5a0 is
/// retried because earlier builds skipped it via the old 16-byte group mask.
constexpr struct { u16 begin, end; } FuseUnreadRanges[] = {
    {0x5a0, 0x5a4}, {0x9c0, 0x9d0}, {0x8e8, 0x920}, {0x9d8, 0xbcc},
    {0x5b0, 0x5bc}, {0x5f0, 0x5f8}, {0x4e0, 0x500},
};
constexpr struct { u16 begin, end; } FuseSafeRanges[] = {
    {0x920, 0x9a8}, {0xbd4, 0xbd8}, {0x64c, 0x67c}, {0x520, 0x544}, {0x100, 0x11c},
    {0x164, 0x184}, {0x1a0, 0x1a4}, {0x1c8, 0x22c}, {0x264, 0x26c}, {0x284, 0x288},
    {0x298, 0x2a0}, {0x304, 0x31c}, {0x3f0, 0x410}, {0x590, 0x5a0}, {0x9a8, 0x9bc},
};

/// `make FUSE_ONLY=0x1c0` builds a donor that reads just that word (the
/// launcher's skip list still applies). 0 = the full dump above.
#ifdef FUSE_ONLY
constexpr u32 FuseOnly = FUSE_ONLY;
static_assert(FuseOnly % 4 == 0 && FuseOnly < Page, "FUSE_ONLY must be a word offset in the fuse page");
#else
constexpr u32 FuseOnly = 0;
#endif

char g_args[256];

/// The launcher's list: hex offsets after the tag. Each word is checkpointed
/// before reading, so skip only the exact crashing 4-byte offset (tag 5152
/// proved 0x9b0/0x9b4/0x9b8 read cleanly in the same 16-byte group as 0x9bc).
bool skipped(u32 off) {
    const char* p = std::strchr(g_args, ' ');
    while (p) {
        char* end = nullptr;
        const unsigned long bad = std::strtoul(p, &end, 16);
        if (end == p)
            break;
        if (bad == off)
            return true;
        p = end;
    }
    return false;
}

bool readFuse(const volatile u32* fuse, u32 off) {
    if (skipped(off)) {
        say("%03x: skipped\n", off);
        return true;
    }
    say("%03x: ", off);
    if (!save())
        return false;
    say("%08x\n", fuse[off / 4]);
    return true;
}

void dumpFuses() {
    // " p2" in the args selects the second fuse-page mapping in vi2's KAC
    // (FUSE + 0x18000, PA 0x03828000; stock vi2 reads +0x000/+0x004 there).
    // Page 2 is unknown territory, so its whole mapped page is swept word by
    // word instead of the page-1 range list. The suffix must stay the LAST
    // args token: skipped() stops parsing at the first non-hex token.
    const bool page2 = std::strstr(g_args, " p2") != nullptr;
    const u64 FusePa = page2 ? 0x03828000ull : 0x03810000ull;
    u64 va = 0, size = 0;
    const Result rc = svcQueryMemoryMapping(&va, &size, FusePa, Page);
    say("fuse page 0x%lx: 0x%08x va=0x%lx size=0x%lx\n", FusePa, rc, va, size);
    if (R_FAILED(rc) || va == 0 || size < Page) {
        g_stop = true;
        return;
    }
    const char* list = std::strchr(g_args, ' ');
    say("skip list:%s\n", list ? list : " none");
    const auto* fuse = reinterpret_cast<const volatile u32*>(va);
    if (FuseOnly) {
        say("-- one word only\n");
        readFuse(fuse, FuseOnly);
        return;
    }
    if (page2) {
        // First 2 KiB (512 words, <= ~7.4 KiB report) fits safely inside both
        // g_report (12 KiB) and SrepoTextRelay capacity (~13.2 KiB); sweeping
        // all 1,024 words at 14 B/line (~14.5 KiB) would overflow g_report.
        if (std::strstr(g_args, " p2s")) {
            // Sample mode: one word per 16-byte row, mapping the page's
            // readable/blocked layout at a quarter of the crash cost. Row 0
            // (0x000..0x01f) was read in the first sweep; sampling starts at
            // row 3.
            say("-- page 2 row sample (1 word per 16-byte row, 0x030..0x7f0)\n");
            for (u32 off = 0x30; off < 0x800; off += 0x10)
                if (!readFuse(fuse, off))
                    return;
            return;
        }
        say("-- page 2 sweep (0x000..0x7fc)\n");
        for (u32 off = 0; off < 0x800; off += 4)
            if (!readFuse(fuse, off))
                return;
        return;
    }
    say("-- unread ranges first\n");
    for (const auto& range : FuseUnreadRanges)
        for (u32 off = range.begin; off < range.end; off += 4)
            if (!readFuse(fuse, off))
                return;
    say("-- known safe words\n");
    for (const u32 off : FuseKnown)
        if (!readFuse(fuse, off))
            return;
    for (const auto& word : FuseSpeedo) {
        say("-- %s\n", word.name);
        if (!readFuse(fuse, word.offset))
            return;
    }
    for (const auto& range : FuseSafeRanges)
        for (u32 off = range.begin; off < range.end; off += 4)
            if (!readFuse(fuse, off))
                return;
}

u32 findTag() {
    // Built at run time, so that this code does not match itself.
    char needle[] = {'K', 'H', 'L', '0', ' ', 0};
    needle[3]++;
    const size_t length = sizeof(needle) - 1;
    for (u64 addr = 0;;) {
        MemoryInfo mi = {};
        u32 page = 0;
        if (R_FAILED(svcQueryMemory(&mi, &page, addr)))
            return 0;
        const u32 type = mi.type & 0xff;
        if ((type == MemType_CodeStatic || type == MemType_CodeMutable || type == MemType_Heap ||
             type == MemType_MappedMemory || type == MemType_TransferMem) &&
            (mi.perm & Perm_R) && !(mi.perm & Perm_X) && mi.size <= 0x40000) {
            const char* p = reinterpret_cast<const char*>(mi.addr);
            for (u64 off = 0; off + 24 <= mi.size; off++) {
                unsigned int tag = 0;
                char text[12] = {};
                if (std::memcmp(p + off, needle, length) != 0)
                    continue;
                std::memcpy(text, p + off + length, sizeof(text) - 1);
                if (std::sscanf(text, "%x", &tag) == 1 && tag) {
                    const u64 left = mi.size - off - length;
                    std::memcpy(g_args, p + off + length,
                                left < sizeof(g_args) - 1 ? left : sizeof(g_args) - 1);
                    return tag;
                }
            }
        }
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            return 0;
        addr = next;
    }
}

} // namespace

extern "C" {
alignas(0x1000) static char g_static_heap[0x10000];
extern char* fake_heap_start;
extern char* fake_heap_end;
u32 __nx_applet_type = AppletType_None;
void __libnx_initheap(void) {
    fake_heap_start = g_static_heap;
    fake_heap_end = g_static_heap + sizeof(g_static_heap);
}
void __appInit(void) {}
void __appExit(void) {}
}

int main() {
    if (R_FAILED(smInitialize()))
        return 1;
    const u32 tag = findTag();
    // Without the relay nothing would be saved before a crash: do not start.
    if (!tag || !g_relay.open(tag) || !g_relay.control()) {
        g_relay.close();
        smExit();
        return 1;
    }

    u64 pid = 0;
    svcGetProcessId(&pid, CUR_PROCESS_HANDLE);
    const u64 program = info(InfoType_ProgramId);
    say("=== svc-lifetime pid=%lu program=%016lx tag=%04x ===\n", pid, program, tag & 0xffff);

    const bool map = program == NvkernelId && std::strstr(g_args, " map");
    const bool remap = program == NvkernelId && std::strstr(g_args, " remap");
    if (map) {
        mapOwnPages();
    } else if (program == NvkernelId || program == ChatId) {
        void* heap = nullptr;
        const Result rc = svcSetHeapSize(&heap, 0x200000);
        say("heap 2 MiB: 0x%08x\n", rc);
        if (R_SUCCEEDED(rc)) {
            const u64 base = reinterpret_cast<u64>(heap);
            if (program == ChatId) {
                insecureTests(base);
            } else if (remap) {
                remapTests(base);
            } else {
                pinTests(base);
                if (!g_stop) remoteTests(base);
                if (!g_stop) leftoverPinTests(base);
            }
        } else {
            g_stop = true;
        }
    } else if (program == Gsv1Id) {
        secureTests();
    } else if (program == Vi2Id) {
        dumpFuses();
    } else {
        say("unknown program ID, nothing run\n");
        g_stop = true;
    }

    say("RESULT: %s\n", g_anomaly ? "ANOMALY - see the line marked ***; reboot before anything else"
                        : g_stop  ? "STOPPED EARLY"
                        : map ? "page map finished"
                        : program == Vi2Id ? "all allowed fuse words read"
                                  : "every bad call that ran was refused");
    g_relay.control()->post_fecs_state = g_anomaly ? SvcLifetimeVerdict_Anomaly
        : g_stop ? SvcLifetimeVerdict_Unknown : SvcLifetimeVerdict_Clean;
    save();
    g_relay.finishDone();
    g_relay.close();
    smExit();
    return 0;
}
