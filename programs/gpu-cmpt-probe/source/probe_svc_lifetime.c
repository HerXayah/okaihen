// SPDX-License-Identifier: MIT
// SVC-PIN / PIN-REMAP / SVC-CHAT / SVC-SECURE / PAGE-MAP / FUSE-DUMP: runs svc-lifetime.nso as nvkernel, gsv1, chat or vi2. Before each
// risky step the donor waits until this side has written the report to SD, so
// the log still names the call after a console crash.
#include "probe_common.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kaihen.h>
#include <switch/arm/counter.h>
#include "../../../common/svc_lifetime_protocol.h"

// Writes the donor's report and makes sure that it is on the card.
static bool save_report(SrepoPool* pool, u32 tag, const char* path, FILE* log) {
    size_t got = 0;
    if (R_FAILED(write_text_report_from_pool(pool, tag, path, &got, log)) || got == 0)
        return false;
    FILE* f = fopen(path, "ab");
    if (!f)
        return false;
    const bool ok = fsync(fileno(f)) == 0;
    return fclose(f) == 0 && ok;
}

static Result launch(Service* hen, Service* sm_proxy, u64 program_id, u32 tag, const char* extra,
                     HenDonorLaunchStatus* st) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;
    char args[256];
    snprintf(args, sizeof(args), SVC_LIFETIME_ARG_PREFIX "%x%s", tag, extra);
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ args, strlen(args) + 1 }});
    serviceClose(&ldr);
    if (R_FAILED(rc))
        return rc;
    HenDonorLaunchRequest req = { .program_id = program_id };
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", PROBE_SVC_LIFETIME_NSO_PATH);
    rc = henLaunchDonorProgram(hen, &req);
    st->busy = true;
    for (u32 i = 0; R_SUCCEEDED(rc) && st->busy && i < 150; i++) {
        svcSleepThread(100000000ULL);
        rc = henGetDonorLaunchStatus(hen, st);
    }
    if (R_SUCCEEDED(rc) && st->busy)
        return KERNELRESULT(TimedOut);
    return R_SUCCEEDED(rc) ? st->result : rc;
}

static void run_donor(Service* hen, Service* sm_proxy, u64 program_id, const char* extra,
                      const char* path, const char* copy, FILE* log) {
    char line[256];
    struct stat file;
    if (stat("sdmc:" PROBE_SVC_LIFETIME_NSO_PATH, &file) != 0) {
        probe_log_line(log, "[svc-life] missing sdmc:" PROBE_SVC_LIFETIME_NSO_PATH);
        return;
    }

    const u32 tag = ((u32)armGetSystemTick() & 0xfffu) | 0x5000u;
    HenDonorLaunchStatus st = {};
    Result rc = launch(hen, sm_proxy, program_id, tag, extra, &st);
    snprintf(line, sizeof(line), "[svc-life] launch=0x%08x pid=%" PRIu64 " tag=%04x", rc,
             st.process_id, tag);
    probe_log_line(log, line);

    SrepoPool pool;
    NvKernelRelayControl* c = NULL;
    if (R_SUCCEEDED(rc) && R_SUCCEEDED(srepo_open_pool(sm_proxy, &pool, log))) {
        u64 last = armGetSystemTick();
        const char* end = "donor stopped answering; the log's last line is the call that ended it";
        u32 seen = 0, verdict = SvcLifetimeVerdict_Unknown;
        while (armTicksToNs(armGetSystemTick() - last) < 20000000000ULL) {
            if (!c && find_relay_control(&pool, tag, &c) == UINT32_MAX) {
                svcSleepThread(1000000ULL);
                continue;
            }
            if (!pool.writable) {
                end = "report memory is read-only; nothing was run";
                break;
            }
            __sync_synchronize();
            const u32 seq = c->seq;
            if (seq != seen) {
                __sync_synchronize();
                if (!save_report(&pool, tag, path, log) ||
                    (copy && !save_report(&pool, tag, copy, log))) {
                    end = "could not save the report to SD; donor left waiting, so it stops";
                    break;
                }
                verdict = c->post_fecs_state;
                seen = seq;
                last = armGetSystemTick();
                c->ack = seq;
                __sync_synchronize();
            }
            if (c->phase == NvKernelRelayPhase_Done) {
                end = verdict == SvcLifetimeVerdict_Clean ? "finished, no anomaly; see the log for results and skipped parts"
                    : verdict == SvcLifetimeVerdict_Anomaly ? "*** ANOMALY *** reboot before anything else"
                                                            : "stopped early";
                break;
            }
            if (c->phase == NvKernelRelayPhase_Error) {
                end = "donor gave up waiting for a save";
                break;
            }
            svcSleepThread(500000ULL);
        }
        srepo_close_pool(&pool);
        snprintf(line, sizeof(line), "[svc-life] VERDICT: %s (%u saved steps)", end, seen);
        probe_log_line(log, line);
        // The nvkernel run exits with a page still pinned.
        svcSleepThread(3000000000ULL);
        probe_log_line(log, "[svc-life] console still running 3 s after the donor finished");
    }
}

void probe_svc_lifetime(Service* hen, Service* sm_proxy, u64 program_id, const char* path,
                        FILE* log) {
    run_donor(hen, sm_proxy, program_id, "", path, NULL, log);
}

void probe_pin_remap(Service* hen, Service* sm_proxy, FILE* log) {
    run_donor(hen, sm_proxy, PID_NVKERNEL, " remap", PROBE_PIN_REMAP_LOG_PATH, NULL, log);
}

void probe_page_map(Service* hen, Service* sm_proxy, FILE* log) {
    run_donor(hen, sm_proxy, PID_NVKERNEL, " map", PROBE_PAGE_MAP_LOG_PATH, NULL, log);
}

// Offsets whose read crashed, as " 1a0 2c4". Up to 48 fit in the donor's 256-byte args.
#define FUSE_SKIP_PATH "sdmc:/kaihen/logs/fuse-skip.txt"
#define FUSE_SKIP_MAX_ITEMS 48u
#define FUSE_SKIP_MAX       (FUSE_SKIP_MAX_ITEMS * 4u)
// The launcher's own copy of the dump, in case the user moves the other one.
#define FUSE_LAST_PATH "sdmc:/kaihen/logs/fuse-last.txt"
// Second fuse-page mapping in vi2's KAC (FUSE + 0x18000); separate skip/last
// files so page-1 offsets never suppress page-2 reads.
#define FUSE2_SKIP_PATH  "sdmc:/kaihen/logs/fuse-skip2.txt"
#define FUSE2_LAST_PATH  "sdmc:/kaihen/logs/fuse-last2.txt"
// Row-sample variant of the page-2 sweep (1 word per 16-byte row); its own
// state files so sample skips never suppress full-sweep reads.
#define FUSE2S_SKIP_PATH "sdmc:/kaihen/logs/fuse-skip2s.txt"
#define FUSE2S_LAST_PATH "sdmc:/kaihen/logs/fuse-last2s.txt"

// The donor writes "1a0: " before each read and the value after it, so a dump
// that ends in "1a0: " names the read that crashed.
static bool crashed_offset(const char* path, u32* off, FILE* log) {
    char line[128], last[128] = "", msg[256];
    FILE* f = fopen(path, "rb");
    if (f) {
        while (fgets(line, sizeof(line), f))
            snprintf(last, sizeof(last), "%s", line);
        fclose(f);
    }
    last[strcspn(last, "\r\n")] = 0;
    snprintf(msg, sizeof(msg), "[fuse-dump] %s: %s\"%s\"", path, f ? "ends with " : "missing ", last);
    probe_log_line(log, msg);
    char* end = last;
    *off = (u32)strtoul(last, &end, 16);
    return end == last + 3 && end[0] == ':' && end[1 + strspn(end + 1, " ")] == 0;
}

static size_t parse_skip_list(const char* raw, u32* out, size_t cap) {
    size_t n = 0;
    const char* p = raw;
    while (p && *p && n < cap) {
        char* end = NULL;
        const unsigned long v = strtoul(p, &end, 16);
        if (end == p) {
            p++;
            continue;
        }
        const u32 off = (u32)(v & 0xfffu);
        bool dup = false;
        for (size_t i = 0; i < n; i++) {
            if (out[i] == off) {
                dup = true;
                break;
            }
        }
        if (!dup)
            out[n++] = off;
        p = end;
    }
    return n;
}

static void fuse_dump_run(Service* hen, Service* sm_proxy, FILE* log, const char* skip_path,
                          const char* last_path, const char* out_path, const char* suffix) {
    char raw[FUSE_SKIP_MAX + 64] = "";
    FILE* f = fopen(skip_path, "rb");
    if (f) {
        raw[fread(raw, 1, sizeof(raw) - 1, f)] = 0;
        fclose(f);
    }
    u32 skips[FUSE_SKIP_MAX_ITEMS];
    size_t n_skips = parse_skip_list(raw, skips, FUSE_SKIP_MAX_ITEMS);

    u32 off = 0;
    const bool crashed = crashed_offset(last_path, &off, log) ||
                         crashed_offset(out_path, &off, log);
    bool dirty = false;
    if (crashed) {
        const u32 bad = off & 0xfffu;
        bool present = false;
        for (size_t i = 0; i < n_skips; i++) {
            if (skips[i] == bad) {
                present = true;
                break;
            }
        }
        if (!present) {
            if (n_skips >= FUSE_SKIP_MAX_ITEMS) {
                probe_log_line(log, "[fuse-dump] 48 offsets crashed already; not trying more");
                return;
            }
            skips[n_skips++] = bad;
            dirty = true;
        }
    }

    char skip[FUSE_SKIP_MAX + 1] = "";
    size_t pos = 0;
    for (size_t i = 0; i < n_skips; i++)
        pos += (size_t)snprintf(skip + pos, sizeof(skip) - pos, " %03x", skips[i]);

    if (dirty || (raw[0] && strcmp(raw, skip) != 0)) {
        f = fopen(skip_path, "wb");
        const bool saved = f && fputs(skip, f) >= 0 && fflush(f) == 0 && fsync(fileno(f)) == 0;
        if ((f && fclose(f) != 0) || !saved) {
            probe_log_line(log, "[fuse-dump] could not save the skip list; nothing was run");
            return;
        }
    }
    char line[320];
    snprintf(line, sizeof(line), "[fuse-dump] skipping after earlier crashes:%s", skip[0] ? skip : " none");
    probe_log_line(log, line);
    // The suffix must be the donor args' LAST token: the donor's skip parser
    // stops at the first non-hex token (" p2" selects the second fuse page).
    char extra[FUSE_SKIP_MAX + 8] = "";
    snprintf(extra, sizeof(extra), "%s%s", skip, suffix);
    run_donor(hen, sm_proxy, PID_VI2, extra, out_path, last_path, log);
}

void probe_fuse_dump(Service* hen, Service* sm_proxy, FILE* log) {
    fuse_dump_run(hen, sm_proxy, log, FUSE_SKIP_PATH, FUSE_LAST_PATH, PROBE_FUSE_LOG_PATH, "");
}

void probe_fuse_dump2(Service* hen, Service* sm_proxy, FILE* log) {
    fuse_dump_run(hen, sm_proxy, log, FUSE2_SKIP_PATH, FUSE2_LAST_PATH, PROBE_FUSE2_LOG_PATH,
                  " p2");
}

void probe_fuse_dump2s(Service* hen, Service* sm_proxy, FILE* log) {
    fuse_dump_run(hen, sm_proxy, log, FUSE2S_SKIP_PATH, FUSE2S_LAST_PATH, PROBE_FUSE2S_LOG_PATH,
                  " p2 p2s");
}
