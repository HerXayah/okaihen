// SPDX-License-Identifier: GPL-2.0-only
// Mode 31: does the running GSP scheduler match the decrypted debug image, and
// can the CPU read GSP IMEM/DMEM through the falcon ports?
// The mailbox check only reads. Then one word of IMEM and DMEM; the only writes are the two port address registers, saved
// first and restored after. A report is published before each write, so a crash
// still shows how far it got. Port layout: nvgpu hw_falcon_ga10b.h.
//
// Mode 32: is the GSP scheduler running, and do its queue registers look the way
// the decrypted debug image uses them? Reads only.
//
// Mode 33: dump the 4 KiB of EMEM that holds both scheduler queues, to compare
// old messages with the debug image. Sends nothing. The only writes are the
// address register of EMEM port 3, and only if that port looks unused.
//
// Modes 34 and 35: ask the GSP scheduler to read an address with command 0x10.
// WRITES TO THE LIVE COMMAND QUEUE that nvservices also uses, and replaces the
// sync counters nvservices set with its own command 0x10. Mode 34 reads a marker
// in its own packet, then a GPU register the CPU can check. Mode 35 adds one
// known word of system memory. Stops at the first mismatch.
#include "fecs_common.hpp"

#include <cstddef>
#include <cstring>

void nvgpuAuditPublishSnapshot();

namespace nvgpu_audit {
namespace {

using namespace fecs;

constexpr u32 kGspMailbox0 = 0x110040u;
constexpr u32 kGspMailbox1 = 0x110044u;
constexpr u32 kGspHwcfg2 = 0x1100f4u;
constexpr u32 kGspHwcfg = 0x110108u;
constexpr u32 kGspImemc0 = 0x110180u;
constexpr u32 kGspImemd0 = 0x110184u;
constexpr u32 kGspDmemc0 = 0x1101c0u;
constexpr u32 kGspDmemd0 = 0x1101c4u;
constexpr u32 kGspRiscvCpuctl = 0x111388u;
// Scheduler queue registers (literal pool of the debug image at 0x105650..0x105708).
constexpr u32 kGspCmdPending = 0x110a00u;
constexpr u32 kGspCmdHead = 0x110c00u;
constexpr u32 kGspCmdTail = 0x110c04u;
constexpr u32 kGspMsgHead = 0x110c80u;
constexpr u32 kGspMsgTail = 0x110c84u;
// Command 0x10 stores the first value it read here (0x103dec).
constexpr u32 kGspCounterSnapshot = 0x110808u;
// EMEM ports (nvgpu hw_pgsp_ga10b.h): address/data pairs, 8 bytes apart.
constexpr u32 kGspEmemHwcfg = 0x110abcu;
constexpr u32 kGspEmemc0 = 0x110ac0u;
constexpr u32 kGspEmemd0 = 0x110ac4u;
constexpr u32 kEmemPortStride = 8u;
constexpr u32 kEmemPortCount = 4u;
constexpr u32 kEmemAutoIncRead = 1u << 25;
constexpr u32 kEmemAutoIncWrite = 1u << 24;

// PRI errors (0xbadfxxxx, 0xbad0xxxx), falcon secure-memory reads
// (0xdeadxxxx) and an unmapped bus all mean "no data".
bool isErrorCode(u32 value) {
    const u32 top = value >> 16;
    return top == 0xbadfu || top == 0xbad0u || top == 0xdeadu;
}

bool isBlocked(u32 value) {
    return isErrorCode(value) || value == 0xffffffffu;
}

bool gspRegistersReadable(const Port& port) {
    const u32 hwcfg2 = port.read(kGspHwcfg2, "GSP HWCFG2");
    const u32 hwcfg = port.read(kGspHwcfg, "GSP HWCFG (sizes)");
    const u32 cpuctl = port.read(kGspRiscvCpuctl, "GSP RISC-V CPUCTL");
    return !isBlocked(hwcfg2) && !isBlocked(hwcfg) && !isBlocked(cpuctl);
}

// The debug scheduler writes both words once at startup (0x100178..0x100192),
// then its main loop overwrites MAILBOX0 with a counter (0x103846). So only
// MAILBOX1 is expected to match on a running GSP; mode 32 checks the counter.
void checkSchedulerMailboxes(const Port& port) {
    constexpr u32 kStartedMagic = 0xa1b2c3d4u;
    constexpr u32 kDmemMagic = 0xf1f2f3f4u;
    const u32 mailbox0 = port.read(kGspMailbox0, "GSP MAILBOX0");
    const u32 mailbox1 = port.read(kGspMailbox1, "GSP MAILBOX1");
    const bool match0 = mailbox0 == kStartedMagic;
    const bool match1 = mailbox1 == kDmemMagic;

    char line[192];
    std::snprintf(line, sizeof(line), "  MAILBOX: 0x%08x 0x%08x (debug image: 0x%08x 0x%08x) -> %s\n",
                  mailbox0, mailbox1, kStartedMagic, kDmemMagic,
                  match0 && match1                               ? "MATCH"
                  : match0 || match1                             ? "PARTIAL MATCH"
                  : isBlocked(mailbox0) || isBlocked(mailbox1) ? "BLOCKED"
                                                                 : "NO MATCH (inconclusive)");
    port.append(line);
    nvgpuAuditPublishSnapshot();
}

// Returns false only if the port address could not be put back.
bool readOneWord(const Port& port, const char* mem, u32 ctl, u32 data, u32 addr) {
    char line[192];
    const u32 saved = port.read(ctl, "port address before");
    if (isBlocked(saved)) {
        std::snprintf(line, sizeof(line), "  %s: BLOCKED (port address unreadable, nothing written)\n", mem);
        port.append(line);
        return true;
    }

    std::snprintf(line, sizeof(line), "  %s: next step writes the port address\n", mem);
    port.append(line);
    nvgpuAuditPublishSnapshot();

    port.write(ctl, addr, "port address");
    const u32 latched = port.read(ctl, "port address readback");
    if (latched == addr) {
        const u32 value = port.read(data, "port data");
        std::snprintf(line, sizeof(line), "  %s[0x%04x] = 0x%08x -> %s\n", mem, addr, value,
                      isBlocked(value) ? "BLOCKED" : value == 0u ? "ZERO (inconclusive)" : "READABLE");
    } else {
        std::snprintf(line, sizeof(line), "  %s: BLOCKED (port address did not stick)\n", mem);
    }
    port.append(line);

    port.write(ctl, saved, "port address restore");
    return port.read(ctl, "port address after restore") == saved;
}

// The debug scheduler copies its pass counter to MAILBOX0 on every main-loop
// pass (0x103846). An idle scheduler may not count, so no change proves nothing.
void sampleSchedulerCounter(const Port& port) {
    constexpr u32 kSamples = 6;
    constexpr u64 kIntervalNs = 200'000'000ull;
    u32 first = 0;
    u32 previous = 0;
    u32 increases = 0;
    bool blocked = false;
    bool decreased = false;
    for (u32 i = 0; i < kSamples; i++) {
        if (i != 0)
            svcSleepThread(kIntervalNs);
        const u32 value = port.read(kGspMailbox0, "GSP MAILBOX0 sample");
        blocked = blocked || isBlocked(value);
        if (i == 0) {
            first = value;
        } else {
            const s32 step = static_cast<s32>(value - previous);
            increases += step > 0;
            decreased = decreased || step < 0;
        }
        previous = value;
    }

    char line[192];
    if (blocked)
        std::snprintf(line, sizeof(line), "  COUNTER: BLOCKED\n");
    else
        std::snprintf(line, sizeof(line), "  COUNTER: change=%d over 1s, rose in %u/%u steps -> %s\n",
                      static_cast<s32>(previous - first), increases, kSamples - 1,
                      decreased        ? "NOT A COUNTER (value went down)"
                      : increases != 0 ? "COUNTING"
                                       : "UNCHANGED (inconclusive)");
    port.append(line);
    nvgpuAuditPublishSnapshot();
}

// The debug scheduler accepts queue pointers 0x01000000..0x01000fff (0x1001a0).
bool isQueuePointer(u32 value) {
    return value - 0x01000000u < 0x1000u;
}

void checkQueue(const Port& port, const char* name, u32 head_reg, u32 tail_reg) {
    const u32 head = port.read(head_reg, "queue head");
    const u32 tail = port.read(tail_reg, "queue tail");
    char line[192];
    std::snprintf(line, sizeof(line), "  %s QUEUE: head=0x%08x tail=0x%08x -> %s\n", name, head, tail,
                  isBlocked(head) || isBlocked(tail)              ? "BLOCKED"
                  : !isQueuePointer(head) || !isQueuePointer(tail) ? "DOES NOT FIT debug image"
                  : head == tail                                  ? "FITS debug image, empty"
                                                                  : "FITS debug image, not empty");
    port.append(line);
}

// nvservices sends command 0x10 once at startup. The debug scheduler then reads
// a counter through the first address in it and stores the value in this
// register, or 0 if that address is switched off.
void checkCounterSnapshot(const Port& port) {
    const u32 value = port.read(kGspCounterSnapshot, "value stored by command 0x10");
    char line[160];
    std::snprintf(line, sizeof(line), "  COMMAND 0x10 VALUE: 0x%08x -> %s\n", value,
                  isBlocked(value) ? "BLOCKED"
                  : value == 0u    ? "ZERO (inconclusive: address off, or counter was 0)"
                                   : "NON-ZERO (fits a stored counter value)");
    port.append(line);
}

// The debug scheduler puts replies at EMEM 0x000..0x7ff and commands at
// 0x800..0xfff (0x100452, 0x1004ca).
constexpr u32 kQueueBytes = 0x1000u;

// Reads through an address register that is already set to auto-increment.
// Returns false on an error code; 0xffffffff is legal queue data.
bool dumpQueueMemory(const Port& port, u32 data) {
    constexpr u32 kWordsPerLine = 8;
    u32 nonzero = 0;
    port.append("  EMEM DUMP (replies 000-7ff, commands 800-fff, all-zero lines left out)\n");
    for (u32 offset = 0; offset < kQueueBytes; offset += kWordsPerLine * 4u) {
        u32 words[kWordsPerLine];
        u32 line_nonzero = 0;
        for (u32& word : words) {
            word = port.readRaw(data);
            if (isErrorCode(word)) {
                char line[96];
                std::snprintf(line, sizeof(line), "  EMEM: BLOCKED (0x%08x near 0x%03x)\n", word, offset);
                port.append(line);
                return false;
            }
            line_nonzero += word != 0u;
        }
        nonzero += line_nonzero;
        if (line_nonzero == 0u)
            continue;
        char line[128];
        std::snprintf(line, sizeof(line), "    %03x: %08x %08x %08x %08x %08x %08x %08x %08x\n", offset,
                      words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7]);
        port.append(line);
    }
    char line[96];
    std::snprintf(line, sizeof(line), "  EMEM: %u of %u words non-zero -> %s\n", nonzero, kQueueBytes / 4u,
                  nonzero != 0u ? "READABLE" : "ALL ZERO (inconclusive)");
    port.append(line);
    return true;
}

constexpr u32 kEmemHandleBase = 0x01000000u;
constexpr u32 kRepliesEnd = 0x800u;
constexpr u32 kEmemc3 = kGspEmemc0 + (kEmemPortCount - 1u) * kEmemPortStride;
constexpr u32 kEmemd3 = kGspEmemd0 + (kEmemPortCount - 1u) * kEmemPortStride;

// Same layout nvservices fills at 0x66d44..0x66eb4. The defaults are what it
// sends to switch the counters off (0x66c50..0x66c90).
struct __attribute__((packed)) CounterCommand {
    u8 opcode = 0x10;
    u8 size = 0x24;
    u8 flags = 1;
    u8 seq = 0;
    u32 timeout_us = 0;
    u32 read_enabled = 0;
    u64 read_address = 0;
    u32 mode = 0;
    u32 advance_enabled = 0; // always 0: the scheduler would write to that address
    u32 unused = 0;
    u32 marker = 0; // high half of the unused second address
};
static_assert(sizeof(CounterCommand) == 0x24);
constexpr u32 kCommandWords = sizeof(CounterCommand) / 4u;
constexpr u32 kSelfTestMarker = 0x4b485631u;

// Port 3 is idle (checked before the first use), so nvservices' port 0 is not disturbed.
bool ememWords(const Port& port, u32 offset, u32* words, u32 count, bool write) {
    const u32 address = offset | (write ? kEmemAutoIncWrite : kEmemAutoIncRead);
    port.bar0[kEmemc3 / 4] = address;
    mmioBarrier();
    if (port.readRaw(kEmemc3) != address)
        return false;
    for (u32 i = 0; i < count; i++) {
        if (write) {
            port.bar0[kEmemd3 / 4] = words[i];
            mmioBarrier();
        } else {
            words[i] = port.readRaw(kEmemd3);
        }
    }
    return true;
}

// nvservices empties the reply queue itself and ignores sequence numbers it did
// not hand out (0xe4568..0xe4584). So only look at the memory, and never write
// the reply pointers. Replies are 8 bytes: opcode, size 6, flags, seq, status.
bool findReply(const Port& port, u32 start, u32 end, u8 seq, bool* accepted) {
    u32 offset = start;
    for (u32 i = 0; i < kRepliesEnd / 4u && offset != end; i++) {
        u32 words[2] = {};
        if (offset + sizeof(words) > kRepliesEnd) {
            offset = 0;
            continue;
        }
        if (!ememWords(port, offset, words, 2, false))
            return false;
        const u32 opcode = words[0] & 0xffu;
        const u32 size = ((words[0] >> 8) & 0xffu) + 3u;
        if (opcode == 0x10u && (words[0] >> 24) == seq) {
            *accepted = ((words[1] >> 8) & 0xffu) == 0u;
            return true;
        }
        offset = opcode == 0u ? 0u : offset + (size & 0x1fcu);
        if (opcode != 0u && (size & 0x1fcu) == 0u)
            return false;
    }
    return false;
}

// Sends one command the way nvservices does: packet, then queue head, no
// doorbell (0xa6870). Returns false if anything looks wrong.
bool sendCounterCommand(const Port& port, CounterCommand command) {
    const u32 head = port.readRaw(kGspCmdHead);
    const u32 tail = port.readRaw(kGspCmdTail);
    const u32 reply_start = port.readRaw(kGspMsgHead);
    const u32 pending = port.readRaw(kGspCmdPending);
    const u32 offset = head - kEmemHandleBase;
    if (head != tail || isBlocked(pending) || (pending & 1u) != 0u || !isQueuePointer(reply_start) ||
        reply_start - kEmemHandleBase >= kRepliesEnd) {
        port.append("    not sent: queue busy or unreadable\n");
        return false;
    }
    // The last word stays free for nvservices' rewind marker.
    if (offset < kRepliesEnd || (offset & 3u) != 0u || offset + sizeof(command) + 4u > kQueueBytes) {
        port.append("    not sent: no room before the end of the queue, run it again later\n");
        return false;
    }
    if (command.read_enabled != 0u && command.read_address == 0u) // self test
        command.read_address = 0x6000000001200000ull + offset + offsetof(CounterCommand, marker);

    u32 words[kCommandWords];
    u32 check[kCommandWords];
    std::memcpy(words, &command, sizeof(words));
    if (!ememWords(port, offset, words, kCommandWords, true) ||
        !ememWords(port, offset, check, kCommandWords, false) ||
        std::memcmp(words, check, sizeof(words)) != 0) {
        port.append("    not sent: packet did not read back\n");
        return false;
    }
    if (port.readRaw(kGspCmdHead) != head) {
        port.append("    not sent: nvservices used the queue at the same time\n");
        return false;
    }
    const u32 new_head = head + sizeof(command);
    port.write(kGspCmdHead, new_head, "queue head (command sent)");

    // The scheduler loop runs about 180 times per second.
    for (u32 i = 0; i < 1000u; i++) {
        svcSleepThread(1'000'000ull);
        const u32 reply_end = port.readRaw(kGspMsgHead);
        if (!isQueuePointer(reply_end) || reply_end == reply_start)
            continue;
        bool accepted = false;
        if (findReply(port, reply_start - kEmemHandleBase, reply_end - kEmemHandleBase, command.seq, &accepted)) {
            port.append(accepted ? "    reply: accepted\n" : "    reply: REFUSED\n");
            return accepted;
        }
    }
    port.append("    reply: NONE within 1 s (scheduler may have stopped, reboot)\n");
    return false;
}

// address 0 = the marker inside the packet itself.
bool gspReadMatches(const Port& port, const char* name, u64 address, u32 expected, u8 seq) {
    char line[192];
    std::snprintf(line, sizeof(line), "  READ %s: GSP address 0x%016llx, expected 0x%08x\n", name,
                  static_cast<unsigned long long>(address), expected);
    port.append(line);
    nvgpuAuditPublishSnapshot();

    CounterCommand command;
    command.seq = seq;
    command.timeout_us = 1000000; // timeout and mode as in nvservices
    command.mode = 2;
    command.read_enabled = 1;
    command.marker = kSelfTestMarker;
    // The scheduler adds 0xa000000000000000 (0x103db4), so take it off first.
    command.read_address = address == 0u ? 0u : address - 0xa000000000000000ull;
    if (!sendCounterCommand(port, command))
        return false;
    const u32 value = port.read(kGspCounterSnapshot, "value the GSP read");
    std::snprintf(line, sizeof(line), "  READ %s: 0x%08x -> %s\n", name, value,
                  value == expected ? "MATCH" : "MISMATCH");
    port.append(line);
    nvgpuAuditPublishSnapshot();
    return value == expected;
}

// Mode 39: like gspReadMatches, but the raw word is the finding — a mismatch
// against the debug image does not stop the run, only a failed send does.
bool gspReadRaw(const Port& port, const char* name, u64 address, u8 seq, u32* out) {
    char line[192];
    std::snprintf(line, sizeof(line), "  READ %s: GSP address 0x%016llx\n", name,
                  static_cast<unsigned long long>(address));
    port.append(line);
    nvgpuAuditPublishSnapshot();

    CounterCommand command;
    command.seq = seq;
    command.timeout_us = 1000000;
    command.mode = 2;
    command.read_enabled = 1;
    command.marker = kSelfTestMarker;
    command.read_address = address - 0xa000000000000000ull;
    if (!sendCounterCommand(port, command))
        return false;
    *out = port.read(kGspCounterSnapshot, "value the GSP read");
    std::snprintf(line, sizeof(line), "  READ %s: 0x%08x\n", name, *out);
    port.append(line);
    nvgpuAuditPublishSnapshot();
    return true;
}

// nvservices fills the command queue from EMEM 0x800 upward over the uptime;
// with the queue empty but the head at the end (0x0fe0), a packet has no room
// until the ring rewinds (nvservices does that when it sends its next command
// after a wrap). Waits up to 20 s; false = still no room, nothing was sent.
bool waitForQueueRoom(const Port& port, AppendFn append) {
    constexpr u32 kRetries = 100u; // 100 * 0.2 s
    constexpr u32 kNeed = sizeof(CounterCommand) + 4u;
    for (u32 i = 0;; i++) {
        const u32 head = port.readRaw(kGspCmdHead);
        const u32 tail = port.readRaw(kGspCmdTail);
        if (head != tail) // busy queue: sendCounterCommand reports it
            return true;
        if (!isQueuePointer(head))
            return false;
        if (head - kEmemHandleBase + kNeed <= kQueueBytes)
            return true;
        if (i >= kRetries)
            return false;
        if (i == 0) {
            char line[160];
            std::snprintf(line, sizeof(line),
                          "  QUEUE: empty but at the end (head=0x%08x); waiting up to 20 s for the rewind\n",
                          head);
            append(line);
            nvgpuAuditPublishSnapshot();
        }
        svcSleepThread(200'000'000ull);
    }
}

// Mode 40 (B3 GSP-DUMP) sender with the exact ring-wrap protocol from
// nvservices 0xa6ae0..0xa6b60 and automatic-scheduler 0x100ade..0x100b08:
// when the packet would run past the ring end, a single 0x00000400 rewind
// marker word (opcode 0, size 4) is written at the current offset and the
// packet goes to the ring base 0x800, with CMD_HEAD = 0x01000824. The
// scheduler consumes the marker, rewinds its CMD_TAIL to 0x800 and keeps
// going, so a dump of thousands of words can run regardless of where
// nvservices left the ring (this also removes the tag-5b8e no-room failure).
// Completion waits on MSG_HEAD advancing + a matching reply seq (rotated per
// word, never 0) — never on CMD_TAIL, which the scheduler advances before it
// executes the lw that writes 0x110808.
bool sendCounterCommandWrap(const Port& port, CounterCommand command) {
    const u32 head = port.readRaw(kGspCmdHead);
    const u32 tail = port.readRaw(kGspCmdTail);
    const u32 reply_start = port.readRaw(kGspMsgHead);
    const u32 pending = port.readRaw(kGspCmdPending);
    if (head != tail || isBlocked(pending) || (pending & 1u) != 0u || !isQueuePointer(reply_start) ||
        reply_start - kEmemHandleBase >= kRepliesEnd) {
        port.append("    not sent: queue busy or unreadable\n");
        return false;
    }
    const u32 offset = head - kEmemHandleBase;
    if (offset < 0x800u || offset > 0xffcu || (offset & 3u) != 0u) {
        char line[160];
        std::snprintf(line, sizeof(line),
                      "    not sent: ring position 0x%08x outside [0x01000800..0x01000ffc]\n", head);
        port.append(line);
        return false;
    }
    u32 pkt_offset = offset;
    if (offset + sizeof(CounterCommand) + 4u > kQueueBytes) {
        const u32 marker = 0x00000400u;
        u32 check = 0;
        u32 marker_rw = marker;
        if (!ememWords(port, offset, &marker_rw, 1, true) || !ememWords(port, offset, &check, 1, false) ||
            check != marker) {
            port.append("    not sent: rewind marker did not read back\n");
            return false;
        }
        pkt_offset = 0x800u;
    }

    u32 words[kCommandWords];
    u32 check_words[kCommandWords];
    std::memcpy(words, &command, sizeof(words));
    if (!ememWords(port, pkt_offset, words, kCommandWords, true) ||
        !ememWords(port, pkt_offset, check_words, kCommandWords, false) ||
        std::memcmp(words, check_words, sizeof(words)) != 0) {
        port.append("    not sent: packet did not read back\n");
        return false;
    }
    if (port.readRaw(kGspCmdHead) != head) {
        port.append("    not sent: nvservices used the queue at the same time\n");
        return false;
    }
    port.write(kGspCmdHead, kEmemHandleBase + pkt_offset + sizeof(CounterCommand),
               "queue head (command sent)");

    // 100 us poll, up to 1 s: the scheduler runs ~180 passes per second.
    for (u32 i = 0; i < 10000u; i++) {
        svcSleepThread(100'000ull);
        const u32 reply_end = port.readRaw(kGspMsgHead);
        if (!isQueuePointer(reply_end) || reply_end == reply_start)
            continue;
        bool accepted = false;
        if (findReply(port, reply_start - kEmemHandleBase, reply_end - kEmemHandleBase,
                      command.seq, &accepted)) {
            return accepted;
        }
    }
    port.append("    reply: NONE within 1 s (scheduler may have stopped)\n");
    return false;
}

// 16-byte section header streamed ahead of each raw payload through
// nvgpuAuditPublishRaw; probe_donor.c routes every chunk whose first word is
// 0x5aXXXXXX into the binary dump file, oldest chunk first.
struct SectionHeader {
    u32 magic;    // 0x5a000000 | section id (1 = EMEM, 2 = IMEM, 3 = DMEM)
    u32 base_lo;
    u32 base_hi;
    u32 bytes;
};
static_assert(sizeof(SectionHeader) == 16);

u32 fnv1aWords(const u32* words, u32 count) {
    u32 h = 0x811c9dc5u;
    for (u32 i = 0; i < count; i++) {
        h ^= words[i];
        h *= 0x01000193u;
    }
    return h;
}

// Reads one whole window (IMEM or DMEM) through the live scheduler's command
// 0x10, one 32-bit word per packet, into out (16-byte header + payload).
// Zero per-word logging or erpt traffic: one compact progress line every
// 1,024 words with the message-queue pointers, so a stall is recorded without
// flooding erpt:r. Returns the bytes actually captured (multiple of 4).
u32 dumpViaCommand010(const Port& port, const char* name, u64 base, u32 bytes, u32 section_id,
                      u8* out, AppendFn append) {
    SectionHeader* hdr = reinterpret_cast<SectionHeader*>(out);
    u32* words = reinterpret_cast<u32*>(out + 16);
    const u32 total_words = bytes / 4u;
    u32 got_words = 0;
    for (u32 w = 0; w < total_words; w++) {
        CounterCommand command;
        command.seq = static_cast<u8>((w % 255u) + 1u); // never 0
        command.timeout_us = 1000000;
        command.mode = 2;
        command.read_enabled = 1;
        command.marker = kSelfTestMarker;
        command.read_address = (base + w * 4u) - 0xa000000000000000ull;
        if (!sendCounterCommandWrap(port, command)) {
            char line[160];
            std::snprintf(line, sizeof(line),
                          "  %s: STOPPED at word %u (0x%08llx), %u words kept\n", name, w,
                          static_cast<unsigned long long>(base + w * 4u), got_words);
            append(line);
            nvgpuAuditPublishSnapshot();
            break;
        }
        words[w] = port.readRaw(kGspCounterSnapshot);
        got_words = w + 1;
        if ((w + 1) % 1024u == 0u || w + 1 == total_words) {
            char line[160];
            std::snprintf(line, sizeof(line),
                          "  %s: %u/%u words, MSG_HEAD=0x%08x MSG_TAIL=0x%08x\n", name, w + 1,
                          total_words, port.readRaw(kGspMsgHead), port.readRaw(kGspMsgTail));
            append(line);
            nvgpuAuditPublishSnapshot();
        }
    }
    hdr->magic = 0x5a000000u | section_id;
    hdr->base_lo = static_cast<u32>(base);
    hdr->base_hi = static_cast<u32>(base >> 32);
    hdr->bytes = got_words * 4u;
    if (got_words != 0u)
        nvgpuAuditPublishRaw(out, 16u + got_words * 4u, section_id);
    return got_words * 4u;
}

// Mode 41 (B4 PRGNLCL): the B3 retail manifest decoded the BROM-locked
// corePmp map and left exactly one PMP-allowed aperture unexplored:
// PRGNLCL 0x01400000..0x014fffff (entry 4, locked NAPOT R+W, 1 MiB). This
// mode probes that aperture at the offsets verified in the scheduler's and
// acr-gsp's lui+offset pairs (0x01455c00/d00/e00 DMA/CCC, 0x01458800 ACR,
// 0x01440100..0x0144c700 SE/SCP) and at the two B3-proven readable anchors
// (0x01401040, 0x01410000), dumps each readable window as a raw 0x5a0000xx
// chunk (small bounded windows first, SE/SCP last), then runs the
// confirmatory probes the PMP map predicts will trap — BROM 0x00080000,
// 0x01280000, and the PRI-gated GSP_PLM — last, because a trap halts the
// scheduler and everything after it fails. If BROM unexpectedly READS, that
// is a major finding (a full BROM dump becomes possible). WRITES THE LIVE
// COMMAND QUEUE; reboot right after the run.
} // namespace

void probeGspCommandRead(u64 va_bar0, bool system_memory, AppendFn append) {
    // Address windows from the scheduler's own range check (0x10537c). Which of
    // its two memory windows is system memory is a guess until this test passes.
    constexpr u64 kGpuRegisters = 0x2000000000000000ull;
    constexpr u64 kSystemMemory = 0x8060000000000000ull;
    constexpr u64 kKnownPa = 0x83090000ull; // FECS reads "NVRM" here
    constexpr u32 kKnownValue = 0x4e56524du;

    append(system_memory ? "\n[GSP COMMAND READ + SYSTEM MEMORY (mode 35, WRITES LIVE QUEUE)]\n"
                         : "\n[GSP COMMAND READ (mode 34, WRITES LIVE QUEUE)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    const u32 emem_cfg = port.read(kGspEmemHwcfg, "EMEM size (256-byte blocks)");
    if (!gspRegistersReadable(port) || isBlocked(emem_cfg) || (emem_cfg & 0x1ffu) * 256u < kQueueBytes) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    if (port.read(kEmemc3, "EMEM port 3 address") != 0u) {
        append("  FECS RESULT: NOT OK (EMEM port 3 looks used or blocked, nothing written)\n");
        return;
    }

    // Sequence numbers from the top: nvservices takes the lowest free one.
    const u32 hwcfg = port.read(kGspHwcfg, "GSP HWCFG (CPU view)");
    bool passed = gspReadMatches(port, "own packet", 0u, kSelfTestMarker, 0xf0) &&
                  gspReadMatches(port, "GPU register", kGpuRegisters + kGspHwcfg, hwcfg, 0xf1);
    if (passed && system_memory)
        passed = gspReadMatches(port, "system memory", kSystemMemory + kKnownPa, kKnownValue, 0xf2);

    // The scheduler keeps reading the last address, so switch that off again.
    // It then waits for a counter that never moves (state 5, 0x103862), so GPU
    // work probably stays paused until a reboot.
    append("  DETACH: tell the scheduler to stop reading\n");
    CounterCommand detach;
    detach.seq = 0xf3;
    const bool detached = sendCounterCommand(port, detach);
    port.write(kEmemc3, 0u, "EMEM port 3 address restore");
    sampleSchedulerCounter(port);
    append(!passed     ? "  FECS RESULT: NOT OK (stopped at the first problem, reboot)\n"
           : !detached ? "  FECS RESULT: NOT OK (reads matched, but detach failed, reboot)\n"
                       : "  FECS RESULT: OK (all reads matched, reboot now: GPU work is probably paused)\n");
}

// Mode 39 (B2 GSP-READ-MEM): single-word reads through the live retail GSP
// scheduler's proven opcode 0x10 path (mode 34). WRITES TO THE LIVE COMMAND
// QUEUE that nvservices also uses; REBOOT THE CONSOLE RIGHT AFTER THE RUN.
// Sequence stops at the first failed send. Address rules from the scheduler's
// own range check (0x10537c): never 0x6060.../0x8060.../0x6180.../0x8180...
// (those trap M-mode lw), and never DMEM[0x1814b0] (0x103dc2 overwrites it
// before the lw). Expected words are the decrypted debug image's landmarks;
// a retail mismatch is a finding, not a failure. The L2-PRIV targets are the
// registers B1 proved CPU PL0 cannot read (0xbadf5040): PRISCV_PLM_320 and
// GSP_PLM — not PFB_MMU_GSP_PLM, which B1 showed is readable at PL0.
void probeGspReadMem(u64 va_bar0, AppendFn append) {
    constexpr u64 kGpuRegisters = 0x2000000000000000ull;
    constexpr u32 kDmemLandmark = 0xf1f2f3f4u;
    constexpr u32 kImemLandmark = 0x02930000u;
    constexpr u32 kCpuSentinel = 0xbadf5040u;

    append("\n[GSP READ MEMORY TEST (mode 39, WRITES LIVE QUEUE — reboot right after)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    const u32 emem_cfg = port.read(kGspEmemHwcfg, "EMEM size (256-byte blocks)");
    if (!gspRegistersReadable(port) || isBlocked(emem_cfg) || (emem_cfg & 0x1ffu) * 256u < kQueueBytes) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    if (port.read(kEmemc3, "EMEM port 3 address") != 0u) {
        append("  FECS RESULT: NOT OK (EMEM port 3 looks used or blocked, nothing written)\n");
        return;
    }
    if (!waitForQueueRoom(port, append)) {
        append("  FECS RESULT: NOT OK (command queue has no room; zero commands sent).\n"
               "  Reboot and run GSP-READ-MEM as the first GPU probe after boot\n");
        return;
    }

    // Controls: the proven pair from mode 34 (packet marker, then a register
    // the CPU can check). Everything else runs only if both matched.
    bool ok = gspReadMatches(port, "own packet", 0u, kSelfTestMarker, 0xf0);
    if (ok) {
        const u32 hwcfg = port.read(kGspHwcfg, "GSP HWCFG (CPU view)");
        ok = gspReadMatches(port, "GPU register", kGpuRegisters + kGspHwcfg, hwcfg, 0xf1);
    }

    u32 word = 0;
    bool dmem_ok = false;
    bool imem_ok = false;
    if (ok) {
        // Test #1: DMEM landmark (debug image: f1f2f3f4 at DMEM+8).
        dmem_ok = gspReadRaw(port, "DMEM[0x180008]", 0x0000000000180008ull, 0xf4, &word);
        if (dmem_ok)
            append(word == kDmemLandmark
                       ? "  DMEM: matches the debug landmark f1f2f3f4\n"
                       : "  DMEM: differs from the debug landmark (retail image may differ)\n");
    }
    if (ok && dmem_ok) {
        // Test #2: IMEM entry (debug prologue: 02930000 at IMEM+0).
        imem_ok = gspReadRaw(port, "IMEM[0x100000]", 0x0000000000100000ull, 0xf5, &word);
        if (imem_ok)
            append(word == kImemLandmark
                       ? "  IMEM: matches the debug prologue 02930000\n"
                       : "  IMEM: differs from the debug prologue (retail image may differ)\n");
    }
    if (ok && dmem_ok && imem_ok) {
        // Test #3: the ACR tail beyond the scheduler's debug sizes — scrubbed
        // (zero) or surviving remnants.
        if (gspReadRaw(port, "IMEM[0x105c00] (ACR tail)", 0x0000000000105c00ull, 0xf6, &word))
            append(word == 0u ? "  ACR IMEM tail: zero (scrubbed or never resident)\n"
                              : "  ACR IMEM tail: NON-ZERO (remnants survive)\n");
        if (gspReadRaw(port, "DMEM[0x181800] (ACR tail)", 0x0000000000181800ull, 0xf7, &word))
            append(word == 0u ? "  ACR DMEM tail: zero (scrubbed or never resident)\n"
                              : "  ACR DMEM tail: NON-ZERO (remnants survive)\n");
    }
    if (ok) {
        // Test #4: L2-PRIV visibility. The CPU reads 0xbadf5040 here (B1);
        // a different word proves the GSP reads BAR0 at privilege Level 2.
        if (gspReadRaw(port, "PRISCV_PLM_320 (L2-PRIV)", kGpuRegisters + 0x00111320u, 0xf8, &word))
            append(word == kCpuSentinel
                       ? "  L2-PRIV: PRISCV_PLM_320 = 0xbadf5040, same gate as CPU PL0\n"
                       : "  L2-PRIV: PRISCV_PLM_320 differs from the CPU's 0xbadf5040 *** GSP SEES MORE ***\n");
        if (gspReadRaw(port, "GSP_PLM (L2-PRIV)", kGpuRegisters + 0x00110b84u, 0xf9, &word))
            append(word == kCpuSentinel
                       ? "  L2-PRIV: GSP_PLM = 0xbadf5040, same gate as CPU PL0\n"
                       : "  L2-PRIV: GSP_PLM differs from the CPU's 0xbadf5040 *** GSP SEES MORE ***\n");
    }

    // The scheduler keeps reading the last address, so switch that off again.
    append("  DETACH: tell the scheduler to stop reading\n");
    CounterCommand detach;
    detach.seq = 0xfa;
    const bool detached = sendCounterCommand(port, detach);
    port.write(kEmemc3, 0u, "EMEM port 3 address restore");
    sampleSchedulerCounter(port);
    append(!ok        ? "  FECS RESULT: NOT OK (a control failed, reboot)\n"
           : !detached ? "  FECS RESULT: NOT OK (reads ran, but detach failed, reboot)\n"
                       : "  FECS RESULT: OK (reads completed, reboot now: GPU work is probably paused)\n");
}

// Mode 40 (B3 GSP-DUMP): dump everything safely readable from the live retail
// 23.0.1 GSP scheduler into three raw binary sections streamed through the
// proven erpt path to sdmc:/kaihen/dumps/gsp-dump-<tag>.bin (the launcher's
// collect-all pipeline splits them; sizes: 16 B header + payload each).
//   Phase 1: full EMEM via EMEM port 3 — captured FIRST, before any command
//            0x10 packet overwrites the ring, so nvservices's original
//            command/message bytes (its real "gsp" VM syncpoint command 0x10
//            packet) are preserved.
//   Phase 2: full live IMEM, clamped to (HWCFG & 0x1ff) << 8.
//   Phase 3: full live DMEM, clamped to ((HWCFG >> 9) & 0x1ff) << 8
//            (DMEM[0x1814b0]'s retail slot holds our own pointer: 0x103dc2
//            stores before the lw; every other word is untouched live state).
// Strict bounds: nothing outside HWCFG sizes, no BROM, no blocked PRIV
void probeGspPrgnlclDump(u64 va_bar0, AppendFn append) {
    struct Probe { u64 address; const char* name; };
    struct Window { u64 base; u32 bytes; u32 section; const char* name; u64 anchor; u64 end_anchor; };
    static const Window kWindows[] = {
        { 0x0000000001455c00ull, 0x400u, 1u, "DMA/CCC", 0x0000000001455e00ull, 0u },
        { 0x0000000001458800ull, 0x400u, 2u, "ACR", 0x0000000001458800ull, 0u },
        { 0x0000000001401000ull, 0x400u, 3u, "falcon mailbox", 0x0000000001401040ull, 0u },
        { 0x0000000001410000ull, 0x400u, 4u, "PRGNLCL_RISCV", 0x0000000001410000ull, 0u },
        { 0x0000000001440000ull, 0xc800u, 5u, "SE/SCP", 0x0000000001440100ull, 0x000000000144c700ull },
    };
    static const Probe kUnknown[] = {
        { 0x0000000001457800ull, "ACR 0x01457800 (unverified)" },
        { 0x0000000001457c00ull, "ACR 0x01457c00 (unverified)" },
    };
    static const Probe kConfirm[] = {
        { 0x0000000000080000ull, "BROM 0x00080000 (PMP-blocked per manifest)" },
        { 0x0000000001280000ull, "0x01280000 (PMP-blocked per manifest)" },
        { 0x2000000000110b84ull, "GSP_PLM (PRI gate)" },
    };

    append("\n[PRGNLCL APERTURE PROBE + DUMP (mode 41, WRITES LIVE QUEUE — reboot right after)]\n");
    Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };
    port.setVerbose(false);

    if (!gspRegistersReadable(port)) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    if (!waitForQueueRoom(port, append)) {
        append("  FECS RESULT: NOT OK (command queue has no room; zero commands sent).\n"
               "  Reboot and run this as the first GPU probe after boot\n");
        return;
    }

    char line[192];
    u32 probe_seq = 0;
    // One single-word read; false means the GSP did not answer (halt).
    const auto probeOnce = [&](u64 address, u8 seq, u32* out_value) {
        CounterCommand command;
        command.seq = seq;
        command.timeout_us = 1000000;
        command.mode = 2;
        command.read_enabled = 1;
        command.marker = kSelfTestMarker;
        command.read_address = address - 0xa000000000000000ull;
        if (!sendCounterCommandWrap(port, command))
            return false;
        *out_value = port.readRaw(kGspCounterSnapshot);
        return true;
    };
    const auto logProbe = [&](const char* name, bool ok, u32 value) {
        if (ok)
            std::snprintf(line, sizeof(line), "  PROBE %s = 0x%08x%s\n", name, value,
                          value == 0u ? " (zero)" : "");
        else
            std::snprintf(line, sizeof(line),
                          "  PROBE %s: NO REPLY within 1 s (scheduler halted)\n", name);
        append(line);
        nvgpuAuditPublishSnapshot();
    };

    // ---- Windows: probe the anchor, dump the window on success. ----
    u32 kept_total = 0;
    const char* halted_at = nullptr;
    for (const Window& win : kWindows) {
        std::snprintf(line, sizeof(line), "  WINDOW %s [0x%08llx..0x%08llx)\n", win.name,
                      static_cast<unsigned long long>(win.base),
                      static_cast<unsigned long long>(win.base + win.bytes));
        append(line);
        u32 value = 0;
        probe_seq = (probe_seq + 1u) % 255u;
        if (!probeOnce(win.anchor, static_cast<u8>(probe_seq + 1u), &value)) {
            logProbe("anchor", false, 0);
            halted_at = win.name;
            break;
        }
        logProbe("anchor", true, value);
        if (win.end_anchor != 0u) {
            probe_seq = (probe_seq + 1u) % 255u;
            u32 end_value = 0;
            if (!probeOnce(win.end_anchor, static_cast<u8>(probe_seq + 1u), &end_value)) {
                logProbe("end anchor", false, 0);
                halted_at = win.name;
                break;
            }
            logProbe("end anchor", true, end_value);
        }
        static u8 section[16 + 0xc800];
        const u32 kept = dumpViaCommand010(port, win.name, win.base, win.bytes, win.section,
                                           section, append);
        kept_total += kept;
        std::snprintf(line, sizeof(line), "  WINDOW %s: %u B dumped\n", win.name, kept);
        append(line);
        nvgpuAuditPublishSnapshot();
    }

    // ---- Unverified PRGNLCL offsets (after the dumps: a trap here only
    // costs the confirmatory probes). ----
    for (const Probe& p : kUnknown) {
        if (halted_at != nullptr)
            break;
        u32 value = 0;
        probe_seq = (probe_seq + 1u) % 255u;
        const bool ok = probeOnce(p.address, static_cast<u8>(probe_seq + 1u), &value);
        logProbe(p.name, ok, value);
        if (!ok)
            halted_at = p.name;
    }

    // ---- Confirmatory probes: the PMP map predicts these trap. If any
    // READS instead, that is a major finding. ----
    for (const Probe& p : kConfirm) {
        if (halted_at != nullptr)
            break;
        u32 value = 0;
        probe_seq = (probe_seq + 1u) % 255u;
        const bool ok = probeOnce(p.address, static_cast<u8>(probe_seq + 1u), &value);
        logProbe(p.name, ok, value);
        if (!ok) {
            halted_at = p.name;
            std::snprintf(line, sizeof(line),
                          "  CONFIRM: %s trapped exactly as the retail PMP map predicts\n", p.name);
            append(line);
        } else if (p.address == 0x0000000000080000ull) {
            std::snprintf(line, sizeof(line),
                          "  *** BROM READABLE (0x%08x) — the PMP map does not block it; full BROM dump (B5) warranted ***\n",
                          value);
            append(line);
        }
        nvgpuAuditPublishSnapshot();
    }

    // ---- Finish: detach only if the scheduler is alive; restore port 3
    // (untouched in this mode, but written 0 for symmetry with mode 40). ----
    bool detached = false;
    if (halted_at == nullptr) {
        append("  DETACH: tell the scheduler to stop reading\n");
        CounterCommand detach;
        detach.seq = 0xfa;
        detached = sendCounterCommandWrap(port, detach);
    }
    port.write(kEmemc3, 0u, "EMEM port 3 address restore");
    sampleSchedulerCounter(port);
    std::snprintf(line, sizeof(line), "  captured total: %u B across the windows\n", kept_total);
    append(line);
    if (halted_at == nullptr)
        std::snprintf(line, sizeof(line),
                      "  FECS RESULT: %s (probes+dumps complete, detach %s, reboot now)\n",
                      detached ? "OK" : "NOT OK", detached ? "done" : "FAILED");
    else
        std::snprintf(line, sizeof(line),
                      "  FECS RESULT: OK (windows before %s are saved; halted there, detach skipped, reboot)\n",
                      halted_at);
    append(line);
}

// registers — any fault would halt GSP and cost the clean detach.
void probeGspFullDump(u64 va_bar0, AppendFn append) {
    append("\n[GSP FULL DUMP (mode 40, WRITES LIVE QUEUE — reboot right after)]\n");
    Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };
    port.setVerbose(false);

    const u32 emem_cfg = port.read(kGspEmemHwcfg, "EMEM size (256-byte blocks)");
    if (!gspRegistersReadable(port) || isBlocked(emem_cfg) || (emem_cfg & 0x1ffu) * 256u < kQueueBytes) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }
    const u32 hwcfg = port.read(kGspHwcfg, "GSP HWCFG (sizes)");
    if (isBlocked(hwcfg)) {
        append("  FECS RESULT: NOT OK (HWCFG unreadable, nothing written)\n");
        return;
    }
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    const u32 port3 = port.read(kEmemc3, "EMEM port 3 address");
    if (port3 != 0u) {
        append("  FECS RESULT: NOT OK (EMEM port 3 looks used or blocked, nothing written)\n");
        return;
    }
    const u32 emem_bytes = (emem_cfg & 0x1ffu) * 256u;
    const u32 imem_bytes = (hwcfg & 0x1ffu) << 8;
    const u32 dmem_bytes = ((hwcfg >> 9) & 0x1ffu) << 8;
    char line[192];
    std::snprintf(line, sizeof(line),
                  "  sizes: EMEM 0x%x B, IMEM 0x%x B, DMEM 0x%x B (HWCFG 0x%08x, EMEMCFG 0x%08x)\n",
                  emem_bytes, imem_bytes, dmem_bytes, hwcfg, emem_cfg);
    append(line);
    nvgpuAuditPublishSnapshot();

    // 16-byte header + the biggest window (24 KiB).
    static u8 section[16 + 0x6000];

    // ---- Phase 1: full EMEM through port 3 (the only writes are the port 3
    // address latch, saved first and restored after, as in mode 33). ----
    u32 emem_kept = 0;
    port.write(kEmemc3, kEmemAutoIncRead, "port 3 address (EMEM dump)");
    if (port.read(kEmemc3, "port 3 address readback") == kEmemAutoIncRead) {
        u32* words = reinterpret_cast<u32*>(section + 16);
        const u32 emem_words = emem_bytes / 4u;
        u32 n = 0;
        for (; n < emem_words && n * 4u + 16u <= sizeof(section); n++)
            words[n] = port.readRaw(kEmemd3);
        const u32 end = port.read(kEmemc3, "port 3 address after dump");
        if (n == emem_words && end == (kEmemAutoIncRead | emem_bytes)) {
            emem_kept = n * 4u;
            SectionHeader* hdr = reinterpret_cast<SectionHeader*>(section);
            hdr->magic = 0x5a000001u;
            hdr->base_lo = 0x01200000u;
            hdr->base_hi = 0u;
            hdr->bytes = emem_kept;
            nvgpuAuditPublishRaw(section, 16u + emem_kept, 1u);
            u32 nonzero = 0;
            for (u32 i = 0; i < emem_kept / 4u; i++)
                nonzero += words[i] != 0u;
            std::snprintf(line, sizeof(line),
                          "  EMEM: %u/%u words nonzero, first %08x %08x, last %08x %08x, fnv1a %08x\n",
                          nonzero, emem_kept / 4u, words[0], words[1],
                          words[emem_kept / 4u - 2], words[emem_kept / 4u - 1],
                          fnv1aWords(words, emem_kept / 4u));
            append(line);
        } else {
            append("  EMEM: port did not advance as expected, dump discarded\n");
        }
    } else {
        append("  EMEM: BLOCKED (port address did not stick)\n");
    }
    port.write(kEmemc3, 0u, "port 3 address restore");
    nvgpuAuditPublishSnapshot();

    // ---- Phase 2: IMEM; Phase 3: DMEM. Each publishes its section the
    // moment it finishes, so IMEM is safely on SD before DMEM starts. ----
    u32 imem_word0 = 0;
    u32 dmem_word2 = 0;
    u32 imem_kept = 0;
    u32 dmem_kept = 0;
    {
        imem_kept = dumpViaCommand010(port, "IMEM", 0x00100000ull, imem_bytes, 2u, section, append);
        imem_word0 = imem_kept != 0u ? *reinterpret_cast<const u32*>(section + 16) : 0u;
    }
    {
        dmem_kept = dumpViaCommand010(port, "DMEM", 0x00180000ull, dmem_bytes, 3u, section, append);
        dmem_word2 = dmem_kept >= 0xcu ? reinterpret_cast<const u32*>(section + 16)[2] : 0u;
    }

    // ---- Text checkpoint: the captured summary lands in erpt BEFORE Phase 5,
    // so the full 56 KiB dump is 100% saved even if a probe halts GSP. ----
    std::snprintf(line, sizeof(line),
                  "  captured: EMEM %u/%u B, IMEM %u/%u B, DMEM %u/%u B\n", emem_kept, emem_bytes,
                  imem_kept, imem_bytes, dmem_kept, dmem_bytes);
    append(line);
    std::snprintf(line, sizeof(line),
                  "  check: IMEM[0]=0x%08x (tag 940c read 0x0093a009), DMEM[0x180008]=0x%08x (0x0b22d482)\n",
                  imem_word0, dmem_word2);
    append(line);
    nvgpuAuditPublishSnapshot();

    // ---- Phase 5: post-dump extra-aperture & BROM probes, ordered safest to
    // riskiest (bases verified in automatic-scheduler.text.dec.bin,
    // acr-gsp.text.dec.bin and B1). Each is one single-word opcode-0x10 read;
    // a halt here cannot lose the dump, only the detach. GSP_PLM is last
    // deliberately: B1 showed the PLM class gates even the GSP's own M-mode
    // lw, and B2 saw the scheduler halt on PRISCV_PLM_320.
    struct ApertureProbe { u64 address; const char* name; };
    static const ApertureProbe kApertures[] = {
        { 0x0000000001401040ull, "PRGNLCL_FALCON_MAILBOX0 0x01401040" },
        { 0x0000000001410000ull, "PRGNLCL_RISCV 0x01410000" },
        { 0x0000000001456000ull, "PRGNLCL_01456000" },
        { 0x0000000001280000ull, "0x01280000" },
        { 0x0000000001440000ull, "PRGNLCL_01440000 (acr-gsp SE/SCP)" },
        { 0x0000000000080000ull, "Peregrine BROM 0x00080000" },
        { 0x0000000000106000ull, "past-IMEM 0x00106000" },
        { 0x0000000000186000ull, "past-DMEM 0x00186000" },
        { 0x2000000000110b84ull, "GSP_PLM 0x110b84 (PRIV)" },
    };
    const char* halted_at = nullptr;
    u32 probes_sent = 0;
    for (const ApertureProbe& a : kApertures) {
        char label[160];
        std::snprintf(label, sizeof(label), "  PROBE %s (arg 0x%016llx)\n", a.name,
                      a.address - 0xa000000000000000ull);
        append(label);
        nvgpuAuditPublishSnapshot();
        CounterCommand command;
        command.seq = static_cast<u8>((probes_sent % 255u) + 1u);
        command.timeout_us = 1000000;
        command.mode = 2;
        command.read_enabled = 1;
        command.marker = kSelfTestMarker;
        command.read_address = a.address - 0xa000000000000000ull;
        probes_sent++;
        if (!sendCounterCommandWrap(port, command)) {
            halted_at = a.name;
            std::snprintf(line, sizeof(line),
                          "  PHASE 5: HALTED at %s (no reply within 1 s) — dump already saved\n",
                          a.name);
            append(line);
            nvgpuAuditPublishSnapshot();
            break;
        }
        const u32 value = port.readRaw(kGspCounterSnapshot);
        std::snprintf(line, sizeof(line), "  PROBE %s = 0x%08x%s\n", a.name, value,
                      value == 0u ? " (zero)" : "");
        append(line);
        nvgpuAuditPublishSnapshot();
    }

    // ---- Clean finish: detach (skip the attempt if GSP already halted),
    // restore, liveness. ----
    bool detached = false;
    if (halted_at == nullptr) {
        append("  DETACH: tell the scheduler to stop reading\n");
        CounterCommand detach;
        detach.seq = 0xfa;
        detached = sendCounterCommandWrap(port, detach);
    }
    port.write(kEmemc3, 0u, "EMEM port 3 address restore");
    sampleSchedulerCounter(port);
    if (halted_at != nullptr)
        std::snprintf(line, sizeof(line),
                      "  FECS RESULT: OK (dump complete; phase5 halted at %s, detach skipped, reboot)\n",
                      halted_at);
    else if (!detached)
        std::snprintf(line, sizeof(line),
                      "  FECS RESULT: NOT OK (dump complete but detach failed, reboot)\n");
    else
        std::snprintf(line, sizeof(line),
                      "  FECS RESULT: OK (dump complete, %u probes read, reboot now)\n", probes_sent);
    append(line);
}

void probeGspQueueMemory(u64 va_bar0, AppendFn append) {
    append("\n[GSP QUEUE MEMORY DUMP (mode 33)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    if (!gspRegistersReadable(port)) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }
    const u32 emem_cfg = port.read(kGspEmemHwcfg, "EMEM size (256-byte blocks)");
    if (isBlocked(emem_cfg) || (emem_cfg & 0x1ffu) * 256u < kQueueBytes) {
        append("  FECS RESULT: NOT OK (EMEM smaller than the queues, nothing written)\n");
        return;
    }
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);

    // nvservices picks its port at run time. Port 0 is the public driver's
    // choice; a port that was ever used keeps a non-zero address or flag.
    u32 saved = 0;
    for (u32 i = 0; i < kEmemPortCount; i++)
        saved = port.read(kGspEmemc0 + i * kEmemPortStride, "EMEM port address (ports 0..3)");
    if (saved != 0u) {
        append("  FECS RESULT: NOT OK (EMEM port 3 looks used or blocked, nothing written)\n");
        return;
    }

    constexpr u32 kCtl = kGspEmemc0 + (kEmemPortCount - 1u) * kEmemPortStride;
    constexpr u32 kData = kGspEmemd0 + (kEmemPortCount - 1u) * kEmemPortStride;
    append("  EMEM: next step writes the port 3 address\n");
    nvgpuAuditPublishSnapshot();

    port.write(kCtl, kEmemAutoIncRead, "port 3 address");
    bool dumped = false;
    if (port.read(kCtl, "port 3 address readback") == kEmemAutoIncRead) {
        dumped = dumpQueueMemory(port, kData);
        const u32 end = port.read(kCtl, "port 3 address after dump");
        if (dumped && end != (kEmemAutoIncRead | kQueueBytes)) {
            append("  EMEM: port did not advance as expected, do not trust the dump\n");
            dumped = false;
        }
    } else {
        append("  EMEM: BLOCKED (port address did not stick)\n");
    }
    port.write(kCtl, saved, "port 3 address restore");
    const bool restored = port.read(kCtl, "port 3 address after restore") == saved;

    // Unchanged pointers mean no message was added while the dump ran.
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    append(!restored ? "  FECS RESULT: NOT OK (port address not restored, reboot)\n"
           : dumped  ? "  FECS RESULT: OK (test finished, see EMEM lines)\n"
                     : "  FECS RESULT: NOT OK (no usable dump, see EMEM lines)\n");
}

void probeGspScheduler(u64 va_bar0, AppendFn append) {
    append("\n[GSP SCHEDULER STATUS (mode 32, read-only MMIO)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    if (!gspRegistersReadable(port)) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable)\n");
        return;
    }
    sampleSchedulerCounter(port);
    port.read(kGspCmdPending, "command pending (bit 0)");
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    checkCounterSnapshot(port);
    append("  FECS RESULT: OK (test finished, see COUNTER/QUEUE/COMMAND lines)\n");
}

void probeGspMem(u64 va_bar0, AppendFn append) {
    append("\n[GSP MAILBOX + IMEM/DMEM READ TEST (mode 31)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    if (!gspRegistersReadable(port)) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }

    checkSchedulerMailboxes(port);

    // Decrypted plaintext of the debug scheduler image: IMEM[0] = 02930000,
    // DMEM[8] = f1f2f3f4. The production image may differ.
    const bool imem_restored = readOneWord(port, "IMEM", kGspImemc0, kGspImemd0, 0x0u);
    const bool dmem_restored =
        imem_restored && readOneWord(port, "DMEM", kGspDmemc0, kGspDmemd0, 0x8u);
    append(imem_restored && dmem_restored
               ? "  FECS RESULT: OK (test finished, see MAILBOX/IMEM/DMEM lines)\n"
               : "  FECS RESULT: NOT OK (port address not restored, reboot)\n");
}

// Mode 38 (B1 GSP-BAR0-RO): pure read-only BAR0 security snapshot: GSP fuse
// block, PFB MMU client PLM masks, PFB VPR/WPR control, GSP falcon DMA/PLM and
// PRISCV PLM/BCR registers. Zero writes (no port latches, no queues). Offsets
// verified against splprobe/more/e0sh5i.md and
// gsp-debug-probe-bundle/single-nro-probe/source/gsp_readonly_probe_snippet.c;
// the falcon CPUCTL 0x111388 / BR_RETCODE 0x11165c / BCR_CTRL 0x111668
// offsets already ran read-only on console (mode 25). GSP-local 0x0140xxxx /
// 0x0145xxxx ACR offsets are deliberately skipped: not verified as host BAR0
// offsets yet. Every read decodes against the PRI error sentinels, and the
// report is published between groups so a hang still pins the last group.
void probeGspBar0RoSnapshot(u64 va_bar0, AppendFn append) {
    struct Reg { u32 off; const char* name; };
    static constexpr Reg kFuseRegs[] = {
        { 0x00820000u, "FUSE_CTRL" },
        { 0x0082074cu, "OPT_SECURE_GSP_DEBUG_DIS" },
        { 0x00820754u, "FUSE_PKC_GSP_ALGO_DIS" },
    };
    static constexpr Reg kPfbPlmRegs[] = {
        { 0x001fa7d8u, "PFB_MMU_PMU_PLM" },
        { 0x001fa7dcu, "PFB_MMU_SEC_PLM" },
        { 0x001fa7e0u, "PFB_MMU_NVDEC_PLM" },
        { 0x001fa7e4u, "PFB_MMU_NVENC_PLM" },
        { 0x001fa7e8u, "PFB_MMU_NVJPG_PLM" },
        { 0x001fa7ecu, "PFB_MMU_GSP_PLM" },
        { 0x001fa7f0u, "PFB_MMU_FECS_PLM" },
        { 0x001fa7f4u, "PFB_MMU_GPCCS_PLM" },
        { 0x001fa7f8u, "PFB_MMU_FBFALCON_PLM" },
    };
    static constexpr Reg kPfbVprRegs[] = {
        { 0x001fa800u, "PFB_MMU_VPR_MODE" },
        { 0x001fa814u, "PFB_MMU_WPR_ALLOW_READ" },
        { 0x001fa818u, "PFB_MMU_WPR_ALLOW_WRITE" },
    };
    // DMATRF offsets mirror the proven FECS falcon layout (kFecsDmatrf*),
    // shifted to the GSP falcon base.
    static constexpr Reg kGspFalconRegs[] = {
        { 0x0011010cu, "GSP_DMACTL" },
        { 0x00110110u, "GSP_DMATRF_BASE" },
        { 0x00110114u, "GSP_DMATRF_MOFFS" },
        { 0x00110118u, "GSP_DMATRF_CMD" },
        { 0x0011011cu, "GSP_DMATRF_FBOFFS" },
        { 0x00110120u, "GSP_XFER_STATUS" },
        { 0x00110124u, "GSP_DMA_124" },
        { 0x00110128u, "GSP_DMATRF_BASE1" },
        { 0x00110240u, "GSP_SCTL" },
        { 0x001103c4u, "GSP_RESET_PLM" },
        { 0x00110b84u, "GSP_PLM" },
        { 0x00110a00u, "GSP_SCHED_CTRL_A00" },
        { 0x00110a24u, "GSP_SCHED_A24" },
        { 0x00110a98u, "GSP_SCHED_A98" },
    };
    static constexpr Reg kPriscvRegs[] = {
        { 0x00111240u, "PRISCV_STATUS_240" },
        { 0x00111320u, "PRISCV_PLM_320" },
        { 0x00111324u, "PRISCV_PLM_324" },
        { 0x00111328u, "PRISCV_PLM_328" },
        { 0x00111380u, "PRISCV_BOOT_VEC_LO" },
        { 0x00111384u, "PRISCV_BOOT_VEC_HI" },
        { 0x00111388u, "PRISCV_CPUCTL" },
        { 0x0011165cu, "PRISCV_BR_RETCODE" },
        { 0x00111668u, "PRISCV_BCR_CTRL" },
        { 0x0011166cu, "PRISCV_BCR_DMACFG" },
        { 0x00111670u, "PRISCV_BCR_DMA_PKC_LO" },
        { 0x00111674u, "PRISCV_BCR_DMA_PKC_HI" },
        { 0x00111678u, "PRISCV_BCR_FMCCODE_LO" },
        { 0x0011167cu, "PRISCV_BCR_FMCCODE_HI" },
        { 0x00111680u, "PRISCV_BCR_FMCDATA_LO" },
        { 0x00111684u, "PRISCV_BCR_FMCDATA_HI" },
    };
    struct Group { const char* name; const Reg* regs; size_t count; };
    static constexpr Group kGroups[] = {
        { "GPU fuse",           kFuseRegs,    sizeof(kFuseRegs) / sizeof(kFuseRegs[0]) },
        { "PFB MMU client PLM", kPfbPlmRegs,  sizeof(kPfbPlmRegs) / sizeof(kPfbPlmRegs[0]) },
        { "PFB VPR/WPR",        kPfbVprRegs,  sizeof(kPfbVprRegs) / sizeof(kPfbVprRegs[0]) },
        { "GSP falcon DMA/PLM", kGspFalconRegs, sizeof(kGspFalconRegs) / sizeof(kGspFalconRegs[0]) },
        { "PRISCV PLM/BCR",     kPriscvRegs,  sizeof(kPriscvRegs) / sizeof(kPriscvRegs[0]) },
    };

    append("\n[GSP BAR0 SECURITY SNAPSHOT (mode 38, read-only, zero writes)]\n");
    Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };
    port.setVerbose(false);

    char line[192];
    u32 fuse_dbg = 0;
    u32 sched_gate = 0;
    u32 bcr_nonzero = 0;
    for (const Group& g : kGroups) {
        u32 blocked = 0;
        u32 nonzero = 0;
        std::snprintf(line, sizeof(line), "  -- %s (%u regs) --\n", g.name,
                      static_cast<unsigned>(g.count));
        append(line);
        for (size_t i = 0; i < g.count; i++) {
            const u32 value = port.readRaw(g.regs[i].off);
            const bool is_blocked = isBlocked(value);
            blocked += is_blocked;
            nonzero += !is_blocked && value != 0u;
            if (g.regs[i].off == 0x0082074cu)
                fuse_dbg = value;
            if (g.regs[i].off == 0x00110a00u)
                sched_gate = value;
            if (g.regs[i].off - 0x00111668u <= 0x00111684u - 0x00111668u && !is_blocked &&
                value != 0u)
                bcr_nonzero++;
            std::snprintf(line, sizeof(line), "  0x%08x %-24s = 0x%08x%s\n",
                          g.regs[i].off, g.regs[i].name, value,
                          is_blocked ? " BLOCKED" : "");
            append(line);
        }
        std::snprintf(line, sizeof(line), "  %s: %u readable, %u blocked, %u nonzero\n", g.name,
                      static_cast<unsigned>(g.count - blocked), blocked, nonzero);
        append(line);
        nvgpuAuditPublishSnapshot();
    }

    // Decision-gate notes: fuse state, scheduler command gate, boot words
    // retained in the BCR DMA registers.
    if (!isBlocked(fuse_dbg)) {
        std::snprintf(line, sizeof(line), "  fuse: OPT_SECURE_GSP_DEBUG_DIS bit0=%u -> %s\n",
                      fuse_dbg & 1u,
                      (fuse_dbg & 1u) ? "debug disabled (production)" : "debug enabled");
        append(line);
    }
    if (!isBlocked(sched_gate)) {
        std::snprintf(line, sizeof(line),
                      "  scheduler command gate (0x110a00 bit0)=%u\n", sched_gate & 1u);
        append(line);
    }
    std::snprintf(line, sizeof(line),
                  "  BCR 0x111668..0x111684: %u readable nonzero words (retained boot PAs?)\n",
                  bcr_nonzero);
    append(line);
    append("  FECS RESULT: OK (read-only snapshot finished)\n");
}

} // namespace nvgpu_audit
