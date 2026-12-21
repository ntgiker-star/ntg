#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

constexpr uint32_t kRamBase = 0x08000000u, kRamSize = 64u * 1024u * 1024u;
constexpr uint32_t kVramBase = 0x04000000u, kVramSize = 2u * 1024u * 1024u;
constexpr uint32_t kSpadBase = 0x00010000u, kSpadSize = 16u * 1024u;
constexpr uint32_t kExitSentinel = 0xDEADBEE0u;

struct StubTarget { std::string lib; uint32_t nid = 0; };
struct LibSummary {
    std::string name;
    uint8_t verMajor = 0, verMinor = 0;
    uint16_t count = 0;
    std::vector<std::pair<uint32_t, uint32_t>> nids;
};

uint16_t r16(const uint8_t* p) { return uint16_t(p[0]) | (uint16_t(p[1]) << 8); }
uint32_t r32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
std::string hex32(uint32_t v) {
    std::ostringstream o;
    o << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << v;
    return o.str();
}
std::string fmtSize(uint32_t b) {
    std::ostringstream o;
    if (b >= 1048576u) o << std::fixed << std::setprecision(2) << (b / 1048576.0) << " MB";
    else if (b >= 1024u) o << std::fixed << std::setprecision(1) << (b / 1024.0) << " KB";
    else o << b << " B";
    return o.str();
}
bool readLibName(const uint8_t* buf, size_t sz, uint32_t off, std::string& out) {
    if (off >= sz) return false;
    size_t maxL = std::min<size_t>(48, sz - off), i = 0;
    for (; i < maxL; ++i) {
        uint8_t c = buf[off + i];
        if (!c) break;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
    }
    uint8_t f = buf[off];
    if (i < 3 || i >= maxL || !((f >= 'A' && f <= 'Z') || (f >= 'a' && f <= 'z') || f == '_')) return false;
    out.assign(reinterpret_cast<const char*>(buf + off), i);
    return true;
}
bool readModName(const uint8_t* buf, size_t sz, uint32_t off, std::string& out) {
    if (uint64_t(off) + 52 > sz || buf[off + 31] != 0) return false;
    size_t i = 0;
    for (; i < 27; ++i) {
        uint8_t c = buf[off + 4 + i];
        if (!c) break;
        if (c < 0x20 || c > 0x7E) return false;
    }
    if (i < 2) return false;
    out.assign(reinterpret_cast<const char*>(buf + off + 4), i);
    return true;
}

struct PspMemory {
    std::vector<uint8_t> ram, vram, spad;
    uint32_t nullStores = 0;
    PspMemory() : ram(kRamSize, 0), vram(kVramSize, 0), spad(kSpadSize, 0) {}
    uint8_t* tr(uint32_t a, uint32_t len) {
        if (!a) return nullptr;
        uint32_t m = a & 0x1FFFFFFFu;
        if (m >= kRamBase && m - kRamBase <= kRamSize && len <= kRamSize - (m - kRamBase)) return ram.data() + (m - kRamBase);
        if (m >= kVramBase && m - kVramBase <= kVramSize && len <= kVramSize - (m - kVramBase)) return vram.data() + (m - kVramBase);
        if (m >= kSpadBase && m - kSpadBase <= kSpadSize && len <= kSpadSize - (m - kSpadBase)) return spad.data() + (m - kSpadBase);
        return nullptr;
    }
    bool ru8(uint32_t a, uint8_t& v) { auto* p = tr(a, 1); if (!p) return false; v = *p; return true; }
    bool ru16(uint32_t a, uint16_t& v) { if (a & 1u) return false; auto* p = tr(a, 2); if (!p) return false; v = r16(p); return true; }
    bool ru32(uint32_t a, uint32_t& v) { if (a & 3u) return false; auto* p = tr(a, 4); if (!p) return false; v = r32(p); return true; }
    bool wu8(uint32_t a, uint8_t v) { auto* p = tr(a, 1); if (!p) return false; *p = v; return true; }
    bool wu16(uint32_t a, uint16_t v) {
        if (a & 1u) return false;
        auto* p = tr(a, 2); if (!p) return false;
        p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); return true;
    }
    bool wu32(uint32_t a, uint32_t v) {
        if (a & 3u) return false;
        auto* p = tr(a, 4); if (!p) return false;
        p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24); return true;
    }
    std::string cstr(uint32_t a) {
        std::string s;
        for (uint32_t i = 0; i < 40; ++i) {
            uint8_t c = 0;
            if (!ru8(a + i, c)) return "";
            if (!c) break;
            if (c < 0x20 || c > 0x7E) return "";
            s.push_back(char(c));
        }
        return s.size() >= 2 ? s : "";
    }
};

std::string traceFirstBoot(
    const uint8_t* elfData, size_t elfSize, uint32_t e_entry,
    uint32_t p_offset, uint32_t p_vaddr, uint32_t p_filesz, uint32_t p_memsz,
    uint32_t gp, const std::unordered_map<uint32_t, StubTarget>& stubs) {

    std::ostringstream o;
    o << "\n=== BOOT TRACE (MIPS32 Allegrex) ===\n";
    PspMemory mem;
    if (p_filesz > p_memsz || uint64_t(p_offset) + p_filesz > elfSize) return o.str() + "Gagal load ph0: ukuran tidak valid.\n";
    uint8_t* dst = mem.tr(p_vaddr, p_memsz);
    if (!dst) return o.str() + "Gagal load ph0: " + hex32(p_vaddr) + " di luar RAM.\n";
    std::memcpy(dst, elfData + p_offset, p_filesz);

    o << "Instruksi awal di " << hex32(e_entry) << ":\n";
    for (uint32_t i = 0; i < 12; ++i) {
        uint32_t a = e_entry + i * 4u, w = 0;
        if (!mem.ru32(a, w)) break;
        o << "  " << hex32(a) << ": " << hex32(w) << "\n";
    }

    std::array<uint32_t, 32> r{};
    std::array<float, 32> fpr{};
    uint32_t fcr31 = 0;
    uint32_t hi = 0, lo = 0;
    r[28] = gp;
    uint32_t endAddr = p_vaddr + p_memsz;
    uint32_t stackTop = (endAddr < 0x09E00000u) ? 0x09FFF000u : 0x0BFFF000u;
    const char* argStr = "disc0:/PSP_GAME/SYSDIR/EBOOT.BIN";
    uint32_t argLen = uint32_t(std::strlen(argStr) + 1);
    uint32_t argPtr = stackTop - 64u;
    if (auto* ad = mem.tr(argPtr, argLen)) std::memcpy(ad, argStr, argLen);
    r[29] = stackTop - 80u; r[4] = argLen; r[5] = argPtr; r[31] = kExitSentinel;

    uint32_t pc = e_entry, npc = pc + 4u, stubCalls = 0, loggedStubs = 0, lastStub = 0, streak = 0;
    uint32_t pendingEntry = 0, pendingStack = 0x8000u, lastThreadId = 0;
    uint32_t heapNext = (p_vaddr + p_memsz + 0xFFFFu) & ~0xFFFFu;
    std::unordered_map<uint32_t, uint32_t> memBlocks;
    std::unordered_map<uint32_t, uint32_t> nidCounts;
    uint32_t nextMemId = 1;
    uint32_t nextMutexId = 1;
    uint32_t nextTimerId = 1;
    uint32_t savedIntr = 1;
    constexpr uint32_t kMaxLoggedStubs = 200u;
    constexpr uint32_t kMaxTotalStubCalls = 2000u;
    constexpr uint64_t kMaxSteps = 15000000ULL;
    std::string stop = "batas langkah (15M instruksi)";
    o << "\nJejak panggilan stub sce* (HLE tahap 4):\n";

    uint64_t step = 0;
    for (; step < kMaxSteps; ++step) {
        if (pc == kExitSentinel) { stop = "_start kembali ke sentinel ($ra)"; break; }
        auto sit = stubs.find(pc);
        if (sit != stubs.end()) {
            ++stubCalls;
            uint32_t nid = sit->second.nid;
            uint32_t& cnt = nidCounts[nid];
            ++cnt;
            streak = (pc == lastStub) ? (streak + 1) : (lastStub = pc, 1);

            bool isNoiseLoop = (nid == 0x94AA61EEu || nid == 0x20FFF560u || nid == 0x71BC9871u) && cnt > 6u;
            if (!isNoiseLoop && loggedStubs < kMaxLoggedStubs) {
                ++loggedStubs;
                o << "  [#" << stubCalls << " @" << step << "] " << sit->second.lib << " NID=" << hex32(nid) << "\n    a0=" << hex32(r[4]);
                auto s0 = mem.cstr(r[4]);
                if (!s0.empty()) o << "(\"" << s0 << "\")";
                o << " a1=" << hex32(r[5]) << " a2=" << hex32(r[6]) << " a3=" << hex32(r[7]) << " ra=" << hex32(r[31]) << "\n";
            }
            if (stubCalls >= kMaxTotalStubCalls || streak >= 12) {
                stop = (streak >= 12) ? "loop berulang pada stub yang sama" : "mencapai 2000 panggilan stub";
                break;
            }
            uint32_t ret = 0;
            if (nid == 0x446D8DE6u) { // sceKernelCreateThread
                pendingEntry = r[5];
                pendingStack = r[7] ? r[7] : 0x8000u;
                lastThreadId = 1;
                ret = lastThreadId;
            } else if (nid == 0xF475845Du && r[4] == lastThreadId && pendingEntry) { // sceKernelStartThread
                o << "    --> LOMPAT KE user_main @ " << hex32(pendingEntry) << "\n";
                uint32_t newSp = stackTop - 0x10000u;
                r[29] = newSp; r[4] = r[5]; r[5] = r[6]; r[31] = kExitSentinel;
                pc = pendingEntry; npc = pc + 4u;
                pendingEntry = 0;
                continue;
            } else if (nid == 0x237DBD4Fu) { // sceKernelAllocPartitionMemory
                uint32_t reqSize = (r[7] + 0xFFu) & ~0xFFu;
                if (heapNext + reqSize <= kRamBase + kRamSize) {
                    uint32_t id = nextMemId++;
                    memBlocks[id] = heapNext;
                    if (loggedStubs <= kMaxLoggedStubs) {
                        o << "    --> ALLOC id=" << id << " addr=" << hex32(heapNext) << " size=" << hex32(reqSize) << "\n";
                    }
                    heapNext += reqSize;
                    ret = id;
                } else {
                    ret = 0x800200D9u;
                }
            } else if (nid == 0x9D9A5BA1u) { // sceKernelGetBlockHeadAddr
                auto it = memBlocks.find(r[4]);
                ret = (it != memBlocks.end()) ? it->second : 0;
            } else if (nid == 0x092968F4u) { // sceKernelCpuSuspendIntr
                ret = savedIntr;
                savedIntr = 0;
            } else if (nid == 0x5F10D406u) { // sceKernelCpuResumeIntr
                savedIntr = r[4];
                ret = 0;
            } else if (nid == 0xB7D098C6u) { // sceKernelCreateMutex
                ret = nextMutexId++;
            } else if (nid == 0x94AA61EEu) { // sceKernelDelayThread / wait
                ret = 0;
            } else if (nid == 0x20FFF560u) { // sceKernelCreateVTimer
                ret = nextTimerId++;
            } else if (nid == 0x71BC9871u) { // sceKernelStartVTimer
                ret = 0;
            }
            r[2] = ret; pc = r[31]; npc = pc + 4u;
            continue;
        }

        uint32_t ins = 0;
        if (!mem.ru32(pc, ins)) { stop = "baca instruksi gagal di pc=" + hex32(pc); break; }
        uint32_t nextPc = npc, nextNpc = npc + 4u;
        uint32_t op = (ins >> 26) & 0x3Fu, rs = (ins >> 21) & 0x1Fu, rt = (ins >> 16) & 0x1Fu;
        uint32_t rd = (ins >> 11) & 0x1Fu, sh = (ins >> 6) & 0x1Fu, fn = ins & 0x3Fu;
        uint32_t uimm = ins & 0xFFFFu;
        int32_t simm = int32_t(int16_t(uimm));
        uint32_t ea = r[rs] + uint32_t(simm);
        uint32_t btgt = pc + 4u + (uint32_t(simm) << 2);
        uint32_t jtgt = ((pc + 4u) & 0xF0000000u) | ((ins & 0x03FFFFFFu) << 2);
        bool ok = true;
        
                switch (op) {
            case 0x00:
                switch (fn) {
                    case 0x00: r[rd] = r[rt] << sh; break;
                    case 0x02: r[rd] = r[rt] >> sh; break;
                    case 0x03: r[rd] = uint32_t(int32_t(r[rt]) >> sh); break;
                    case 0x04: r[rd] = r[rt] << (r[rs] & 31u); break;
                    case 0x06: r[rd] = r[rt] >> (r[rs] & 31u); break;
                    case 0x07: r[rd] = uint32_t(int32_t(r[rt]) >> (r[rs] & 31u)); break;
                    case 0x08: nextNpc = r[rs]; break;
                    case 0x09: { uint32_t d = r[rs]; r[rd] = pc + 8u; nextNpc = d; break; }
                    case 0x0A: if (!r[rt]) r[rd] = r[rs]; break; // MOVZ
                    case 0x0B: if (r[rt]) r[rd] = r[rs]; break;  // MOVN
                    case 0x0C: stop = "SYSCALL code=" + hex32((ins >> 6) & 0xFFFFFu) + " pc=" + hex32(pc); ok = false; break;
                    case 0x0D: stop = "BREAK code=" + hex32((ins >> 6) & 0xFFFFFu) + " pc=" + hex32(pc); ok = false; break;
                    case 0x0F: break;
                    case 0x10: r[rd] = hi; break;
                    case 0x11: hi = r[rs]; break;
                    case 0x12: r[rd] = lo; break;
                    case 0x13: lo = r[rs]; break;
                    case 0x18: { int64_t p = int64_t(int32_t(r[rs])) * int64_t(int32_t(r[rt])); lo = uint32_t(p); hi = uint32_t(uint64_t(p) >> 32); break; }
                    case 0x19: { uint64_t p = uint64_t(r[rs]) * uint64_t(r[rt]); lo = uint32_t(p); hi = uint32_t(p >> 32); break; }
                    case 0x1A: {
                        int32_t a = int32_t(r[rs]), b = int32_t(r[rt]);
                        if (b) { lo = (a == INT32_MIN && b == -1) ? uint32_t(INT32_MIN) : uint32_t(a / b); hi = (a == INT32_MIN && b == -1) ? 0u : uint32_t(a % b); }
                        break;
                    }
                    case 0x1B: if (r[rt]) { lo = r[rs] / r[rt]; hi = r[rs] % r[rt]; } break;
                    case 0x20: case 0x21: r[rd] = r[rs] + r[rt]; break;
                    case 0x22: case 0x23: r[rd] = r[rs] - r[rt]; break;
                    case 0x24: r[rd] = r[rs] & r[rt]; break;
                    case 0x25: r[rd] = r[rs] | r[rt]; break;
                    case 0x26: r[rd] = r[rs] ^ r[rt]; break;
                    case 0x27: r[rd] = ~(r[rs] | r[rt]); break;
                    case 0x2A: r[rd] = (int32_t(r[rs]) < int32_t(r[rt])) ? 1u : 0u; break;
                    case 0x2B: r[rd] = (r[rs] < r[rt]) ? 1u : 0u; break;
                    case 0x2C: r[rd] = (int32_t(r[rs]) > int32_t(r[rt])) ? r[rs] : r[rt]; break; // Allegrex MAX
                    case 0x2D: r[rd] = (int32_t(r[rs]) < int32_t(r[rt])) ? r[rs] : r[rt]; break; // Allegrex MIN
                    default: stop = "SPECIAL fn=" + hex32(fn) + " ins=" + hex32(ins) + " pc=" + hex32(pc); ok = false; break;
                }
                break;
            case 0x01:
                switch (rt) {
                    case 0x00: if (int32_t(r[rs]) < 0) nextNpc = btgt; break;
                    case 0x01: if (int32_t(r[rs]) >= 0) nextNpc = btgt; break;
                    case 0x02: if (int32_t(r[rs]) < 0) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
                    case 0x03: if (int32_t(r[rs]) >= 0) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
                    case 0x10: r[31] = pc + 8u; if (int32_t(r[rs]) < 0) nextNpc = btgt; break;
                    case 0x11: r[31] = pc + 8u; if (int32_t(r[rs]) >= 0) nextNpc = btgt; break;
                    case 0x12: r[31] = pc + 8u; if (int32_t(r[rs]) < 0) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
                    case 0x13: r[31] = pc + 8u; if (int32_t(r[rs]) >= 0) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
                    default: stop = "REGIMM rt=" + hex32(rt) + " ins=" + hex32(ins) + " pc=" + hex32(pc); ok = false; break;
                }
                break;
            case 0x02: nextNpc = jtgt; break;
            case 0x03: r[31] = pc + 8u; nextNpc = jtgt; break;
            case 0x04: if (r[rs] == r[rt]) nextNpc = btgt; break;
            case 0x05: if (r[rs] != r[rt]) nextNpc = btgt; break;
            case 0x06: if (int32_t(r[rs]) <= 0) nextNpc = btgt; break;
            case 0x07: if (int32_t(r[rs]) > 0) nextNpc = btgt; break;
            case 0x08: case 0x09: r[rt] = ea; break;
            case 0x0A: r[rt] = (int32_t(r[rs]) < simm) ? 1u : 0u; break;
            case 0x0B: r[rt] = (r[rs] < uint32_t(simm)) ? 1u : 0u; break;
            case 0x0C: r[rt] = r[rs] & uimm; break;
            case 0x0D: r[rt] = r[rs] | uimm; break;
            case 0x0E: r[rt] = r[rs] ^ uimm; break;
            case 0x0F: r[rt] = uimm << 16; break;
            case 0x11: { // COP1 (FPU) minimal
                if (rs == 0x00) { // MFC1
                    uint32_t bits = 0; std::memcpy(&bits, &fpr[rd], 4); r[rt] = bits;
                } else if (rs == 0x04) { // MTC1
                    std::memcpy(&fpr[rd], &r[rt], 4);
                } else if (rs == 0x02) { // CFC1
                    r[rt] = (rd == 31) ? fcr31 : 0;
                } else if (rs == 0x06) { // CTC1
                    if (rd == 31) fcr31 = r[rt];
                } else if (rs == 0x08) { // BC1F/BC1T
                    bool cc = (fcr31 & (1u << 23)) != 0;
                    bool take = (rt & 1u) ? cc : !cc;
                    if (take) nextNpc = btgt;
                } else if (rs == 0x10) { // S format
                    uint32_t fd = sh, fs = rd, ft = rt;
                    switch (fn) {
                        case 0x00: fpr[fd] = fpr[fs] + fpr[ft]; break;
                        case 0x01: fpr[fd] = fpr[fs] - fpr[ft]; break;
                        case 0x02: fpr[fd] = fpr[fs] * fpr[ft]; break;
                        case 0x03: fpr[fd] = (fpr[ft] != 0.0f) ? (fpr[fs] / fpr[ft]) : 0.0f; break;
                        case 0x06: fpr[fd] = fpr[fs]; break;
                        case 0x07: fpr[fd] = -fpr[fs]; break;
                        case 0x0D: { int32_t iv = int32_t(fpr[fs]); std::memcpy(&fpr[fd], &iv, 4); break; }
                        default: break;
                    }
                } else if (rs == 0x14) { // W format (CVT.S.W)
                    uint32_t fd = sh, fs = rd;
                    if (fn == 0x20) {
                        int32_t iv = 0; std::memcpy(&iv, &fpr[fs], 4);
                        fpr[fd] = float(iv);
                    }
                }
                break;
            }
            case 0x14: if (r[rs] == r[rt]) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
            case 0x15: if (r[rs] != r[rt]) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
            case 0x16: if (int32_t(r[rs]) <= 0) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
            case 0x17: if (int32_t(r[rs]) > 0) nextNpc = btgt; else { nextPc = pc + 8u; nextNpc = pc + 12u; } break;
            case 0x1F:
                if (fn == 0x00) {
                    uint32_t sz = rd + 1u, mask = sz >= 32u ? 0xFFFFFFFFu : ((1u << sz) - 1u);
                    r[rt] = (r[rs] >> sh) & mask;
                } else if (fn == 0x04) {
                    uint32_t sz = rd >= sh ? (rd - sh + 1u) : 1u, mask = sz >= 32u ? 0xFFFFFFFFu : ((1u << sz) - 1u);
                    r[rt] = (r[rt] & ~(mask << sh)) | ((r[rs] & mask) << sh);
                } else if (fn == 0x20 && sh == 0x02) {
                    uint32_t v = r[rt]; r[rd] = ((v & 0x00FF00FFu) << 8) | ((v & 0xFF00FF00u) >> 8);
                } else if (fn == 0x20 && sh == 0x03) {
                    uint32_t v = r[rt]; r[rd] = (v << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
                } else if (fn == 0x20 && sh == 0x10) {
                    r[rd] = uint32_t(int32_t(int8_t(r[rt] & 0xFFu)));
                } else if (fn == 0x20 && sh == 0x18) {
                    r[rd] = uint32_t(int32_t(int16_t(r[rt] & 0xFFFFu)));
                } else { stop = "SPECIAL3 fn=" + hex32(fn) + " ins=" + hex32(ins) + " pc=" + hex32(pc); ok = false; }
                break;
            case 0x20: { uint8_t v = 0; if (!mem.ru8(ea, v)) { stop = "lb @" + hex32(ea); ok = false; } else r[rt] = uint32_t(int32_t(int8_t(v))); break; }
            case 0x21: { uint16_t v = 0; if (!mem.ru16(ea, v)) { stop = "lh @" + hex32(ea); ok = false; } else r[rt] = uint32_t(int32_t(int16_t(v))); break; }
            case 0x22: {
                uint32_t w = 0, m = ea & 3u;
                if (!mem.ru32(ea & ~3u, w)) { stop = "lwl @" + hex32(ea); ok = false; break; }
                r[rt] = m == 0 ? ((r[rt] & 0x00FFFFFFu) | (w << 24)) : m == 1 ? ((r[rt] & 0x0000FFFFu) | (w << 16)) : m == 2 ? ((r[rt] & 0x000000FFu) | (w << 8)) : w;
                break;
            }
            case 0x23: { uint32_t v = 0; if (!mem.ru32(ea, v)) { stop = "lw @" + hex32(ea); ok = false; } else r[rt] = v; break; }
            case 0x24: { uint8_t v = 0; if (!mem.ru8(ea, v)) { stop = "lbu @" + hex32(ea); ok = false; } else r[rt] = v; break; }
            case 0x25: { uint16_t v = 0; if (!mem.ru16(ea, v)) { stop = "lhu @" + hex32(ea); ok = false; } else r[rt] = v; break; }
            case 0x26: {
                uint32_t w = 0, m = ea & 3u;
                if (!mem.ru32(ea & ~3u, w)) { stop = "lwr @" + hex32(ea); ok = false; break; }
                r[rt] = m == 0 ? w : m == 1 ? ((r[rt] & 0xFF000000u) | (w >> 8)) : m == 2 ? ((r[rt] & 0xFFFF0000u) | (w >> 16)) : ((r[rt] & 0xFFFFFF00u) | (w >> 24));
                break;
            }
            case 0x28:
                if (ea < 0x00010000u) {
                    if (mem.nullStores < 10) o << "  [NULL_STORE sb @" << hex32(ea) << " pc=" << hex32(pc) << "]\n";
                    ++mem.nullStores;
                } else if (!mem.wu8(ea, uint8_t(r[rt]))) { stop = "sb @" + hex32(ea); ok = false; }
                break;
            case 0x29:
                if (ea < 0x00010000u) {
                    if (mem.nullStores < 10) o << "  [NULL_STORE sh @" << hex32(ea) << " pc=" << hex32(pc) << "]\n";
                    ++mem.nullStores;
                } else if (!mem.wu16(ea, uint16_t(r[rt]))) { stop = "sh @" + hex32(ea); ok = false; }
                break;
            case 0x2A: {
                uint32_t w = 0, al = ea & ~3u, m = ea & 3u;
                if (!mem.ru32(al, w)) { stop = "swl @" + hex32(ea); ok = false; break; }
                w = m == 0 ? ((w & 0xFFFFFF00u) | (r[rt] >> 24)) : m == 1 ? ((w & 0xFFFF0000u) | (r[rt] >> 16)) : m == 2 ? ((w & 0xFF000000u) | (r[rt] >> 8)) : r[rt];
                mem.wu32(al, w); break;
            }
            case 0x2B:
                if (ea < 0x00010000u) {
                    if (mem.nullStores < 10) o << "  [NULL_STORE sw @" << hex32(ea) << " val=" << hex32(r[rt]) << " pc=" << hex32(pc) << "]\n";
                    ++mem.nullStores;
                } else if (!mem.wu32(ea, r[rt])) { stop = "sw @" + hex32(ea); ok = false; }
                break;
            case 0x2E: {
                uint32_t w = 0, al = ea & ~3u, m = ea & 3u;
                if (!mem.ru32(al, w)) { stop = "swr @" + hex32(ea); ok = false; break; }
                w = m == 0 ? r[rt] : m == 1 ? ((w & 0x000000FFu) | (r[rt] << 8)) : m == 2 ? ((w & 0x0000FFFFu) | (r[rt] << 16)) : ((w & 0x00FFFFFFu) | (r[rt] << 24));
                mem.wu32(al, w); break;
            }
            case 0x2F: break;
            case 0x31: { // LWC1
                uint32_t v = 0;
                if (!mem.ru32(ea, v)) { stop = "lwc1 @" + hex32(ea); ok = false; }
                else std::memcpy(&fpr[rt], &v, 4);
                break;
            }
            case 0x39: { // SWC1
                uint32_t v = 0; std::memcpy(&v, &fpr[rt], 4);
                if (ea < 0x00010000u) {
                    if (mem.nullStores < 10) o << "  [NULL_STORE swc1 @" << hex32(ea) << " pc=" << hex32(pc) << "]\n";
                    ++mem.nullStores;
                } else if (!mem.wu32(ea, v)) { stop = "swc1 @" + hex32(ea); ok = false; }
                break;
            }
            default: stop = "Opcode op=" + hex32(op) + " ins=" + hex32(ins) + " pc=" + hex32(pc); ok = false; break;
        }
        r[0] = 0;
        if (!ok) break;
        pc = nextPc; npc = nextNpc;
    }

    if (!stubCalls) o << "  (belum sampai panggilan stub sce*)\n";
    if (!nidCounts.empty()) {
        o << "Ringkasan panggilan berulang:\n";
        std::vector<std::pair<uint32_t, uint32_t>> sorted(nidCounts.begin(), nidCounts.end());
        std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
        for (size_t i = 0; i < std::min<size_t>(sorted.size(), 8u); ++i) {
            o << "  NID " << hex32(sorted[i].first) << " : " << sorted[i].second << "x\n";
        }
    }
    o << "Berhenti di langkah " << step << ": " << stop << " (stubCalls=" << stubCalls << ", nullStores=" << mem.nullStores << ")\n";
    o << "Register akhir: pc=" << hex32(pc) << " sp=" << hex32(r[29]) << " gp=" << hex32(r[28]) << " ra=" << hex32(r[31]) << "\n";
    return o.str();
}

} // namespace

std::string inspectAndTraceElf(const uint8_t* data, size_t size) {
    if (size < 0x34) return "EBOOT.BIN terlalu kecil.\n";
    if (data[0] == '~' && data[1] == 'P' && data[2] == 'S' && data[3] == 'P') return "EBOOT.BIN masih terenkripsi (~PSP).\n";
    if (!(data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' && data[4] == 1 && data[5] == 1)) return "EBOOT.BIN bukan ELF32 LE.\n";

    uint32_t e_entry = r32(data + 0x18), e_phoff = r32(data + 0x1C);
    uint16_t e_phentsize = r16(data + 0x2A), e_phnum = r16(data + 0x2C);
    std::ostringstream h;
    h << "\n=== EBOOT.BIN (" << fmtSize(uint32_t(size)) << ") ===\nentry=" << hex32(e_entry) << " ph=" << e_phnum << "\n";
    if (!e_phnum || e_phentsize < 32 || uint64_t(e_phoff) + e_phentsize > size) return h.str() + "Program Header tidak valid.\n";

    const uint8_t* ph = data + e_phoff;
    uint32_t p_off = r32(ph + 4), p_va = r32(ph + 8), p_pa = r32(ph + 12), p_fsz = r32(ph + 16), p_msz = r32(ph + 20);
    h << "ph0: off=" << hex32(p_off) << " vaddr=" << hex32(p_va) << "\n     paddr=" << hex32(p_pa)
      << "\n     filesz=" << hex32(p_fsz) << " (" << fmtSize(p_fsz) << ")\n     memsz =" << hex32(p_msz) << " (" << fmtSize(p_msz) << ")\n";

    auto v2o = [&](uint32_t a, uint32_t sz, uint32_t& out) -> bool {
        if (a < p_va) return false;
        uint64_t rel = uint64_t(a - p_va), fo = uint64_t(p_off) + rel;
        if (rel + sz > p_fsz || fo + sz > size) return false;
        out = uint32_t(fo); return true;
    };

    uint32_t gp = 0;
    std::vector<LibSummary> libs;
    std::unordered_map<uint32_t, StubTarget> stubMap;
    std::vector<uint32_t> cands;
    uint32_t paM = p_pa & 0x7FFFFFFFu, paV = 0;
    if (paM >= p_off && uint64_t(paM) + 52 <= size) cands.push_back(paM);
    if (v2o(p_pa, 52, paV)) cands.push_back(paV);

    for (uint32_t mOff : cands) {
        std::string name;
        if (!readModName(data, size, mOff, name)) continue;
        uint32_t mGp = r32(data + mOff + 32), eTop = r32(data + mOff + 36), eEnd = r32(data + mOff + 40);
        uint32_t sTop = r32(data + mOff + 44), sEnd = r32(data + mOff + 48), tmp = 0;
        if ((sTop & 3u) || (sEnd & 3u) || sEnd < sTop || sEnd - sTop > 0x20000u || eEnd < eTop) continue;
        if (sEnd > sTop && !v2o(sTop, sEnd - sTop, tmp)) continue;
        gp = mGp;
        h << "Module: " << name << " | gp=" << hex32(gp) << "\n        stub=" << hex32(sTop) << "-" << hex32(sEnd) << "\n";
        for (uint32_t cur = sTop; cur + 20u <= sEnd;) {
            uint32_t cOff = 0;
            if (!v2o(cur, 20u, cOff)) break;
            uint32_t namePtr = r32(data + cOff), nidPtr = r32(data + cOff + 12), stubPtr = r32(data + cOff + 16);
            uint8_t lMin = data[cOff + 4], lMaj = data[cOff + 5], lenW = data[cOff + 8];
            uint16_t cnt = r16(data + cOff + 10);
            if (lenW < 5 || lenW > 8) break;
            uint32_t nOff = 0, nidOff = 0;
            std::string libName = "(?)";
            if (v2o(namePtr, 1, nOff)) readLibName(data, size, nOff, libName);
            LibSummary ls{libName, lMaj, lMin, cnt, {}};
            if (cnt && cnt <= 512 && v2o(nidPtr, uint32_t(cnt) * 4u, nidOff)) {
                for (uint16_t i = 0; i < cnt; ++i) {
                    uint32_t nid = r32(data + nidOff + i * 4u), sa = stubPtr + uint32_t(i) * 8u;
                    ls.nids.emplace_back(sa, nid);
                    stubMap[sa] = StubTarget{libName, nid};
                }
            }
            libs.push_back(std::move(ls));
            cur += uint32_t(lenW) * 4u;
        }
        break;
    }

    std::string trOut = traceFirstBoot(data, size, e_entry, p_off, p_va, p_fsz, p_msz, gp, stubMap);
    std::ostringstream no;
    no << "\n=== DAFTAR NID LENGKAP (" << libs.size() << " lib, " << stubMap.size() << " stub) ===\n";
    for (const auto& l : libs) {
        no << "[" << l.name << "] (" << l.count << ")\n";
        for (const auto& p : l.nids) no << "  " << hex32(p.first) << " -> " << hex32(p.second) << "\n";
    }
    return h.str() + trOut + no.str();
}
// END_OF_PSP_BOOT_CPP

