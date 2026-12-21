#include <algorithm>
#include <array>
#include <cctype>
#include <climits>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr uint32_t kRamBase  = 0x08000000u;
constexpr uint32_t kRamSize  = 64u * 1024u * 1024u;
constexpr uint32_t kVramBase = 0x04000000u;
constexpr uint32_t kVramSize = 2u * 1024u * 1024u;
constexpr uint32_t kSpadBase = 0x00010000u;
constexpr uint32_t kSpadSize = 16u * 1024u;
constexpr uint32_t kExitSentinel = 0xDEADBEE0u;

struct StubTarget {
    std::string lib;
    uint32_t nid = 0;
};

struct LibSummary {
    std::string name;
    uint8_t verMajor = 0;
    uint8_t verMinor = 0;
    uint16_t count = 0;
    std::vector<std::pair<uint32_t, uint32_t>> nids; // (stubAddr, nid)
};

uint16_t readU16LE(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readU32LE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

std::string hex32(uint32_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << v;
    return oss.str();
}

std::string formatSize(uint32_t bytes) {
    std::ostringstream oss;
    if (bytes >= 1024u * 1024u) {
        oss << std::fixed << std::setprecision(2) << (bytes / (1024.0 * 1024.0)) << " MB";
    } else if (bytes >= 1024u) {
        oss << std::fixed << std::setprecision(1) << (bytes / 1024.0) << " KB";
    } else {
        oss << bytes << " B";
    }
    return oss.str();
}

bool readValidLibName(const uint8_t* buf, size_t size, uint32_t off, std::string& out) {
    if (off >= size) return false;
    size_t maxLen = std::min<size_t>(48, size - off);
    size_t i = 0;
    for (; i < maxLen; ++i) {
        uint8_t c = buf[off + i];
        if (c == 0) break;
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  (c == '_');
        if (!ok) return false;
    }
    if (i < 3 || i >= maxLen) return false;
    uint8_t first = buf[off];
    if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_')) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(buf + off), i);
    return true;
}

bool readModName(const uint8_t* buf, size_t size, uint32_t off, std::string& out) {
    if (static_cast<uint64_t>(off) + 52 > size) return false;
    if (buf[off + 31] != 0) return false;
    size_t i = 0;
    for (; i < 27; ++i) {
        uint8_t c = buf[off + 4 + i];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return false;
    }
    if (i < 2) return false;
    out.assign(reinterpret_cast<const char*>(buf + off + 4), i);
    return true;
}

struct PspMemory {
    std::vector<uint8_t> ram;
    std::vector<uint8_t> vram;
    std::vector<uint8_t> spad;

    PspMemory() : ram(kRamSize, 0), vram(kVramSize, 0), spad(kSpadSize, 0) {}

    uint8_t* translate(uint32_t addr, uint32_t len) {
        if (addr == 0) return nullptr;
        uint32_t m = addr & 0x1FFFFFFFu;
        if (m >= kRamBase) {
            uint32_t rel = m - kRamBase;
            if (rel <= kRamSize && len <= kRamSize - rel) return ram.data() + rel;
        }
        if (m >= kVramBase) {
            uint32_t rel = m - kVramBase;
            if (rel <= kVramSize && len <= kVramSize - rel) return vram.data() + rel;
        }
        if (m >= kSpadBase) {
            uint32_t rel = m - kSpadBase;
            if (rel <= kSpadSize && len <= kSpadSize - rel) return spad.data() + rel;
        }
        return nullptr;
    }

    bool readU8(uint32_t addr, uint8_t& out) {
        uint8_t* p = translate(addr, 1);
        if (!p) return false;
        out = *p;
        return true;
    }

    bool readU16(uint32_t addr, uint16_t& out) {
        if ((addr & 1u) != 0) return false;
        uint8_t* p = translate(addr, 2);
        if (!p) return false;
        out = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
        return true;
    }

    bool readU32(uint32_t addr, uint32_t& out) {
        if ((addr & 3u) != 0) return false;
        uint8_t* p = translate(addr, 4);
        if (!p) return false;
        out = readU32LE(p);
        return true;
    }

    bool writeU8(uint32_t addr, uint8_t v) {
        uint8_t* p = translate(addr, 1);
        if (!p) return false;
        *p = v;
        return true;
    }

    bool writeU16(uint32_t addr, uint16_t v) {
        if ((addr & 1u) != 0) return false;
        uint8_t* p = translate(addr, 2);
        if (!p) return false;
        p[0] = static_cast<uint8_t>(v & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        return true;
    }

    bool writeU32(uint32_t addr, uint32_t v) {
        if ((addr & 3u) != 0) return false;
        uint8_t* p = translate(addr, 4);
        if (!p) return false;
        p[0] = static_cast<uint8_t>(v & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        return true;
    }

    std::string tryReadCStr(uint32_t addr) {
        std::string s;
        for (size_t i = 0; i < 40; ++i) {
            uint8_t c = 0;
            if (!readU8(addr + static_cast<uint32_t>(i), c)) return "";
            if (c == 0) break;
            if (c < 0x20 || c > 0x7E) return "";
            s.push_back(static_cast<char>(c));
        }
        return (s.size() >= 2) ? s : "";
    }
};

std::string traceFirstBoot(
    const uint8_t* elfData, size_t elfSize,
    uint32_t e_entry, uint32_t p_offset, uint32_t p_vaddr,
    uint32_t p_filesz, uint32_t p_memsz, uint32_t gp,
    const std::unordered_map<uint32_t, StubTarget>& stubs) {

    std::ostringstream oss;
    oss << "\n=== BOOT TRACE (MIPS32 Allegrex) ===\n";

    PspMemory mem;
    if (p_filesz > p_memsz || static_cast<uint64_t>(p_offset) + p_filesz > elfSize) {
        oss << "Gagal load ph0: ukuran tidak valid.\n";
        return oss.str();
    }
    uint8_t* dst = mem.translate(p_vaddr, p_memsz);
    if (!dst) {
        oss << "Gagal load ph0: alamat " << hex32(p_vaddr) << " di luar RAM virtual.\n";
        return oss.str();
    }
    std::memcpy(dst, elfData + p_offset, p_filesz);

    // Dump 12 instruksi awal di entry point
    oss << "Instruksi awal di " << hex32(e_entry) << ":\n";
    for (uint32_t i = 0; i < 12; ++i) {
        uint32_t a = e_entry + i * 4u;
        uint32_t w = 0;
        if (!mem.readU32(a, w)) break;
        oss << "  " << hex32(a) << ": " << hex32(w) << "\n";
    }

    // Siapkan register & argumen _start
    std::array<uint32_t, 32> r{};
    uint32_t hi = 0, lo = 0;
    r[28] = gp;

    uint32_t endAddr = p_vaddr + p_memsz;
    uint32_t stackTop = (endAddr < 0x09E00000u) ? 0x09FFF000u : 0x0BFFF000u;
    const char* argStr = "disc0:/PSP_GAME/SYSDIR/EBOOT.BIN";
    uint32_t argLen = static_cast<uint32_t>(std::strlen(argStr) + 1);
    uint32_t argPtr = stackTop - 64u;
    uint8_t* argDst = mem.translate(argPtr, argLen);
    if (argDst) std::memcpy(argDst, argStr, argLen);

    r[29] = stackTop - 80u;
    r[4] = argLen;
    r[5] = argPtr;
    r[31] = kExitSentinel;

    uint32_t pc = e_entry;
    uint32_t npc = pc + 4u;

    constexpr uint64_t kMaxSteps = 15000000ULL;
    uint32_t stubCalls = 0;
    uint32_t lastStubAddr = 0;
    uint32_t sameStubStreak = 0;
    std::string stopReason = "batas langkah (15M instruksi)";

    oss << "\nJejak panggilan stub sce* (dry-run, $v0=0):\n";

    uint64_t step = 0;
    for (; step < kMaxSteps; ++step) {
        if (pc == kExitSentinel) {
            stopReason = "_start kembali ke sentinel ($ra)";
            break;
        }

        auto sit = stubs.find(pc);
        if (sit != stubs.end()) {
            ++stubCalls;
            if (pc == lastStubAddr) {
                ++sameStubStreak;
            } else {
                lastStubAddr = pc;
                sameStubStreak = 1;
            }
            if (stubCalls <= 35) {
                oss << "  [#" << stubCalls << " @" << step << "] "
                    << sit->second.lib << " NID=" << hex32(sit->second.nid)
                    << "\n    a0=" << hex32(r[4]);
                std::string s0 = mem.tryReadCStr(r[4]);
                if (!s0.empty()) oss << "(\"" << s0 << "\")";
                oss << " a1=" << hex32(r[5])
                    << " a2=" << hex32(r[6])
                    << " a3=" << hex32(r[7])
                    << " ra=" << hex32(r[31]) << "\n";
            }
            if (stubCalls >= 35 || sameStubStreak >= 6) {
                stopReason = (sameStubStreak >= 6)
                    ? "loop berulang pada stub yang sama"
                    : "mencapai 35 panggilan stub";
                break;
            }
            // Dry-run: kembalikan nilai 0 di $v0 dan lanjut ke $ra
            r[2] = 0;
            pc = r[31];
            npc = pc + 4u;
            continue;
        }

        uint32_t ins = 0;
        if (!mem.readU32(pc, ins)) {
            stopReason = "baca instruksi gagal di pc=" + hex32(pc);
            break;
        }

        uint32_t nextPc = npc;
        uint32_t nextNpc = npc + 4u;

        uint32_t op = (ins >> 26) & 0x3Fu;
        uint32_t rs = (ins >> 21) & 0x1Fu;
        uint32_t rt = (ins >> 16) & 0x1Fu;
        uint32_t rd = (ins >> 11) & 0x1Fu;
        uint32_t shamt = (ins >> 6) & 0x1Fu;
        uint32_t funct = ins & 0x3Fu;
        uint32_t uimm = ins & 0xFFFFu;
        int32_t simm = static_cast<int32_t>(static_cast<int16_t>(uimm));
        uint32_t target = ins & 0x03FFFFFFu;

        bool ok = true;
        switch (op) {
            case 0x00: { // SPECIAL
                switch (funct) {
                    case 0x00: r[rd] = r[rt] << shamt; break; // sll / nop
                    case 0x02: r[rd] = r[rt] >> shamt; break; // srl
                    case 0x03: r[rd] = static_cast<uint32_t>(static_cast<int32_t>(r[rt]) >> shamt); break; // sra
                    case 0x04: r[rd] = r[rt] << (r[rs] & 31u); break; // sllv
                    case 0x06: r[rd] = r[rt] >> (r[rs] & 31u); break; // srlv
                    case 0x07: r[rd] = static_cast<uint32_t>(static_cast<int32_t>(r[rt]) >> (r[rs] & 31u)); break; // srav
                    case 0x08: nextNpc = r[rs]; break; // jr
                    case 0x09: { uint32_t dstPc = r[rs]; r[rd] = pc + 8u; nextNpc = dstPc; break; } // jalr
                    case 0x0A: if (r[rt] == 0) r[rd] = r[rs]; break; // movz
                    case 0x0B: if (r[rt] != 0) r[rd] = r[rs]; break; // movn
                    case 0x0C:
                        stopReason = "SYSCALL code=" + hex32((ins >> 6) & 0xFFFFFu) + " di pc=" + hex32(pc);
                        ok = false;
                        break;
                    case 0x0D:
                        stopReason = "BREAK code=" + hex32((ins >> 6) & 0xFFFFFu) + " di pc=" + hex32(pc);
                        ok = false;
                        break;
                    case 0x0F: break; // sync
                    case 0x10: r[rd] = hi; break; // mfhi
                    case 0x11: hi = r[rs]; break; // mthi
                    case 0x12: r[rd] = lo; break; // mflo
                    case 0x13: lo = r[rs]; break; // mtlo
                    case 0x18: { // mult
                        int64_t p = static_cast<int64_t>(static_cast<int32_t>(r[rs])) *
                                    static_cast<int64_t>(static_cast<int32_t>(r[rt]));
                        lo = static_cast<uint32_t>(p & 0xFFFFFFFFULL);
                        hi = static_cast<uint32_t>((static_cast<uint64_t>(p) >> 32) & 0xFFFFFFFFULL);
                        break;
                    }
                    case 0x19: { // multu
                        uint64_t p = static_cast<uint64_t>(r[rs]) * static_cast<uint64_t>(r[rt]);
                        lo = static_cast<uint32_t>(p & 0xFFFFFFFFULL);
                        hi = static_cast<uint32_t>((p >> 32) & 0xFFFFFFFFULL);
                        break;
                    }
                    case 0x1A: { // div
                        int32_t a = static_cast<int32_t>(r[rs]);
                        int32_t b = static_cast<int32_t>(r[rt]);
                        if (b != 0) {
                            if (a == INT32_MIN && b == -1) {
                                lo = static_cast<uint32_t>(INT32_MIN);
                                hi = 0;
                            } else {
                                lo = static_cast<uint32_t>(a / b);
                                hi = static_cast<uint32_t>(a % b);
                            }
                        }
                        break;
                    }
                    case 0x1B: // divu
                        if (r[rt] != 0) { lo = r[rs] / r[rt]; hi = r[rs] % r[rt]; }
                        break;
                    case 0x20: case 0x21: r[rd] = r[rs] + r[rt]; break; // add/addu
                    case 0x22: case 0x23: r[rd] = r[rs] - r[rt]; break; // sub/subu
                    case 0x24: r[rd] = r[rs] & r[rt]; break; // and
                    case 0x25: r[rd] = r[rs] | r[rt]; break; // or
                    case 0x26: r[rd] = r[rs] ^ r[rt]; break; // xor
                    case 0x27: r[rd] = ~(r[rs] | r[rt]); break; // nor
                    case 0x2A: r[rd] = (static_cast<int32_t>(r[rs]) < static_cast<int32_t>(r[rt])) ? 1u : 0u; break; // slt
                    case 0x2B: r[rd] = (r[rs] < r[rt]) ? 1u : 0u; break; // sltu
                    default:
                        stopReason = "SPECIAL funct belum didukung: " + hex32(funct) + " ins=" + hex32(ins) + " pc=" + hex32(pc);
                        ok = false;
                        break;
                }
                break;
            }
            case 0x01: { // REGIMM
                uint32_t tgt = pc + 4u + static_cast<uint32_t>(simm << 2);
                switch (rt) {
                    case 0x00: if (static_cast<int32_t>(r[rs]) < 0) nextNpc = tgt; break;
                    case 0x01: if (static_cast<int32_t>(r[rs]) >= 0) nextNpc = tgt; break;
                    case 0x10: r[31] = pc + 8u; if (static_cast<int32_t>(r[rs]) < 0) nextNpc = tgt; break;
                    case 0x11: r[31] = pc + 8u; if (static_cast<int32_t>(r[rs]) >= 0) nextNpc = tgt; break;
                    default:
                        stopReason = "REGIMM rt belum didukung: " + hex32(rt) + " ins=" + hex32(ins) + " pc=" + hex32(pc);
                        ok = false;
                        break;
                }
                break;
            }
            case 0x02: nextNpc = ((pc + 4u) & 0xF0000000u) | (target << 2); break; // j
            case 0x03: r[31] = pc + 8u; nextNpc = ((pc + 4u) & 0xF0000000u) | (target << 2); break; // jal
            case 0x04: if (r[rs] == r[rt]) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); break; // beq
            case 0x05: if (r[rs] != r[rt]) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); break; // bne
            case 0x06: if (static_cast<int32_t>(r[rs]) <= 0) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); break; // blez
            case 0x07: if (static_cast<int32_t>(r[rs]) > 0) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); break; // bgtz
            case 0x08: case 0x09: r[rt] = r[rs] + static_cast<uint32_t>(simm); break; // addi/addiu
            case 0x0A: r[rt] = (static_cast<int32_t>(r[rs]) < simm) ? 1u : 0u; break; // slti
            case 0x0B: r[rt] = (r[rs] < static_cast<uint32_t>(simm)) ? 1u : 0u; break; // sltiu
            case 0x0C: r[rt] = r[rs] & uimm; break; // andi
            case 0x0D: r[rt] = r[rs] | uimm; break; // ori
            case 0x0E: r[rt] = r[rs] ^ uimm; break; // xori
            case 0x0F: r[rt] = uimm << 16; break; // lui
            case 0x14: if (r[rs] == r[rt]) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); else { nextPc = pc + 8u; nextNpc = pc + 12u; } break; // beql
            case 0x15: if (r[rs] != r[rt]) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); else { nextPc = pc + 8u; nextNpc = pc + 12u; } break; // bnel
            case 0x16: if (static_cast<int32_t>(r[rs]) <= 0) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); else { nextPc = pc + 8u; nextNpc = pc + 12u; } break; // blezl
            case 0x17: if (static_cast<int32_t>(r[rs]) > 0) nextNpc = pc + 4u + static_cast<uint32_t>(simm << 2); else { nextPc = pc + 8u; nextNpc = pc + 12u; } break; // bgtzl
            case 0x1F: { // SPECIAL3
                if (funct == 0x00) { // ext
                    uint32_t sz = rd + 1u;
                    uint32_t mask = (sz >= 32u) ? 0xFFFFFFFFu : ((1u << sz) - 1u);
                    r[rt] = (r[rs] >> shamt) & mask;
                } else if (funct == 0x04) { // ins
                    uint32_t sz = (rd >= shamt) ? (rd - shamt + 1u) : 1u;
                    uint32_t mask = (sz >= 32u) ? 0xFFFFFFFFu : ((1u << sz) - 1u);
                    r[rt] = (r[rt] & ~(mask << shamt)) | ((r[rs] & mask) << shamt);
                } else if (funct == 0x20 && shamt == 0x02) { // wsbh
                    uint32_t v = r[rt];
                    r[rd] = ((v & 0x00FF00FFu) << 8) | ((v & 0xFF00FF00u) >> 8);
                } else if (funct == 0x20 && shamt == 0x03) { // wsbw
                    uint32_t v = r[rt];
                    r[rd] = ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
                            ((v & 0x00FF0000u) >> 8)  | ((v & 0xFF000000u) >> 24);
                } else if (funct == 0x20 && shamt == 0x10) { // seb
                    r[rd] = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(r[rt] & 0xFFu)));
                } else if (funct == 0x20 && shamt == 0x18) { // seh
                    r[rd] = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(r[rt] & 0xFFFFu)));
                } else {
                    stopReason = "SPECIAL3 belum didukung: funct=" + hex32(funct) + " ins=" + hex32(ins) + " pc=" + hex32(pc);
                    ok = false;
                }
                break;
            }
            case 0x20: { uint8_t v = 0; if (!mem.readU8(r[rs] + simm, v)) { stopReason = "lb gagal @" + hex32(r[rs] + simm); ok = false; } else r[rt] = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(v))); break; }
            case 0x21: { uint16_t v = 0; if (!mem.readU16(r[rs] + simm, v)) { stopReason = "lh gagal @" + hex32(r[rs] + simm); ok = false; } else r[rt] = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(v))); break; }
            case 0x22: { // lwl
                uint32_t a = r[rs] + simm;
                uint32_t w = 0;
                if (!mem.readU32(a & ~3u, w)) { stopReason = "lwl gagal @" + hex32(a); ok = false; break; }
                uint32_t sh = a & 3u;
                if (sh == 0) r[rt] = (r[rt] & 0x00FFFFFFu) | (w << 24);
                else if (sh == 1) r[rt] = (r[rt] & 0x0000FFFFu) | (w << 16);
                else if (sh == 2) r[rt] = (r[rt] & 0x000000FFu) | (w << 8);
                else r[rt] = w;
                break;
            }
            case 0x23: { uint32_t v = 0; if (!mem.readU32(r[rs] + simm, v)) { stopReason = "lw gagal @" + hex32(r[rs] + simm); ok = false; } else r[rt] = v; break; }
            case 0x24: { uint8_t v = 0; if (!mem.readU8(r[rs] + simm, v)) { stopReason = "lbu gagal @" + hex32(r[rs] + simm); ok = false; } else r[rt] = v; break; }
            case 0x25: { uint16_t v = 0; if (!mem.readU16(r[rs] + simm, v)) { stopReason = "lhu gagal @" + hex32(r[rs] + simm); ok = false; } else r[rt] = v; break; }
            case 0x26: { // lwr
                uint32_t a = r[rs] + simm;
                uint32_t w = 0;
                if (!mem.readU32(a & ~3u, w)) { stopReason = "lwr gagal @" + hex32(a);
