#include <jni.h>
#include <sys/types.h>
#include <unistd.h>
#include <android/log.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PSPPort", __VA_ARGS__)

namespace {

constexpr uint32_t kSectorSize = 2048;

struct IsoEntry {
    uint32_t lba = 0;
    uint32_t size = 0;
    bool isDir = false;
    bool found = false;
};

struct StubLibInfo {
    std::string name;
    uint8_t verMajor = 0;
    uint8_t verMinor = 0;
    uint16_t stubCount = 0;
    uint32_t vaddr = 0;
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

bool readAll(int fd, void* dst, size_t len, uint64_t offset) {
    auto* out = static_cast<uint8_t*>(dst);
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, out + done, len - done, static_cast<off_t>(offset + done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

std::string normalizeIsoName(const uint8_t* id, uint8_t idLen) {
    std::string name(reinterpret_cast<const char*>(id), idLen);
    size_t semi = name.find(';');
    if (semi != std::string::npos) {
        name.resize(semi);
    }
    for (char& c : name) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return name;
}

IsoEntry findInDir(int fd, uint32_t dirLba, uint32_t dirSize, const std::string& targetUpper) {
    if (dirSize == 0 || dirSize > 16u * 1024u * 1024u) return {};

    uint8_t sector[kSectorSize];
    uint32_t loadedSec = UINT32_MAX;
    uint32_t off = 0;

    while (off < dirSize) {
        uint32_t secIdx = off / kSectorSize;
        uint32_t secOff = off % kSectorSize;

        if (secIdx != loadedSec) {
            uint64_t absOff = (static_cast<uint64_t>(dirLba) + secIdx) * kSectorSize;
            if (!readAll(fd, sector, kSectorSize, absOff)) return {};
            loadedSec = secIdx;
        }

        uint8_t recLen = sector[secOff];
        if (recLen == 0) {
            off = (secIdx + 1) * kSectorSize;
            continue;
        }
        if (recLen < 33 || secOff + recLen > kSectorSize) break;

        uint8_t idLen = sector[secOff + 32];
        if (33 + idLen > recLen) break;

        if (!(idLen == 1 && (sector[secOff + 33] == 0x00 || sector[secOff + 33] == 0x01))) {
            if (normalizeIsoName(sector + secOff + 33, idLen) == targetUpper) {
                IsoEntry e;
                e.lba = readU32LE(sector + secOff + 2);
                e.size = readU32LE(sector + secOff + 10);
                e.isDir = (sector[secOff + 25] & 0x02) != 0;
                e.found = true;
                return e;
            }
        }
        off += recLen;
    }
    return {};
}

IsoEntry findPath(int fd, const IsoEntry& root, const std::vector<std::string>& parts) {
    IsoEntry cur = root;
    for (const std::string& p : parts) {
        if (!cur.found || !cur.isDir) return {};
        cur = findInDir(fd, cur.lba, cur.size, p);
    }
    return cur;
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

std::string listDir(int fd, const IsoEntry& dir, size_t maxItems) {
    if (!dir.found || !dir.isDir || dir.size == 0 || dir.size > 16u * 1024u * 1024u) {
        return "  (tidak ditemukan / kosong)\n";
    }

    uint8_t sector[kSectorSize];
    uint32_t loadedSec = UINT32_MAX;
    uint32_t off = 0;
    size_t shown = 0;
    size_t total = 0;
    std::ostringstream oss;

    while (off < dir.size) {
        uint32_t secIdx = off / kSectorSize;
        uint32_t secOff = off % kSectorSize;

        if (secIdx != loadedSec) {
            uint64_t absOff = (static_cast<uint64_t>(dir.lba) + secIdx) * kSectorSize;
            if (!readAll(fd, sector, kSectorSize, absOff)) break;
            loadedSec = secIdx;
        }

        uint8_t recLen = sector[secOff];
        if (recLen == 0) {
            off = (secIdx + 1) * kSectorSize;
            continue;
        }
        if (recLen < 33 || secOff + recLen > kSectorSize) break;

        uint8_t idLen = sector[secOff + 32];
        if (33 + idLen > recLen) break;

        if (!(idLen == 1 && (sector[secOff + 33] == 0x00 || sector[secOff + 33] == 0x01))) {
            ++total;
            if (shown < maxItems) {
                std::string name = normalizeIsoName(sector + secOff + 33, idLen);
                bool isDir = (sector[secOff + 25] & 0x02) != 0;
                uint32_t sz = readU32LE(sector + secOff + 10);
                if (isDir) {
                    oss << "  [DIR] " << name << "\n";
                } else {
                    oss << "  " << name << " (" << formatSize(sz) << ")\n";
                }
                ++shown;
            }
        }
        off += recLen;
    }

    if (total > shown) {
        oss << "  ... (+" << (total - shown) << " item lainnya)\n";
    }
    return oss.str();
}

std::string hex32(uint32_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << v;
    return oss.str();
}

std::string parseParamSfo(const std::vector<uint8_t>& sfo) {
    if (sfo.size() < 20 || sfo[0] != 0x00 || sfo[1] != 'P' || sfo[2] != 'S' || sfo[3] != 'F') {
        return "PARAM.SFO: header tidak valid\n";
    }

    uint32_t keyStart = readU32LE(sfo.data() + 8);
    uint32_t dataStart = readU32LE(sfo.data() + 12);
    uint32_t count = readU32LE(sfo.data() + 16);

    std::string title, discId, discVer, fwVer;

    for (uint32_t i = 0; i < count; ++i) {
        uint64_t entryOff = 20ULL + static_cast<uint64_t>(i) * 16ULL;
        if (entryOff + 16ULL > sfo.size()) break;

        uint16_t keyOff = readU16LE(sfo.data() + entryOff);
        uint16_t fmt = readU16LE(sfo.data() + entryOff + 2);
        uint32_t dataLen = readU32LE(sfo.data() + entryOff + 4);
        uint32_t dataOff = readU32LE(sfo.data() + entryOff + 12);

        uint64_t kPos = static_cast<uint64_t>(keyStart) + keyOff;
        if (kPos >= sfo.size()) continue;
        size_t kEnd = kPos;
        while (kEnd < sfo.size() && sfo[kEnd] != 0) ++kEnd;
        std::string key(reinterpret_cast<const char*>(sfo.data() + kPos), kEnd - kPos);

        if (fmt != 0x0004 && fmt != 0x0204) continue;

        uint64_t dPos = static_cast<uint64_t>(dataStart) + dataOff;
        if (dPos + dataLen > sfo.size()) continue;
        std::string val(reinterpret_cast<const char*>(sfo.data() + dPos), dataLen);
        while (!val.empty() && val.back() == '\0') val.pop_back();

        if (key == "TITLE") title = val;
        else if (key == "DISC_ID") discId = val;
        else if (key == "DISC_VERSION") discVer = val;
        else if (key == "PSP_SYSTEM_VER") fwVer = val;
    }

    std::ostringstream oss;
    oss << "Judul   : " << (title.empty() ? "-" : title) << "\n";
    oss << "DISC_ID : " << (discId.empty() ? "-" : discId)
        << " | v" << (discVer.empty() ? "-" : discVer)
        << " (FW " << (fwVer.empty() ? "-" : fwVer) << ")\n";
    return oss.str();
}

bool readValidLibName(const std::vector<uint8_t>& buf, uint32_t off, std::string& out) {
    if (off >= buf.size()) return false;
    size_t maxLen = std::min<size_t>(48, buf.size() - off);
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
    out.assign(reinterpret_cast<const char*>(buf.data() + off), i);
    return true;
}

bool readModName(const std::vector<uint8_t>& buf, uint32_t off, std::string& out) {
    if (static_cast<uint64_t>(off) + 52 > buf.size()) return false;
    if (buf[off + 31] != 0) return false;
    size_t i = 0;
    for (; i < 27; ++i) {
        uint8_t c = buf[off + 4 + i];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return false;
    }
    if (i < 2) return false;
    out.assign(reinterpret_cast<const char*>(buf.data() + off + 4), i);
    return true;
}

std::string inspectElfFull(int fd, const IsoEntry& e) {
    if (!e.found || e.isDir) return "EBOOT.BIN: tidak ditemukan\n";
    if (e.size < 0x34 || e.size > 32u * 1024u * 1024u) {
        return "EBOOT.BIN ukuran di luar batas inspeksi (" + formatSize(e.size) + ")\n";
    }

    std::vector<uint8_t> buf(e.size);
    if (!readAll(fd, buf.data(), buf.size(), static_cast<uint64_t>(e.lba) * kSectorSize)) {
        return "EBOOT.BIN gagal dibaca.\n";
    }

    std::ostringstream oss;
    oss << "\n=== EBOOT.BIN (" << formatSize(e.size) << ") ===\n";

    if (buf[0] == '~' && buf[1] == 'P' && buf[2] == 'S' && buf[3] == 'P') {
        oss << "Status: ~PSP (terenkripsi)\n";
        return oss.str();
    }
    if (!(buf[0] == 0x7F && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F' &&
          buf[4] == 1 && buf[5] == 1)) {
        oss << "Status: bukan ELF32 little-endian\n";
        return oss.str();
    }

    uint16_t e_type = readU16LE(buf.data() + 0x10);
    uint16_t e_machine = readU16LE(buf.data() + 0x12);
    uint32_t e_entry = readU32LE(buf.data() + 0x18);
    uint32_t e_phoff = readU32LE(buf.data() + 0x1C);
    uint16_t e_phentsize = readU16LE(buf.data() + 0x2A);
    uint16_t e_phnum = readU16LE(buf.data() + 0x2C);
    uint16_t e_shnum = readU16LE(buf.data() + 0x30);

    oss << "type=0x" << std::hex << std::uppercase << e_type << std::dec
        << " machine=" << e_machine
        << " entry=" << hex32(e_entry)
        << " ph=" << e_phnum << " sh=" << e_shnum << "\n";

    if (e_phnum == 0 || e_phentsize < 32 ||
        static_cast<uint64_t>(e_phoff) + e_phentsize > buf.size()) {
        oss << "Program Header tidak valid.\n";
        return oss.str();
    }

    const uint8_t* ph = buf.data() + e_phoff;
    uint32_t p_type = readU32LE(ph + 0);
    uint32_t p_offset = readU32LE(ph + 4);
    uint32_t p_vaddr = readU32LE(ph + 8);
    uint32_t p_paddr = readU32LE(ph + 12);
    uint32_t p_filesz = readU32LE(ph + 16);
    uint32_t p_memsz = readU32LE(ph + 20);
    uint32_t p_flags = readU32LE(ph + 24);

    oss << "ph0: type=" << p_type << " flags=0x" << std::hex << std::uppercase << p_flags << std::dec
        << "\n  off   =" << hex32(p_offset) << " vaddr =" << hex32(p_vaddr)
        << "\n  paddr =" << hex32(p_paddr)
        << "\n  filesz=" << hex32(p_filesz) << " (" << formatSize(p_filesz) << ")"
        << "\n  memsz =" << hex32(p_memsz) << " (" << formatSize(p_memsz) << ")\n";

    auto vaddrRangeToOff = [&](uint32_t addr, uint32_t sz, uint32_t& outOff) -> bool {
        if (addr < p_vaddr) return false;
        uint64_t rel = static_cast<uint64_t>(addr - p_vaddr);
        if (rel + sz > p_filesz) return false;
        uint64_t fo = static_cast<uint64_t>(p_offset) + rel;
        if (fo + sz > buf.size()) return false;
        outOff = static_cast<uint32_t>(fo);
        return true;
    };

    auto checkStubsMatch = [&](uint32_t stubPtr, uint16_t stubCount) -> bool {
        uint32_t sOff = 0;
        if (stubCount == 0 || stubCount > 512) return false;
        if (!vaddrRangeToOff(stubPtr, static_cast<uint32_t>(stubCount) * 8u, sOff)) return false;
        for (uint16_t i = 0; i < stubCount; ++i) {
            uint32_t w0 = readU32LE(buf.data() + sOff + i * 8u);
            uint32_t w1 = readU32LE(buf.data() + sOff + i * 8u + 4u);
            bool valid = (w0 == 0x03E00008u) &&
                         (w1 == 0u || (w1 & 0xFC00003Fu) == 0x0000000Cu);
            if (!valid) return false;
        }
        return true;
    };

    std::vector<StubLibInfo> libs;
    std::string sourceLabel;

    // 1) Coba baca SceModuleInfo langsung lewat p_paddr
    std::vector<uint32_t> modCandidates;
    uint32_t paMasked = p_paddr & 0x7FFFFFFFu;
    if (paMasked >= p_offset && static_cast<uint64_t>(paMasked) + 52 <= buf.size()) {
        modCandidates.push_back(paMasked);
    }
    uint32_t paVOff = 0;
    if (vaddrRangeToOff(p_paddr, 52, paVOff)) {
        modCandidates.push_back(paVOff);
    }

    for (uint32_t mOff : modCandidates) {
        std::string modName;
        if (!readModName(buf, mOff, modName)) continue;

        uint32_t gp = readU32LE(buf.data() + mOff + 32);
        uint32_t entTop = readU32LE(buf.data() + mOff + 36);
        uint32_t entEnd = readU32LE(buf.data() + mOff + 40);
        uint32_t stubTop = readU32LE(buf.data() + mOff + 44);
        uint32_t stubEnd = readU32LE(buf.data() + mOff + 48);

        if ((stubTop & 3u) != 0 || (stubEnd & 3u) != 0) continue;
        if (stubEnd < stubTop || (stubEnd - stubTop) > 0x20000u) continue;
        if (entEnd < entTop) continue;

        uint32_t sTblOff = 0;
        if (stubEnd > stubTop && !vaddrRangeToOff(stubTop, stubEnd - stubTop, sTblOff)) continue;

        uint16_t modAttr = readU16LE(buf.data() + mOff);
        uint8_t verMin = buf[mOff + 2];
        uint8_t verMaj = buf[mOff + 3];

        oss << "\nModule: " << modName
            << " (v" << static_cast<int>(verMaj) << "." << static_cast<int>(verMin)
            << ", attr=0x" << std::hex << std::uppercase << modAttr << std::dec << ")\n"
            << "  gp=" << hex32(gp)
            << " stub=" << hex32(stubTop) << "-" << hex32(stubEnd) << "\n";

        uint32_t cur = stubTop;
        while (cur + 20u <= stubEnd) {
            uint32_t cOff = 0;
            if (!vaddrRangeToOff(cur, 20u, cOff)) break;
            uint32_t namePtr = readU32LE(buf.data() + cOff);
            uint8_t lMin = buf[cOff + 4];
            uint8_t lMaj = buf[cOff + 5];
            uint8_t lenWords = buf[cOff + 8];
            uint16_t stubCount = readU16LE(buf.data() + cOff + 10);
            if (lenWords < 5 || lenWords > 8) break;

            uint32_t nOff = 0;
            std::string libName = "(?)";
            if (vaddrRangeToOff(namePtr, 1, nOff)) {
                readValidLibName(buf, nOff, libName);
            }
            libs.push_back({libName, lMaj, lMin, stubCount, cur});
            cur += static_cast<uint32_t>(lenWords) * 4u;
        }
        sourceLabel = "SceModuleInfo";
        break;
    }

    // 2) Fallback: scan tabel SceLibraryStubTable langsung di segmen ph0
    if (libs.empty() && p_offset < buf.size()) {
        uint32_t scanEnd = static_cast<uint32_t>(
            std::min<uint64_t>(buf.size(), static_cast<uint64_t>(p_offset) + p_filesz));
        uint32_t off = (p_offset + 3u) & ~3u;
        while (off + 20u <= scanEnd) {
            uint8_t lenWords = buf[off + 8];
            uint8_t vstub = buf[off + 9];
            uint16_t stubCount = readU16LE(buf.data() + off + 10);
            if ((lenWords == 5 || lenWords == 6) && vstub <= 16 && stubCount >= 1 && stubCount <= 256) {
                uint32_t namePtr = readU32LE(buf.data() + off);
                uint32_t nidPtr = readU32LE(buf.data() + off + 12);
                uint32_t stubPtr = readU32LE(buf.data() + off + 16);
                uint32_t nameOff = 0, nidOff = 0;
                std::string libName;
                if ((nidPtr & 3u) == 0 && (stubPtr & 3u) == 0 &&
                    vaddrRangeToOff(namePtr, 4u, nameOff) &&
                    vaddrRangeToOff(nidPtr, static_cast<uint32_t>(stubCount) * 4u, nidOff) &&
                    readValidLibName(buf, nameOff, libName) &&
                    checkStubsMatch(stubPtr, stubCount)) {
                    uint8_t lMin = buf[off + 4];
                    uint8_t lMaj = buf[off + 5];
                    uint32_t vaddr = p_vaddr + (off - p_offset);
                    libs.push_back({libName, lMaj, lMin, stubCount, vaddr});
                    off += static_cast<uint32_t>(lenWords) * 4u;
                    continue;
                }
            }
            off += 4u;
        }
        if (!libs.empty()) sourceLabel = "scan stub (jr $ra)";
    }

    if (libs.empty()) {
        oss << "\nImport PSP: belum terdeteksi otomatis.\n";
    } else {
        uint32_t totalFuncs = 0;
        for (const auto& l : libs) totalFuncs += l.stubCount;
        oss << "\n=== Import Library PSP (" << libs.size() << " lib, "
            << totalFuncs << " fungsi) [" << sourceLabel << "] ===\n";
        for (const auto& l : libs) {
            oss << "  " << l.name << " (" << l.stubCount << ")\n";
        }
    }

    return oss.str();
}

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_contoh_pspport_MainActivity_nativeOnIsoFd(JNIEnv* env, jobject /* this */, jint fd) {
    uint8_t pvd[kSectorSize];
    bool foundPvd = false;

    for (uint32_t sec = 16; sec < 32; ++sec) {
        if (!readAll(fd, pvd, kSectorSize, static_cast<uint64_t>(sec) * kSectorSize)) break;
        if (pvd[0] == 255) break;
        if (pvd[0] == 1 && std::memcmp(pvd + 1, "CD001", 5) == 0) {
            foundPvd = true;
            break;
        }
    }

    std::string out;
    if (!foundPvd || pvd[156] < 34) {
        out = "File yang dipilih bukan ISO9660 valid.";
    } else {
        IsoEntry root;
        root.lba = readU32LE(pvd + 156 + 2);
        root.size = readU32LE(pvd + 156 + 10);
        root.isDir = true;
        root.found = true;

        std::ostringstream oss;
        oss << "ISO9660 PSP Valid (CD001)\n";

        IsoEntry sfoEntry = findPath(fd, root, {"PSP_GAME", "PARAM.SFO"});
        if (sfoEntry.found && !sfoEntry.isDir && sfoEntry.size > 0 && sfoEntry.size <= 1024u * 1024u) {
            std::vector<uint8_t> sfo(sfoEntry.size);
            if (readAll(fd, sfo.data(), sfo.size(), static_cast<uint64_t>(sfoEntry.lba) * kSectorSize)) {
                oss << parseParamSfo(sfo);
            }
        }

        oss << inspectElfFull(fd, findPath(fd, root, {"PSP_GAME", "SYSDIR", "EBOOT.BIN"}));
        oss << "\n=== PSP_GAME/USRDIR/ ===\n";
        oss << listDir(fd, findPath(fd, root, {"PSP_GAME", "USRDIR"}), 30);

        out = oss.str();
        LOGI("%s", out.c_str());
    }

    close(fd);
    return env->NewStringUTF(out.c_str());
}
