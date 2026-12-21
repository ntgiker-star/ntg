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

        // Lewati entri '.' (0x00) dan '..' (0x01)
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

std::string hexBytes(const uint8_t* p, size_t n) {
    std::ostringstream oss;
    oss << std::hex << std::uppercase << std::setfill('0');
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) oss << ' ';
        oss << std::setw(2) << static_cast<int>(p[i]);
    }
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
    oss << "Judul    : " << (title.empty() ? "-" : title) << "\n";
    oss << "DISC_ID  : " << (discId.empty() ? "-" : discId) << "\n";
    oss << "Versi    : " << (discVer.empty() ? "-" : discVer)
        << " (FW " << (fwVer.empty() ? "-" : fwVer) << ")\n";
    return oss.str();
}

std::string inspectBinary(int fd, const char* label, const IsoEntry& e) {
    if (!e.found || e.isDir) {
        return std::string(label) + ": tidak ditemukan\n";
    }

    uint32_t toRead = std::min(e.size, 64u);
    std::vector<uint8_t> hdr(toRead, 0);
    if (toRead > 0 && !readAll(fd, hdr.data(), toRead, static_cast<uint64_t>(e.lba) * kSectorSize)) {
        return std::string(label) + ": gagal dibaca\n";
    }

    std::ostringstream oss;
    oss << label << " (" << formatSize(e.size) << "):\n  ";

    if (toRead >= 4 && hdr[0] == 0x7F && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
        oss << "ELF polos (terdekripsi)";
        if (toRead >= 0x34 && hdr[4] == 1 && hdr[5] == 1) {
            uint16_t machine = readU16LE(hdr.data() + 0x12);
            uint32_t entry = readU32LE(hdr.data() + 0x18);
            uint16_t phnum = readU16LE(hdr.data() + 0x2C);
            uint16_t shnum = readU16LE(hdr.data() + 0x30);
            oss << "\n  machine=" << machine
                << " | entry=0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << entry
                << std::dec << " | ph=" << phnum << " sh=" << shnum;
        }
    } else if (toRead >= 4 && hdr[0] == '~' && hdr[1] == 'P' && hdr[2] == 'S' && hdr[3] == 'P') {
        oss << "~PSP (masih terenkripsi, perlu dump di PPSSPP)";
    } else if (toRead >= 4) {
        oss << "Magic lain: " << hexBytes(hdr.data(), 4);
    } else {
        oss << "File kosong";
    }
    oss << "\n";
    return oss.str();
}

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_contoh_pspport_MainActivity_nativeOnIsoFd(JNIEnv* env, jobject /* this */, jint fd) {
    uint8_t pvd[kSectorSize];
    bool foundPvd = false;

    for (uint32_t sec = 16; sec < 32; ++sec) {
        if (!readAll(fd, pvd, kSectorSize, static_cast<uint64_t>(sec) * kSectorSize)) break;
        if (pvd[0] == 255) break; // Volume Descriptor Set Terminator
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
        oss << "-------------------------\n";

        IsoEntry sfoEntry = findPath(fd, root, {"PSP_GAME", "PARAM.SFO"});
        if (sfoEntry.found && !sfoEntry.isDir && sfoEntry.size > 0 && sfoEntry.size <= 1024u * 1024u) {
            std::vector<uint8_t> sfo(sfoEntry.size);
            if (readAll(fd, sfo.data(), sfo.size(), static_cast<uint64_t>(sfoEntry.lba) * kSectorSize)) {
                oss << parseParamSfo(sfo);
            } else {
                oss << "PARAM.SFO gagal dibaca\n";
            }
        } else {
            oss << "PSP_GAME/PARAM.SFO tidak ditemukan (bukan ISO PSP?)\n";
        }

        oss << "\n";
        oss << inspectBinary(fd, "EBOOT.BIN", findPath(fd, root, {"PSP_GAME", "SYSDIR", "EBOOT.BIN"}));
        oss << inspectBinary(fd, "BOOT.BIN", findPath(fd, root, {"PSP_GAME", "SYSDIR", "BOOT.BIN"}));

        out = oss.str();
        LOGI("%s", out.c_str());
    }

    close(fd);
    return env->NewStringUTF(out.c_str());
}
