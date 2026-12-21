#include <jni.h>
#include <sys/types.h>
#include <unistd.h>
#include <android/log.h>

#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PSPPort", __VA_ARGS__)

std::string inspectAndTraceElf(const uint8_t* data, size_t size);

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
    if (semi != std::string::npos) name.resize(semi);
    for (char& c : name) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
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
            if (!readAll(fd, sector, kSectorSize, (static_cast<uint64_t>(dirLba) + secIdx) * kSectorSize)) return {};
            loadedSec = secIdx;
        }
        uint8_t recLen = sector[secOff];
        if (recLen == 0) { off = (secIdx + 1) * kSectorSize; continue; }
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
    size_t shown = 0, total = 0;
    std::ostringstream oss;

    while (off < dir.size) {
        uint32_t secIdx = off / kSectorSize;
        uint32_t secOff = off % kSectorSize;
        if (secIdx != loadedSec) {
            if (!readAll(fd, sector, kSectorSize, (static_cast<uint64_t>(dir.lba) + secIdx) * kSectorSize)) break;
            loadedSec = secIdx;
        }
        uint8_t recLen = sector[secOff];
        if (recLen == 0) { off = (secIdx + 1) * kSectorSize; continue; }
        if (recLen < 33 || secOff + recLen > kSectorSize) break;
        uint8_t idLen = sector[secOff + 32];
        if (33 + idLen > recLen) break;
        if (!(idLen == 1 && (sector[secOff + 33] == 0x00 || sector[secOff + 33] == 0x01))) {
            ++total;
            if (shown < maxItems) {
                std::string name = normalizeIsoName(sector + secOff + 33, idLen);
                bool isDir = (sector[secOff + 25] & 0x02) != 0;
                uint32_t sz = readU32LE(sector + secOff + 10);
                if (isDir) oss << "  [DIR] " << name << "\n";
                else oss << "  " << name << " (" << formatSize(sz) << ")\n";
                ++shown;
            }
        }
        off += recLen;
    }
    if (total > shown) oss << "  ... (+" << (total - shown) << " item lainnya)\n";
    return oss.str();
}

std::string parseParamSfo(const std::vector<uint8_t>& sfo) {
    if (sfo.size() < 20 || sfo[0] != 0x00 || sfo[1] != 'P' || sfo[2] != 'S' || sfo[3] != 'F') {
        return "PARAM.SFO: tidak valid\n";
    }
    uint32_t keyStart = readU32LE(sfo.data() + 8);
    uint32_t dataStart = readU32LE(sfo.data() + 12);
    uint32_t count = readU32LE(sfo.data() + 16);
    std::string title, discId, discVer, fwVer;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t eo = 20ULL + static_cast<uint64_t>(i) * 16ULL;
        if (eo + 16ULL > sfo.size()) break;
        uint16_t keyOff = readU16LE(sfo.data() + eo);
        uint16_t fmt = readU16LE(sfo.data() + eo + 2);
        uint32_t dataLen = readU32LE(sfo.data() + eo + 4);
        uint32_t dataOff = readU32LE(sfo.data() + eo + 12);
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

        std::ostringstream top;
        top << "ISO9660 PSP Valid (CD001)\n";

        IsoEntry sfoEntry = findPath(fd, root, {"PSP_GAME", "PARAM.SFO"});
        if (sfoEntry.found && !sfoEntry.isDir && sfoEntry.size > 0 && sfoEntry.size <= 1024u * 1024u) {
            std::vector<uint8_t> sfo(sfoEntry.size);
            if (readAll(fd, sfo.data(), sfo.size(), static_cast<uint64_t>(sfoEntry.lba) * kSectorSize)) {
                top << parseParamSfo(sfo);
            }
        }

        top << "\n=== PSP_GAME/USRDIR/ ===\n";
        top << listDir(fd, findPath(fd, root, {"PSP_GAME", "USRDIR"}), 50);

        top << "\n=== PSP_GAME/USRDIR/MODULES/ ===\n";
        top << listDir(fd, findPath(fd, root, {"PSP_GAME", "USRDIR", "MODULES"}), 50);

        std::string elfReport;
        IsoEntry eboot = findPath(fd, root, {"PSP_GAME", "SYSDIR", "EBOOT.BIN"});
        if (eboot.found && !eboot.isDir && eboot.size >= 0x34 && eboot.size <= 32u * 1024u * 1024u) {
            std::vector<uint8_t> buf(eboot.size);
            if (readAll(fd, buf.data(), buf.size(), static_cast<uint64_t>(eboot.lba) * kSectorSize)) {
                elfReport = inspectAndTraceElf(buf.data(), buf.size());
            } else {
                elfReport = "\nEBOOT.BIN gagal dibaca.\n";
            }
        } else {
            elfReport = "\nEBOOT.BIN tidak ditemukan / ukuran di luar batas.\n";
        }

        out = top.str() + elfReport;
        LOGI("Hasil inspeksi+trace selesai (%zu byte)", out.size());
    }

    close(fd);
    return env->NewStringUTF(out.c_str());
}
