#include <jni.h>
#include <unistd.h>
#include <string>
#include <android/log.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PSPPort", __VA_ARGS__)

extern "C" JNIEXPORT jstring JNICALL
Java_com_contoh_pspport_MainActivity_nativeOnIsoFd(JNIEnv* env, jobject /* this */, jint fd) {
    char magic[6] = {0};
    ssize_t n = pread(fd, magic, 5, 0x8001);

    std::string msg;
    if (n == 5 && std::string(magic, 5) == "CD001") {
        msg = "ISO valid (CD001 terbaca di libmain.so).\nfd=" + std::to_string(fd);
        LOGI("%s", msg.c_str());
    } else {
        msg = "File yang dipilih bukan ISO9660 valid.";
    }

    close(fd);
    return env->NewStringUTF(msg.c_str());
}
