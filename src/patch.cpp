// src/patch.cpp
#include <jni.h>
#include <android/log.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cerrno>

#define TAG "libpatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

static constexpr uint32_t A64_MOV_W0_0 = 0x52800000u;
static constexpr uint32_t A64_MOV_W0_1 = 0x52800020u;
static constexpr uint32_t A64_RET      = 0xD65F03C0u;
static constexpr uint32_t A64_NOP      = 0xD503201Fu;

struct Gate {
    const char* name;
    uintptr_t   offset;
    uint32_t    patch[2];
};

static constexpr Gate GATES[] = {
    { "checkIntegrity",        0x0243a4u, { A64_MOV_W0_1, A64_RET } },
    { "requireLicense",        0x023c64u, { A64_MOV_W0_1, A64_RET } },
    { "verifyResponse",        0x0216bcu, { A64_MOV_W0_0, A64_RET } },
    { "unlockFeatures",        0x023500u, { A64_MOV_W0_1, A64_RET } },
    { "lib_integrity_phdr_cb", 0x0ae1dcu, { A64_MOV_W0_0, A64_RET } },
    { "openIntegrityArchive",  0x023fd8u, { A64_MOV_W0_1, A64_RET } },
    { "closeIntegrityArchive", 0x0242b0u, { A64_RET,      A64_NOP  } },
};
static constexpr size_t N_GATES = sizeof(GATES) / sizeof(GATES[0]);

static void write_le32(uintptr_t addr, uint32_t v) {
    auto* b = reinterpret_cast<uint8_t*>(addr);
    b[0] = (v      ) & 0xFFu;
    b[1] = (v >>  8) & 0xFFu;
    b[2] = (v >> 16) & 0xFFu;
    b[3] = (v >> 24) & 0xFFu;
}

static bool patch_word(uintptr_t addr, uint32_t value) {
    uintptr_t pg  = addr & ~(uintptr_t)(getpagesize() - 1);
    size_t    len = getpagesize();
    if (mprotect(reinterpret_cast<void*>(pg), len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("mprotect RWX @ 0x%lx: %s", (unsigned long)addr, strerror(errno));
        return false;
    }
    write_le32(addr, value);
    __builtin___clear_cache(
        reinterpret_cast<char*>(addr),
        reinterpret_cast<char*>(addr + 4));
    mprotect(reinterpret_cast<void*>(pg), len, PROT_READ | PROT_EXEC);
    return true;
}

static uintptr_t find_base() {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) { LOGE("maps open failed: %s", strerror(errno)); return 0; }
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "libmodcore.so")) continue;
        if (!strstr(line, "r-xp") && !strstr(line, "r--p")) continue;
        uintptr_t start = 0, end = 0;
        if (sscanf(line, "%lx-%lx", &start, &end) == 2)
            if (base == 0 || start < base) base = start;
    }
    fclose(f);
    if (base == 0) LOGE("libmodcore.so not found in maps");
    else           LOGI("libmodcore.so base = 0x%lx", (unsigned long)base);
    return base;
}

extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad");

    uintptr_t base = find_base();
    if (base == 0) {
        for (int i = 0; i < 200 && base == 0; ++i) {
            usleep(10000);
            base = find_base();
        }
    }
    if (base == 0) {
        LOGE("libmodcore never mapped — abort");
        return JNI_VERSION_1_6;
    }

    int ok = 0;
    for (size_t i = 0; i < N_GATES; ++i) {
        const Gate& g = GATES[i];
        uintptr_t a   = base + g.offset;
        bool good     = patch_word(a,     g.patch[0])
                      & patch_word(a + 4, g.patch[1]);
        LOGI("[%s] %-32s +0x%lx", good ? "OK" : "FAIL",
             g.name, (unsigned long)g.offset);
        if (good) ++ok;
    }
    LOGI("done — %d/%zu gates killed", ok, N_GATES);
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT void JNICALL JNI_OnUnload(JavaVM*, void*) {}
