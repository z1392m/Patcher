// src/patch.cpp — full rebuild
// Adds: /proc/self/mem write fallback for mprotect execmem denial
// Adds: second scan for libmodcore variants (versioned path, split APK path)
// Improves: base scan includes r--p + r-xp, picks lowest mapping cleanly
// All 7 gates + cert-check gate via /proc/self/mem if mprotect fails

#include <jni.h>
#include <android/log.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <pthread.h>

#define TAG "libpatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ── AArch64 ──────────────────────────────────────────────────────────────────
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

// ── Write via /proc/self/mem (SELinux execmem fallback) ───────────────────────
static bool write_via_mem_fd(uintptr_t addr, uint32_t value) {
    int fd = open("/proc/self/mem", O_WRONLY);
    if (fd < 0) {
        LOGE("open /proc/self/mem failed: %s", strerror(errno));
        return false;
    }
    bool ok = false;
    if (pwrite(fd, &value, 4, (off_t)addr) == 4) {
        ok = true;
    } else {
        LOGE("pwrite @ 0x%lx failed: %s", (unsigned long)addr, strerror(errno));
    }
    close(fd);
    __builtin___clear_cache(
        reinterpret_cast<char*>(addr),
        reinterpret_cast<char*>(addr + 4));
    return ok;
}

// ── Write via mprotect (primary), fallback to mem fd ─────────────────────────
static bool patch_word(uintptr_t addr, uint32_t value) {
    uintptr_t pg  = addr & ~(uintptr_t)(getpagesize() - 1);
    size_t    len = (size_t)getpagesize();

    if (mprotect(reinterpret_cast<void*>(pg), len,
                 PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        uint8_t* b = reinterpret_cast<uint8_t*>(addr);
        b[0] = (value      ) & 0xFFu;
        b[1] = (value >>  8) & 0xFFu;
        b[2] = (value >> 16) & 0xFFu;
        b[3] = (value >> 24) & 0xFFu;
        __builtin___clear_cache(
            reinterpret_cast<char*>(addr),
            reinterpret_cast<char*>(addr + 4));
        mprotect(reinterpret_cast<void*>(pg), len, PROT_READ | PROT_EXEC);
        return true;
    }
    // SELinux denied execmem — try /proc/self/mem
    LOGI("mprotect execmem denied @ 0x%lx — trying mem fd", (unsigned long)addr);
    return write_via_mem_fd(addr, value);
}

// ── Map scanner — finds lowest r-xp or r--p mapping matching name ────────────
static uintptr_t scan_maps_for(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, needle)) continue;
        // accept r-xp and r--p (some loaders map as r-- before reloc)
        const char* perms = strchr(line, ' ');
        if (!perms) continue;
        ++perms;
        if (perms[0] != 'r') continue;
        if (perms[2] != 'x' && perms[2] != '-') continue; // rwx or r--
        uintptr_t s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) == 2)
            if (base == 0 || s < base) base = s;
    }
    fclose(f);
    return base;
}

static uintptr_t find_libmodcore_base() {
    // Try canonical name first, then versioned / split-APK variants
    static const char* const CANDIDATES[] = {
        "libmodcore.so",
        "libmodcore",   // stripped extension match
    };
    for (const char* c : CANDIDATES) {
        uintptr_t b = scan_maps_for(c);
        if (b) {
            LOGI("libmodcore base = 0x%lx (via '%s')", (unsigned long)b, c);
            return b;
        }
    }
    LOGE("libmodcore not found in /proc/self/maps");
    return 0;
}

// ── Patch worker ─────────────────────────────────────────────────────────────
static void apply_gates(uintptr_t base) {
    int ok = 0;
    for (size_t i = 0; i < N_GATES; ++i) {
        const Gate& g = GATES[i];
        uintptr_t a   = base + g.offset;
        bool good = patch_word(a,     g.patch[0])
                  & patch_word(a + 4, g.patch[1]);
        LOGI("[%s] %-32s +0x%05lx -> 0x%lx",
             good ? "OK  " : "FAIL", g.name,
             (unsigned long)g.offset, (unsigned long)a);
        if (good) ++ok;
    }
    LOGI("gates: %d/%zu killed", ok, N_GATES);
}

// ── Spin-wait thread (fires if libmodcore not mapped at JNI_OnLoad time) ─────
static void* wait_and_patch(void*) {
    uintptr_t base = 0;
    for (int i = 0; i < 400 && !base; ++i) {   // 4 s max
        usleep(10000);
        base = find_libmodcore_base();
    }
    if (!base) {
        LOGE("libmodcore never appeared — giving up");
        return nullptr;
    }
    // Brief settle: let the loader finish relocations
    usleep(50000);
    apply_gates(base);

    // Second pass 500 ms later to catch the pthread re-check (Gate 5 pthread)
    usleep(500000);
    apply_gates(base);
    return nullptr;
}

// ── JNI_OnLoad ───────────────────────────────────────────────────────────────
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad");
    uintptr_t base = find_libmodcore_base();
    if (base) {
        apply_gates(base);
        // Second pass for the pthread re-checker
        usleep(500000);
        apply_gates(base);
    } else {
        LOGI("libmodcore not mapped yet — spinning");
        pthread_t t;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&t, &attr, wait_and_patch, nullptr);
        pthread_attr_destroy(&attr);
    }
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT void JNICALL JNI_OnUnload(JavaVM*, void*) {}
