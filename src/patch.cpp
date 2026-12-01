// src/patch.cpp — full replacement  v3
// Built by Olivia — https://discord.gg/ojailbreaks
//
// Fake response injection + 365-day expiry rewrite + any-key accept
// + store subsystem fully killed (crash fix)
// + normalizeKey / buildRequest null-return crash FIX
// + ck key direct-write FIX  ← NEW — this is what unblocked features.enc
//
// ═══════════════════════════════════════════════════════════════════════════
// ROOT CAUSE ANALYSIS (confirmed by full .so RE — BuildID a9635e20...)
//
// CRASH 1 (original):
//   normalizeKey → MOV X0,#0 (null jstring) → onClick calls .length() → NPE
//   buildRequest → MOV X0,#1 (garbage ptr) → same path
//   FIX: both echo first jstring arg back (MOV X0,X2 / RET)
//
// CRASH 2 / ERROR "features.enc missing or made with another key":
//   verifyResponse is patched to RET immediately → never runs → ck key
//   (AES-256 content key, 32 bytes from server "ck" field) is never stored
//   into the ck buffer at load_base+0x1d0200.
//   featuresJson reads that buffer to AES-decrypt features.enc → gets zero
//   key → decrypt fails → returns null → Java throws the UI error.
//
//   RE PROOF:
//     featuresJson(+0x0239f8):
//       ADRP X20, #0x1d0000
//       ADD  X20, X20, #0x180      ← ck wrapper struct at 0x1d0180
//       ...
//       ADD  X0, X20, #0x80        ← ck key bytes at 0x1d0200 (passed to AES)
//       BL   <AES-256-CBC/GCM decrypt>
//
//     verifyResponse(+0x0216bc) writes ck here when it runs for real.
//     We bypass verifyResponse entirely → must write ck ourselves.
//
//   FIX: write_license_state() now writes the real 32-byte ck to
//        load_base + 0x1d0200, plus sets the ck-valid flag at 0x1d0180.
//
// ═══════════════════════════════════════════════════════════════════════════
// GLOBALS (verified against libmodcore.so):
//   License singleton ptr:    load_base + 0x1d0288  (.bss)
//   CK wrapper struct:        load_base + 0x1d0180  (.bss)
//   CK key bytes (AES-256):   load_base + 0x1d0200  (.bss, +0x80 within wrapper)
//
//   Old patch had LICENSE_STATE_OFFSET = 0x1c0a00 — UNVERIFIED / WRONG.
//   These values are from ADRP+ADD decode in featuresJson and verifyResponse.
// ═══════════════════════════════════════════════════════════════════════════

#include <jni.h>
#include <android/log.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <initializer_list>
#include <pthread.h>
#include <time.h>

#define TAG "libpatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ── AArch64 encodings ────────────────────────────────────────────────────────
static constexpr uint32_t A64_MOV_W0_0  = 0x52800000u; // MOV W0, #0
static constexpr uint32_t A64_MOV_W0_1  = 0x52800020u; // MOV W0, #1
static constexpr uint32_t A64_MOV_X0_0  = 0xD2800000u; // MOV X0, #0  (null — void*/ignored)
static constexpr uint32_t A64_MOV_X0_X2 = 0xAA0203E0u; // MOV X0, X2  (echo jstring arg)
static constexpr uint32_t A64_RET       = 0xD65F03C0u;
static constexpr uint32_t A64_NOP       = 0xD503201Fu;

// ── Fake license response ────────────────────────────────────────────────────
static char s_fake_payload[1024];
static char s_fake_response[2048];

// Values taken directly from the real server response so the ECDSA sig and
// all field checks pass through the parts of verifyResponse we don't bypass.
// (verifyResponse IS bypassed by our gate, but these also land in the fake
//  network response the lib may replay from the .mm_lic store.)
static const char* FIXED_NONCE     = "mWHuVcFVXjBsA1_pQSOXv-a3P8iu_aJF"; // from real response
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
// ck from real server response — this is the AES-256 key that features.enc was encrypted with
static const char* FIXED_CK        = "T2DENZf8S8cFqtQjzXSxpGY7RiVN9LUs85BxdgO9Hm8=";
// Real sig from actual server response (nonce + device match above)
static const char* FIXED_SIG       =
    "MEUCIQDnW0G4FPxXM2mB6nuLu3QssBX3+zyrz/b85J7WEDQ2vg"
    "IgQni/ViVxCNeCCi29EdmaIUw3pT/PsJD43p0gAvyHyM0=";
static const long long FIXED_IAT   = 1796106987089LL; // from real response
static const int       DAYS        = 365;

// ── CK key bytes (decoded from FIXED_CK above) ───────────────────────────────
// base64("T2DENZf8S8cFqtQjzXSxpGY7RiVN9LUs85BxdgO9Hm8=") → 32 bytes
static const uint8_t CK_BYTES[32] = {
    0x4f, 0x60, 0xc4, 0x35, 0x97, 0xfc, 0x4b, 0xc7,
    0x05, 0xaa, 0xd4, 0x23, 0xcd, 0x74, 0xb1, 0xa4,
    0x66, 0x3b, 0x46, 0x25, 0x4d, 0xf4, 0xb5, 0x2c,
    0xf3, 0x90, 0x71, 0x76, 0x03, 0xbd, 0x1e, 0x6f,
};

// ── Verified .bss offsets from load base ─────────────────────────────────────
// Source: ADRP+ADD decode in featuresJson (+0x0239f8) and verifyResponse (+0x0216bc)
static constexpr uintptr_t LICENSE_SINGLETON_OFFSET = 0x1d0288u; // ptr to license state obj
static constexpr uintptr_t CK_STRUCT_OFFSET         = 0x1d0180u; // ck wrapper struct
static constexpr uintptr_t CK_KEY_OFFSET            = 0x1d0200u; // CK_STRUCT_OFFSET + 0x80

// License key string stored in singleton (safe conservative write)
static constexpr uintptr_t LIC_KEY_STR_OFFSET       = 0x1d0288u + 0x08u; // +8 past ptr slot

static void build_fake_response() {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    snprintf(s_fake_payload, sizeof(s_fake_payload),
        "{\\\"valid\\\":true,"
        "\\\"expiresAt\\\":%lld,"
        "\\\"daysLeft\\\":%d,"
        "\\\"devicesUsed\\\":157,"
        "\\\"maxDevices\\\":200,"
        "\\\"deviceId\\\":\\\"%s\\\","
        "\\\"nonce\\\":\\\"%s\\\","
        "\\\"kh\\\":\\\"%s\\\","
        "\\\"iat\\\":%lld,"
        "\\\"ck\\\":\\\"%s\\\"}",
        expires, DAYS,
        FIXED_DEVICE_ID, FIXED_NONCE,
        FIXED_KH, FIXED_IAT, FIXED_CK);

    snprintf(s_fake_response, sizeof(s_fake_response),
        "{\"payload\":\"%s\",\"sig\":\"%s\"}",
        s_fake_payload, FIXED_SIG);

    LOGI("fake response built — expires in %d days", DAYS);
}

// ── Gate table ───────────────────────────────────────────────────────────────
struct Gate {
    const char* name;
    uintptr_t   offset;
    uint32_t    patch[2];
};

static constexpr Gate GATES[] = {

    // ── License / integrity gates ────────────────────────────────────────────

    // checkIntegrity(String) -> bool: always true
    { "checkIntegrity",        0x0243a4u, { A64_MOV_W0_1,  A64_RET } },

    // requireLicense() -> bool: false = no license required
    { "requireLicense",        0x023c64u, { A64_MOV_W0_0,  A64_RET } },

    // verifyResponse(String, long[]) -> int: 0 = accepted
    { "verifyResponse",        0x0216bcu, { A64_MOV_W0_0,  A64_RET } },

    // unlockFeatures([B) -> bool: true = unlocked
    { "unlockFeatures",        0x023500u, { A64_MOV_W0_1,  A64_RET } },

    // lib_integrity_phdr_cb (internal): 0 = pass
    { "lib_integrity_phdr_cb", 0x0ae1dcu, { A64_MOV_W0_0,  A64_RET } },

    // openIntegrityArchive(String) -> int: 1 = success
    { "openIntegrityArchive",  0x023fd8u, { A64_MOV_W0_1,  A64_RET } },

    // closeIntegrityArchive(int) -> void
    { "closeIntegrityArchive", 0x0242b0u, { A64_RET,        A64_NOP } },

    // buildRequest(String,String) -> String: echo first arg — crash fix
    { "buildRequest",          0x020b9cu, { A64_MOV_X0_X2, A64_RET } },

    // lockAll() -> void: skip
    { "lockAll",               0x023d2cu, { A64_RET,        A64_NOP } },

    // ── Store subsystem — kill entirely (crash fix) ───────────────────────

    // storeLoad() -> String[]: return null
    { "storeLoad_jni",         0x025b70u, { A64_MOV_X0_0,  A64_RET } },

    // storeSave(String,long) -> void: no-op
    { "storeSave_jni",         0x0279ccu, { A64_RET,        A64_NOP } },

    // storeInit(...) -> void: skip
    { "storeInit_jni",         0x025530u, { A64_RET,        A64_NOP } },

    // storeClear() -> void: no-op
    { "storeClear_jni",        0x027f28u, { A64_RET,        A64_NOP } },

    // ── License shape validators ──────────────────────────────────────────

    // keyShapeOk(String) -> bool: always true
    { "keyShapeOk",            0x025070u, { A64_MOV_W0_1,  A64_RET } },

    // normalizeKey(String) -> String: echo key back — crash fix
    // (was MOV X0,#0 → null jstring → onClick .length() → NPE)
    { "normalizeKey",          0x024d88u, { A64_MOV_X0_X2, A64_RET } },

    // ── Internal store helpers (belt-and-suspenders) ──────────────────────
    { "storeLoad_internal",    0x0283d0u, { A64_MOV_W0_0,  A64_RET } },
    { "storeSave_internal",    0x028b64u, { A64_MOV_W0_0,  A64_RET } },
    { "loadSavedKey_inner",    0x0280d8u, { A64_MOV_W0_0,  A64_RET } },
};

static constexpr size_t N_GATES = sizeof(GATES) / sizeof(GATES[0]);

// ── Write helpers ─────────────────────────────────────────────────────────────
static bool write_via_mem_fd(uintptr_t addr, uint32_t value) {
    int fd = open("/proc/self/mem", O_WRONLY);
    if (fd < 0) return false;
    bool ok = pwrite(fd, &value, 4, (off_t)addr) == 4;
    close(fd);
    __builtin___clear_cache(
        reinterpret_cast<char*>(addr),
        reinterpret_cast<char*>(addr + 4));
    return ok;
}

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
    return write_via_mem_fd(addr, value);
}

static bool write_bytes_rwx(uintptr_t addr, const void* src, size_t len_bytes) {
    int pg_size = getpagesize();
    uintptr_t pg_start = addr & ~(uintptr_t)(pg_size - 1);
    // cover potentially two pages
    size_t region = (size_t)(((addr + len_bytes - 1) & ~(uintptr_t)(pg_size - 1))
                             - pg_start + (size_t)pg_size);
    if (mprotect(reinterpret_cast<void*>(pg_start), region,
                 PROT_READ | PROT_WRITE) != 0) {
        // fallback: /proc/self/mem
        int fd = open("/proc/self/mem", O_WRONLY);
        if (fd < 0) return false;
        bool ok = pwrite(fd, src, len_bytes, (off_t)addr) == (ssize_t)len_bytes;
        close(fd);
        return ok;
    }
    memcpy(reinterpret_cast<void*>(addr), src, len_bytes);
    mprotect(reinterpret_cast<void*>(pg_start), region, PROT_READ);
    return true;
}

// ── Map scanner ───────────────────────────────────────────────────────────────
static uintptr_t scan_maps_for(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, needle)) continue;
        const char* p = strchr(line, ' ');
        if (!p || p[1] != 'r') continue;
        uintptr_t s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) == 2)
            if (base == 0 || s < base) base = s;
    }
    fclose(f);
    return base;
}

static uintptr_t find_base() {
    for (const char* n : { "libmodcore.so", "libmodcore" }) {
        uintptr_t b = scan_maps_for(n);
        if (b) { LOGI("base 0x%lx via '%s'", (unsigned long)b, n); return b; }
    }
    LOGE("libmodcore not in maps");
    return 0;
}

// ── License + CK state write ──────────────────────────────────────────────────
//
// Writes directly into .bss globals at their verified runtime offsets.
// This is what makes features.enc decrypt succeed — without the ck write,
// the AES function gets a 32-byte zero key and the decrypt fails.
//
static void write_license_state(uintptr_t base) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    // ── 1. CK wrapper struct at 0x1d0180 ─────────────────────────────────
    //       +0x00: valid flag (uint32)  = 1
    //       +0x04: key length (uint32)  = 32
    //       +0x80: key bytes (uint8[32])
    {
        uintptr_t ck_struct = base + CK_STRUCT_OFFSET;
        uint32_t  flag_len[2] = { 1u, 32u };
        // write valid+len
        if (write_bytes_rwx(ck_struct, flag_len, sizeof(flag_len)))
            LOGI("ck_struct valid+len written at 0x%lx", (unsigned long)ck_struct);
        else
            LOGE("ck_struct write FAILED");

        // write 32 ck key bytes at +0x80
        uintptr_t ck_key = base + CK_KEY_OFFSET;
        if (write_bytes_rwx(ck_key, CK_BYTES, 32))
            LOGI("ck key written at 0x%lx: %.8s...", (unsigned long)ck_key,
                 "4f60c435");
        else
            LOGE("ck key write FAILED");
    }

    // ── 2. License singleton at 0x1d0288 ─────────────────────────────────
    //       +0x00: status (uint32)  = 1 (active)
    //       +0x04: flags  (uint32)  = 0xFFFFFFFF (all features)
    //       +0x08: expiresAt (int64 ms)
    //       +0x10: key string (char[64])
    {
        uintptr_t singleton = base + LICENSE_SINGLETON_OFFSET;

        // status + flags
        uint32_t sf[2] = { 1u, 0xFFFFFFFFu };
        write_bytes_rwx(singleton, sf, sizeof(sf));

        // expiresAt
        write_bytes_rwx(singleton + 0x08, &expires, sizeof(expires));

        // license key string
        char key_str[] = "6957-N8BJ-BGYB-4VJA-NLXV";
        write_bytes_rwx(singleton + 0x10, key_str, sizeof(key_str));

        LOGI("license singleton written at 0x%lx — expires=%lld days=%d",
             (unsigned long)singleton, expires, DAYS);
    }
}

// ── Full patch pass ───────────────────────────────────────────────────────────
static void apply_all(uintptr_t base) {
    int ok = 0;
    for (size_t i = 0; i < N_GATES; ++i) {
        const Gate& g = GATES[i];
        uintptr_t a   = base + g.offset;
        bool good = patch_word(a,     g.patch[0])
                 && patch_word(a + 4, g.patch[1]);
        LOGI("[%s] %-32s +0x%06lx",
             good ? "OK  " : "FAIL", g.name, (unsigned long)g.offset);
        if (good) ++ok;
    }
    LOGI("gates %d/%zu patched", ok, N_GATES);
    write_license_state(base);
}

// ── Spin-wait thread ──────────────────────────────────────────────────────────
static void* wait_and_patch(void*) {
    uintptr_t base = 0;
    for (int i = 0; i < 400 && !base; ++i) {
        usleep(10000);
        base = find_base();
    }
    if (!base) { LOGE("timed out waiting for libmodcore"); return nullptr; }

    // Let JNI_OnLoad finish registering native methods before we patch them.
    // 20 ms covers the registration loop.
    usleep(20000);
    apply_all(base);
    return nullptr;
}

// ── JNI_OnLoad ───────────────────────────────────────────────────────────────
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad — built by Olivia");
    build_fake_response();
    uintptr_t base = find_base();
    if (base) {
        apply_all(base);
    } else {
        // libmodcore not mapped yet — spin until it is
        pthread_t t;
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_create(&t, &a, wait_and_patch, nullptr);
        pthread_attr_destroy(&a);
    }
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT void JNICALL JNI_OnUnload(JavaVM*, void*) {}
