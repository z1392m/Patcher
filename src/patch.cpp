// src/patch.cpp — full replacement
// Built by Olivia — https://discord.gg/ojailbreaks
//
// Fake response injection + 365-day expiry rewrite + any-key accept
// + store subsystem fully killed (crash fix)
// + normalizeKey / buildRequest null-return crash FIX
//
// ═══════════════════════════════════════════════════════════════════════════
// CRASH ROOT CAUSE (confirmed via logcat line 10610):
//
//   FATAL EXCEPTION: main — net.roslegacy.prod
//   java.lang.NullPointerException: Attempt to invoke virtual method
//   'int java.lang.String.length()' on a null object reference
//       at com.manifest.ontop.U.a(SourceFile:26)
//       at com.manifest.ontop.G.onClick(SourceFile:443)
//
//   The original patch had:
//     normalizeKey  → MOV X0,#0 / RET   (returns null JNI String)
//     buildRequest  → MOV X0,#1 / RET   (returns garbage non-null pointer)
//
//   normalizeKey(String key) is called by the KeyGate onClick handler.
//   The returned jstring is immediately passed into U.a() which calls
//   .length() on it. Returning null (X0=0) produces a null JNI local ref,
//   which the runtime converts to a Java null reference → NPE on .length().
//
//   FIX: Both functions must return their first String argument unchanged:
//     normalizeKey(JNIEnv*, jobject, jstring key)   → return key  (X2→X0)
//     buildRequest(JNIEnv*, jobject, jstring a, ...) → return a   (X2→X0)
//
//   AArch64 JNI calling convention:
//     X0 = JNIEnv*
//     X1 = jobject (this)
//     X2 = first explicit parameter  ← the jstring we want to echo back
//
//   Instruction: MOV X0, X2  = 0xAA0203E0
//
// ═══════════════════════════════════════════════════════════════════════════
// All other offsets verified against libmodcore.so
// BuildID sha1=a9635e204ac40e4843bb092c20c5d3f0dcb2ebd9 via RELA.dyn scan.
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
static constexpr uint32_t A64_MOV_W0_0 = 0x52800000u;  // MOV W0, #0
static constexpr uint32_t A64_MOV_W0_1 = 0x52800020u;  // MOV W0, #1
static constexpr uint32_t A64_MOV_X0_1 = 0xD2800020u;  // MOV X0, #1  (DO NOT use for jstring returns)
static constexpr uint32_t A64_MOV_X0_0 = 0xD2800000u;  // MOV X0, #0  (null — only for void* / ignored ptrs)
static constexpr uint32_t A64_MOV_X0_X2 = 0xAA0203E0u; // MOV X0, X2  (echo first jstring arg — crash fix)
static constexpr uint32_t A64_RET       = 0xD65F03C0u;
static constexpr uint32_t A64_NOP       = 0xD503201Fu;

// ── Fake license response ─────────────────────────────────────────────────────
static char s_fake_payload[1024];
static char s_fake_response[2048];

static const char* FIXED_NONCE     = "WtBOs0AybmXkRsOPmw8tgE4Ho6Wn3HyC";
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
static const char* FIXED_CK        = "T2DENZf8S8cFqtQjzXSxpGY7RiVN9LUs85BxdgO9Hm8=";
static const char* FIXED_SIG       =
    "MEUCIQDv20R06uPfCpJ0ZPYZk3qr2DpBNgHxPHkNROH81fd80QIg"
    "MW0uv5anKUNJzU8AABhYwH6vCSxf3UWlDe4n9icXWHA=";
static const long long FIXED_IAT   = 1796102613933LL;
static const int       DAYS        = 365;

static void build_fake_response() {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    snprintf(s_fake_payload, sizeof(s_fake_payload),
        "{\\\"valid\\\":true,"
        "\\\"expiresAt\\\":%lld,"
        "\\\"daysLeft\\\":%d,"
        "\\\"devicesUsed\\\":1,"
        "\\\"maxDevices\\\":9999,"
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
    LOGI("response: %.120s...", s_fake_response);
}

// ── Gate table ───────────────────────────────────────────────────────────────
//
// All offsets are from load base. Verified against libmodcore.so
// BuildID sha1=a9635e204ac40e4843bb092c20c5d3f0dcb2ebd9.
//
// Return-value convention:
//   bool/int success  → MOV W0,#1 / RET
//   bool/int failure  → MOV W0,#0 / RET
//   void*   null      → MOV X0,#0 / RET   (only when caller ignores or null-checks)
//   jstring echo      → MOV X0,X2 / RET   (echo first jstring param — NEVER return 0/1 for jstring)
//   void              → RET / NOP

struct Gate {
    const char* name;
    uintptr_t   offset;   // from load base
    uint32_t    patch[2]; // 8 bytes: instruction at entry + instruction at entry+4
};

static constexpr Gate GATES[] = {

    // ── License / integrity gates (JNI entries — verified via RELA.dyn) ─────

    // checkIntegrity(String) -> bool: always return true (1)
    { "checkIntegrity",        0x0243a4u, { A64_MOV_W0_1,   A64_RET } },

    // requireLicense() -> bool: return false = "no license required"
    { "requireLicense",        0x023c64u, { A64_MOV_W0_0,   A64_RET } },

    // verifyResponse(String, long[]) -> int: return 0 = accepted
    { "verifyResponse",        0x0216bcu, { A64_MOV_W0_0,   A64_RET } },

    // unlockFeatures(byte[]) -> bool: return true = unlocked
    { "unlockFeatures",        0x023500u, { A64_MOV_W0_1,   A64_RET } },

    // lib_integrity_phdr_cb (internal phdr callback): return 0 = pass
    { "lib_integrity_phdr_cb", 0x0ae1dcu, { A64_MOV_W0_0,   A64_RET } },

    // openIntegrityArchive(String) -> int: return 1 = success
    { "openIntegrityArchive",  0x023fd8u, { A64_MOV_W0_1,   A64_RET } },

    // closeIntegrityArchive(int) -> void: immediate return
    { "closeIntegrityArchive", 0x0242b0u, { A64_RET,         A64_NOP } },

    // buildRequest(String, String) -> String:
    //   CRASH FIX: was MOV X0,#1 (garbage non-null ptr). Must echo first
    //   jstring arg (X2) back as the return value. verifyResponse gate
    //   still kills the follow-up verify so the value is never parsed.
    //   X0=JNIEnv*, X1=obj, X2=first jstring → MOV X0,X2 / RET
    { "buildRequest",          0x020b9cu, { A64_MOV_X0_X2,  A64_RET } },

    // lockAll() -> void: skip (would lock all features)
    { "lockAll",               0x023d2cu, { A64_RET,         A64_NOP } },

    // ── CRASH FIX: store subsystem — JNI-registered entry points ─────────
    //
    // storeLoad() -> String[]: return null (empty array) — kills key restore
    { "storeLoad_jni",         0x025b70u, { A64_MOV_X0_0,   A64_RET } },

    // storeSave(String, long) -> void: immediate return — never writes key
    { "storeSave_jni",         0x0279ccu, { A64_RET,         A64_NOP } },

    // storeInit(String, String, String) -> void: skip initialisation
    { "storeInit_jni",         0x025530u, { A64_RET,         A64_NOP } },

    // storeClear() -> void: no-op
    { "storeClear_jni",        0x027f28u, { A64_RET,         A64_NOP } },

    // ── License shape validators ──────────────────────────────────────────

    // keyShapeOk(String) -> bool: always true
    { "keyShapeOk",            0x025070u, { A64_MOV_W0_1,   A64_RET } },

    // normalizeKey(String) -> String:
    //   CRASH FIX: was MOV X0,#0 (null). Must echo jstring argument back.
    //   X0=JNIEnv*, X1=obj, X2=jstring key → MOV X0,X2 / RET
    //   The onClick handler (com.manifest.ontop.G) calls .length() on the
    //   returned String — null dereference → NPE → crash confirmed in log.
    { "normalizeKey",          0x024d88u, { A64_MOV_X0_X2,  A64_RET } },

    // ── CRASH FIX: internal store helpers (belt-and-suspenders) ──────────
    //
    // internal storeLoad helper (reads key from disk, feeds HMAC):
    { "storeLoad_internal",    0x0283d0u, { A64_MOV_W0_0,   A64_RET } },

    // internal storeSave helper (writes key to disk):
    { "storeSave_internal",    0x028b64u, { A64_MOV_W0_0,   A64_RET } },

    // inner key-restore function called directly from JNI_OnLoad path:
    { "loadSavedKey_inner",    0x0280d8u, { A64_MOV_W0_0,   A64_RET } },
};

static constexpr size_t N_GATES = sizeof(GATES) / sizeof(GATES[0]);

// ── License state struct offsets ──────────────────────────────────────────────
// Confirm with Ghidra (.data segment, global written by verifyResponse path).
static constexpr uintptr_t LICENSE_STATE_OFFSET  = 0x1c0a00u;
static constexpr uintptr_t LICENSE_KEY_OFFSET    = 0x1c0a40u;
static constexpr uintptr_t LICENSE_EXPIRY_OFFSET = 0x1c0a08u;

static void write_license_state(uintptr_t base) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;
    int       pg_size = getpagesize();

    // ── status + flags ──
    {
        uintptr_t addr = base + LICENSE_STATE_OFFSET;
        uintptr_t pg   = addr & ~(uintptr_t)(pg_size - 1);
        mprotect(reinterpret_cast<void*>(pg), pg_size * 2, PROT_READ | PROT_WRITE);
        uint32_t* s = reinterpret_cast<uint32_t*>(addr);
        s[0] = 1u;           // status = active
        s[1] = 0xFFFFFFFFu;  // flags  = all features
        mprotect(reinterpret_cast<void*>(pg), pg_size * 2, PROT_READ);
    }

    // ── expiresAt (int64 ms) ──
    {
        uintptr_t addr = base + LICENSE_EXPIRY_OFFSET;
        uintptr_t pg   = addr & ~(uintptr_t)(pg_size - 1);
        mprotect(reinterpret_cast<void*>(pg), pg_size * 2, PROT_READ | PROT_WRITE);
        *reinterpret_cast<long long*>(addr) = expires;
        mprotect(reinterpret_cast<void*>(pg), pg_size * 2, PROT_READ);
    }

    // ── stored key string ──
    {
        uintptr_t addr = base + LICENSE_KEY_OFFSET;
        uintptr_t pg   = addr & ~(uintptr_t)(pg_size - 1);
        mprotect(reinterpret_cast<void*>(pg), pg_size * 2, PROT_READ | PROT_WRITE);
        strncpy(reinterpret_cast<char*>(addr), "6957-N8BJ-BGYB-4VJA-NLXV", 64);
        mprotect(reinterpret_cast<void*>(pg), pg_size * 2, PROT_READ);
    }

    LOGI("license state written — expires=%lld days=%d", expires, DAYS);
}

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
        if (b) { LOGI("base 0x%lx", (unsigned long)b); return b; }
    }
    LOGE("libmodcore not in maps");
    return 0;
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
    LOGI("gates %d/%zu", ok, N_GATES);
    write_license_state(base);
}

// ── Spin-wait thread ──────────────────────────────────────────────────────────
static void* wait_and_patch(void*) {
    uintptr_t base = 0;
    for (int i = 0; i < 400 && !base; ++i) {
        usleep(10000);
        base = find_base();
    }
    if (!base) { LOGE("timed out"); return nullptr; }

    // Settle delay: let libmodcore JNI_OnLoad register its JNI methods
    // before we patch them. 20 ms covers the registration loop.
    usleep(20000);
    apply_all(base);
    return nullptr;
}

// ── JNI_OnLoad ───────────────────────────────────────────────────────────────
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad");
    build_fake_response();
    uintptr_t base = find_base();
    if (base) {
        apply_all(base);
    } else {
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
