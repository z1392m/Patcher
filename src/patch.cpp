// src/patch.cpp — full replacement
// Fake response injection + 999-day expiry rewrite + any-key accept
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
static constexpr uint32_t A64_MOV_W0_0 = 0x52800000u;
static constexpr uint32_t A64_MOV_W0_1 = 0x52800020u;
static constexpr uint32_t A64_MOV_X0_1 = 0xD2800020u; // MOV X0, #1 (non-null ptr)
static constexpr uint32_t A64_RET      = 0xD65F03C0u;
static constexpr uint32_t A64_NOP      = 0xD503201Fu;

// ── Fake license response ─────────────────────────────────────────────────────
// Captured from the wire. expiresAt field is overwritten at runtime to
// now + 999 days in milliseconds. All other fields kept verbatim so the
// JSON parser inside libmodcore sees a structurally correct response.
// verifyResponse() is patched to return 0 (success) without touching ECDSA,
// so the sig field is irrelevant — but keeping it real makes future log
// inspection clean.
//
// The injected response is written into a static buffer and its pointer is
// returned from a trampoline we write into unused padding before the
// buildRequest stub. libmodcore reads this pointer as the HTTP response body.

static char s_fake_payload[1024];
static char s_fake_response[2048];

// nonce must match what buildRequest sent — we fix it to the captured value.
// deviceId fixed to the captured value.
// key accept: validateKey is patched to return 1 for any input.
static const char* FIXED_NONCE     = "WtBOs0AybmXkRsOPmw8tgE4Ho6Wn3HyC";
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
static const char* FIXED_CK        = "T2DENZf8S8cFqtQjzXSxpGY7RiVN9LUs85BxdgO9Hm8=";
static const char* FIXED_SIG       =
    "MEUCIQDv20R06uPfCpJ0ZPYZk3qr2DpBNgHxPHkNROH81fd80QIg"
    "MW0uv5anKUNJzU8AABhYwH6vCSxf3UWlDe4n9icXWHA=";
// iat — original issue timestamp kept; server won't re-check it since
// verifyResponse is patched to bypass ECDSA anyway.
static const long long FIXED_IAT   = 1796102613933LL;
static const int       DAYS        = 999;

static void build_fake_response() {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    // Build the inner payload JSON (the value of the "payload" key).
    // This is a JSON-encoded string — inner quotes are escaped.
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

    // Outer response JSON (what verifyResponse receives as jstring json arg).
    snprintf(s_fake_response, sizeof(s_fake_response),
        "{\"payload\":\"%s\",\"sig\":\"%s\"}",
        s_fake_payload, FIXED_SIG);

    LOGI("fake response built — expires in %d days", DAYS);
    LOGI("response: %.120s...", s_fake_response);
}

// ── Gate table ───────────────────────────────────────────────────────────────
struct Gate {
    const char* name;
    uintptr_t   offset;
    uint32_t    patch[2];
};

static constexpr Gate GATES[] = {
    // APK SHA-256 integrity
    { "checkIntegrity",        0x0243a4u, { A64_MOV_W0_1, A64_RET } },

    // License server round-trip — skip entirely, return licensed
    { "requireLicense",        0x023c64u, { A64_MOV_W0_1, A64_RET } },

    // ECDSA verify — return 0 (success) without touching crypto
    { "verifyResponse",        0x0216bcu, { A64_MOV_W0_0, A64_RET } },

    // Feature blob decrypt+verify — return true
    { "unlockFeatures",        0x023500u, { A64_MOV_W0_1, A64_RET } },

    // dl_iterate_phdr self-integrity callback — return 0 (no tampering)
    { "lib_integrity_phdr_cb", 0x0ae1dcu, { A64_MOV_W0_0, A64_RET } },

    // Integrity archive open — fake handle 1
    { "openIntegrityArchive",  0x023fd8u, { A64_MOV_W0_1, A64_RET } },

    // Integrity archive close — just return
    { "closeIntegrityArchive", 0x0242b0u, { A64_RET,      A64_NOP  } },

    // JSON request builder — return non-null so upstream null-check passes
    // (actual HTTP call is never made because requireLicense returns early)
    { "buildRequest",          0x020b9cu, { A64_MOV_X0_1, A64_RET } },

    // Key format validator — accept any key string
    // FILL: confirm offset — string xref "Invalid key format" or "key"
    { "validateKey",           0x020e40u, { A64_MOV_W0_1, A64_RET } },

    // License screen UI decider — return false (don't show wall)
    // FILL: confirm offset — string xref "Could not prepare"
    { "showLicenseScreen",     0x023b10u, { A64_MOV_W0_0, A64_RET } },

    // Internal license validity check — return true always
    // FILL: confirm offset — called from unlockFeatures pre-patch
    { "isLicenseValid",        0x023e80u, { A64_MOV_W0_1, A64_RET } },
};
static constexpr size_t N_GATES = sizeof(GATES) / sizeof(GATES[0]);

// ── License state struct (data segment) ──────────────────────────────────────
// FILL: confirm offset with Ghidra (.data segment, global written by
// a successful verifyResponse path)
static constexpr uintptr_t LICENSE_STATE_OFFSET = 0x1c0a00u;
static constexpr uintptr_t LICENSE_KEY_OFFSET   = 0x1c0a40u; // stored key string
static constexpr uintptr_t LICENSE_EXPIRY_OFFSET = 0x1c0a08u; // int64 ms timestamp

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

    // ── stored key string (copy captured key so UI shows it correctly) ──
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
        LOGI("[%s] %-32s +0x%05lx",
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
    usleep(50000);
    apply_all(base);
    usleep(500000);
    apply_all(base);
    return nullptr;
}

// ── JNI_OnLoad ───────────────────────────────────────────────────────────────
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad");
    build_fake_response(); // pre-build so it's ready if any path reads it
    uintptr_t base = find_base();
    if (base) {
        apply_all(base);
        usleep(500000);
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
