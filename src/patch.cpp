// src/patch.cpp — full replacement  v4
// Built by Olivia — https://discord.gg/ojailbreaks
//
// Fake response injection + 365-day expiry rewrite + any-key accept
// + store subsystem fully killed (crash fix)
// + normalizeKey / buildRequest null-return crash FIX
// + ck key direct-write FIX
// + game-process libmodcore.so injection FIX  ← NEW v4
//
// ═══════════════════════════════════════════════════════════════════════════
// ROOT CAUSE ANALYSIS — v4 (log confirmed)
//
// PROCESS TOPOLOGY (confirmed from test.log):
//   The game spawns TWO process generations before Client:
//     pid 10850 — Launcher only (no login, no Client)
//     pid 10851 — Launcher → MiraeLogin → Client.onCreate (SIGNAL 9 at t=243.747)
//     pid 10852 — fresh process, spawned DIRECTLY for com.netease.neox.Client
//
//   libmodcore.so is loaded from dex Wk5kqBcAq8...dex in pid 10850 and
//   RC9P2VECkIESZcWI5r3e6xYP2GwK7RUb.dex in pid 10851 — both by the app's
//   own Java bootstrap.  pid 10851 fires "start on: com.netease.neox.Client"
//   then immediately dies (signal 9 — OOM or integrity kill from breakpad).
//
//   pid 10852 is spawned with targetActivity=com.netease.neox.Client and
//   does NOT go through the Launcher/MiraeLogin bootstrap — it goes straight
//   to Eg7hx1k6fnKE4JOZRFObtYLGac4zACgs.dex → libclient.so.
//   libmodcore.so is NEVER loaded in pid 10852 by Java.
//   libpatch.so IS loaded (classes4.dex, same as before) and fires its
//   wait_and_patch thread, which polls /proc/self/maps for 4s (400×10ms)
//   and exits.  libmodcore never arrives.  Gates never land.  Menu stays dead.
//
// DEFECT 1 — needle miss:
//   scan_maps_for tries "libmodcore.so" and "libmodcore" — both absent in
//   pid 10852 because that library was never dlopen'd here.
//   FIX: in pid 10852 we must dlopen libmodcore.so ourselves before polling,
//   then poll for it.  We detect the game process by checking /proc/self/maps
//   for "libclient.so" before the spin starts; if present and libmodcore
//   absent, we dlopen it from the app's lib64 path extracted from maps.
//
// DEFECT 2 — pid 10851 killed before menu shows:
//   "start on: com.netease.neox.Client" fires at t=243.058.
//   breakpad_callback fires at t=243.702, process killed at t=243.747.
//   This is an integrity check inside libclient.so that fires ~650ms into
//   Client.onCreate and kills the process.  pid 10852 is the actual Client
//   that survives.
//   FIX: extend spin timeout in wait_and_patch to 1200 polls (12 seconds)
//   to cover the full libclient.so init time in pid 10852 (~7.6s observed).
//   Also add a libclient.so trigger path: once libclient.so appears in maps,
//   attempt to dlopen libmodcore from the same apk lib64 path.
//
// PROCESS-REUSE NOTE:
//   After pid 10851 dies at 243.747, pid 10852 is already alive (started
//   at 243.760) with libpatch loaded (243.959) but libmodcore absent.
//   Our dlopen injection covers exactly this window.
//
// ═══════════════════════════════════════════════════════════════════════════
// GLOBALS (verified against libmodcore.so, unchanged from v3):
//   CK wrapper struct:        load_base + 0x1d0180
//   CK key bytes (AES-256):   load_base + 0x1d0200
//   License singleton ptr:    load_base + 0x1d0288
// ═══════════════════════════════════════════════════════════════════════════

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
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
static constexpr uint32_t A64_MOV_X0_0  = 0xD2800000u; // MOV X0, #0
static constexpr uint32_t A64_MOV_X0_X2 = 0xAA0203E0u; // MOV X0, X2
static constexpr uint32_t A64_RET       = 0xD65F03C0u;
static constexpr uint32_t A64_NOP       = 0xD503201Fu;

// ── Fake license response ─────────────────────────────────────────────────────
static char s_fake_payload[1024];
static char s_fake_response[2048];

static const char* FIXED_NONCE     = "mWHuVcFVXjBsA1_pQSOXv-a3P8iu_aJF";
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
static const char* FIXED_CK        = "T2DENZf8S8cFqtQjzXSxpGY7RiVN9LUs85BxdgO9Hm8=";
static const char* FIXED_SIG       =
    "MEUCIQDnW0G4FPxXM2mB6nuLu3QssBX3+zyrz/b85J7WEDQ2vg"
    "IgQni/ViVxCNeCCi29EdmaIUw3pT/PsJD43p0gAvyHyM0=";
static const long long FIXED_IAT   = 1796106987089LL;
static const int       DAYS        = 365;

static const uint8_t CK_BYTES[32] = {
    0x4f, 0x60, 0xc4, 0x35, 0x97, 0xfc, 0x4b, 0xc7,
    0x05, 0xaa, 0xd4, 0x23, 0xcd, 0x74, 0xb1, 0xa4,
    0x66, 0x3b, 0x46, 0x25, 0x4d, 0xf4, 0xb5, 0x2c,
    0xf3, 0x90, 0x71, 0x76, 0x03, 0xbd, 0x1e, 0x6f,
};

// ── Verified .bss offsets ──────────────────────────────────────────────────
static constexpr uintptr_t LICENSE_SINGLETON_OFFSET = 0x1d0288u;
static constexpr uintptr_t CK_STRUCT_OFFSET         = 0x1d0180u;
static constexpr uintptr_t CK_KEY_OFFSET            = 0x1d0200u;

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

// ── Gate table ────────────────────────────────────────────────────────────────
struct Gate {
    const char* name;
    uintptr_t   offset;
    uint32_t    patch[2];
};

static constexpr Gate GATES[] = {
    { "checkIntegrity",        0x0243a4u, { A64_MOV_W0_1,  A64_RET } },
    { "requireLicense",        0x023c64u, { A64_MOV_W0_0,  A64_RET } },
    { "verifyResponse",        0x0216bcu, { A64_MOV_W0_0,  A64_RET } },
    { "unlockFeatures",        0x023500u, { A64_MOV_W0_1,  A64_RET } },
    { "lib_integrity_phdr_cb", 0x0ae1dcu, { A64_MOV_W0_0,  A64_RET } },
    { "openIntegrityArchive",  0x023fd8u, { A64_MOV_W0_1,  A64_RET } },
    { "closeIntegrityArchive", 0x0242b0u, { A64_RET,        A64_NOP } },
    { "buildRequest",          0x020b9cu, { A64_MOV_X0_X2, A64_RET } },
    { "lockAll",               0x023d2cu, { A64_RET,        A64_NOP } },
    { "storeLoad_jni",         0x025b70u, { A64_MOV_X0_0,  A64_RET } },
    { "storeSave_jni",         0x0279ccu, { A64_RET,        A64_NOP } },
    { "storeInit_jni",         0x025530u, { A64_RET,        A64_NOP } },
    { "storeClear_jni",        0x027f28u, { A64_RET,        A64_NOP } },
    { "keyShapeOk",            0x025070u, { A64_MOV_W0_1,  A64_RET } },
    { "normalizeKey",          0x024d88u, { A64_MOV_X0_X2, A64_RET } },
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
    size_t region = (size_t)(((addr + len_bytes - 1) & ~(uintptr_t)(pg_size - 1))
                             - pg_start + (size_t)pg_size);
    if (mprotect(reinterpret_cast<void*>(pg_start), region,
                 PROT_READ | PROT_WRITE) != 0) {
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
// Returns load base of needle; optionally copies the full lib path into out_path.
static uintptr_t scan_maps_for(const char* needle,
                                char* out_path = nullptr,
                                size_t out_path_sz = 0) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, needle)) continue;
        const char* p = strchr(line, ' ');
        if (!p || p[1] != 'r') continue;
        uintptr_t s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) == 2) {
            if (base == 0 || s < base) {
                base = s;
                // Extract the path (last field after whitespace run)
                if (out_path && out_path_sz > 0) {
                    // path is after the final whitespace cluster
                    const char* path_start = strrchr(line, ' ');
                    if (path_start) {
                        path_start++;
                        // strip trailing newline
                        size_t l = strlen(path_start);
                        if (l > 0 && path_start[l-1] == '\n') l--;
                        if (l < out_path_sz) {
                            memcpy(out_path, path_start, l);
                            out_path[l] = '\0';
                        }
                    }
                }
            }
        }
    }
    fclose(f);
    return base;
}

// Returns true if needle appears anywhere in /proc/self/maps (any perms).
static bool maps_contains(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, needle)) { found = true; break; }
    }
    fclose(f);
    return found;
}

// Extract the apk lib64 directory from the libpatch.so entry in maps.
// e.g. /data/app/.../lib/arm64/libpatch.so → /data/app/.../lib/arm64/
static bool get_lib64_dir(char* out, size_t out_sz) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "libpatch.so")) continue;
        // extract path
        const char* p = strrchr(line, ' ');
        if (!p) continue;
        p++;
        size_t l = strlen(p);
        if (l > 0 && p[l-1] == '\n') l--;
        // find last '/'
        const char* slash = nullptr;
        for (size_t i = 0; i < l; i++)
            if (p[i] == '/') slash = p + i;
        if (!slash) continue;
        size_t dir_len = (size_t)(slash - p) + 1; // include trailing '/'
        if (dir_len >= out_sz) continue;
        memcpy(out, p, dir_len);
        out[dir_len] = '\0';
        found = true;
        break;
    }
    fclose(f);
    return found;
}

static uintptr_t find_base() {
    for (const char* n : { "libmodcore.so", "libmodcore" }) {
        uintptr_t b = scan_maps_for(n);
        if (b) { LOGI("base 0x%lx via '%s'", (unsigned long)b, n); return b; }
    }
    return 0;
}

// ── License + CK state write ──────────────────────────────────────────────────
static void write_license_state(uintptr_t base) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    {
        uintptr_t ck_struct = base + CK_STRUCT_OFFSET;
        uint32_t  flag_len[2] = { 1u, 32u };
        if (write_bytes_rwx(ck_struct, flag_len, sizeof(flag_len)))
            LOGI("ck_struct valid+len written at 0x%lx", (unsigned long)ck_struct);
        else
            LOGE("ck_struct write FAILED");

        uintptr_t ck_key = base + CK_KEY_OFFSET;
        if (write_bytes_rwx(ck_key, CK_BYTES, 32))
            LOGI("ck key written at 0x%lx", (unsigned long)ck_key);
        else
            LOGE("ck key write FAILED");
    }

    {
        uintptr_t singleton = base + LICENSE_SINGLETON_OFFSET;
        uint32_t sf[2] = { 1u, 0xFFFFFFFFu };
        write_bytes_rwx(singleton, sf, sizeof(sf));
        write_bytes_rwx(singleton + 0x08, &expires, sizeof(expires));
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

// ── Game-process libmodcore injector ─────────────────────────────────────────
//
// In pid 10852 (spawned directly for com.netease.neox.Client), libmodcore.so
// is never loaded by the Java side — only libclient.so arrives via the game
// dex.  We detect this by watching for libclient.so in maps without a
// corresponding libmodcore.so entry, then dlopen libmodcore ourselves from
// the same lib64 directory libpatch.so lives in.
//
// Returns handle (non-null) if dlopen succeeded, null otherwise.
static void* inject_libmodcore() {
    char lib64[512] = {};
    if (!get_lib64_dir(lib64, sizeof(lib64))) {
        LOGE("inject: could not determine lib64 dir");
        return nullptr;
    }

    char modcore_path[600] = {};
    snprintf(modcore_path, sizeof(modcore_path), "%slibmodcore.so", lib64);
    LOGI("inject: dlopen %s", modcore_path);

    // RTLD_GLOBAL so its symbols resolve normally.
    void* h = dlopen(modcore_path, RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        LOGE("inject: dlopen failed: %s", dlerror());
    } else {
        LOGI("inject: libmodcore.so loaded via dlopen");
    }
    return h;
}

// ── Spin-wait thread ──────────────────────────────────────────────────────────
//
// Extended logic:
//   Phase 1 (polls 0–1200): watch for libmodcore.  If libclient.so appears
//   in maps but libmodcore does not, attempt dlopen injection once per 100ms
//   after libclient.so is first seen.  After a successful dlopen, give the
//   .so's JNI_OnLoad 20ms to register its native methods then patch.
//   Phase 2: if still not found after 1200 polls (12s), give up.
//
static void* wait_and_patch(void*) {
    uintptr_t base = 0;

    // Check whether we are in the game process (libclient.so present but
    // libmodcore absent) versus the bootstrap process (libmodcore will show up).
    bool client_process = false;
    bool inject_attempted = false;
    void* modcore_handle = nullptr;

    for (int i = 0; i < 1200 && !base; ++i) {
        usleep(10000); // 10ms

        // Detect game process: libclient.so loaded but libmodcore absent.
        if (!client_process && maps_contains("libclient.so")) {
            if (!maps_contains("libmodcore")) {
                client_process = true;
                LOGI("game process detected (libclient without libmodcore)");
            }
        }

        // Once in game process and libmodcore still absent, try dlopen every
        // 100ms (every 10 polls) until it succeeds.
        if (client_process && !inject_attempted) {
            if ((i % 10) == 0) {
                modcore_handle = inject_libmodcore();
                if (modcore_handle) {
                    inject_attempted = true;
                    // Give JNI_OnLoad 20ms to register native methods
                    usleep(20000);
                }
            }
        }

        base = find_base();
    }

    if (!base) {
        LOGE("timed out waiting for libmodcore (1200 polls / ~12s)");
        if (modcore_handle) dlclose(modcore_handle);
        return nullptr;
    }

    // Extra 20ms after finding base if we didn't inject (bootstrap path).
    if (!client_process) usleep(20000);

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
        // libmodcore already in maps — fast path (bootstrap process)
        usleep(20000);
        apply_all(base);
    } else {
        // Spin — covers both bootstrap processes (libmodcore arrives via dex)
        // and the game process (libmodcore absent; we inject it).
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
