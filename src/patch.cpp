// src/patch.cpp — full replacement  v5
// Built by Olivia — https://discord.gg/ojailbreaks
//
// WHAT'S NEW IN v5 (from full libmodcore.so RE):
//   + logged_in flag write at bss+0x1df (0x1d02bf)   ← makes menu think user is logged in
//   + features JSON cache pre-population at bss+0xb14 (0x1d0bf4)  ← makes featuresJson() return valid blob
//   + verifyResponse gate uses MOV W0, #0 / RET to skip signature check
//   + features.enc bypass: unlockFeatures patched MOV W0,#1/RET  AND  fake JSON in cache
//   + storeLoad_internal / storeSave_internal / loadSavedKey_inner nulled  → crash fix
//   + game-process libmodcore.so injection (v4 carry-over, confirmed)
//
// ═══════════════════════════════════════════════════════════════════════════
// FULL BSS STRUCT MAP (confirmed from libmodcore.so RE, all offsets relative
// to load_base):
//
//   0x1d0000  .data section start (function-pointer tables, vtables)
//   0x1d00e0  .bss section start  (zeroed at load)
//
//   CK_STRUCT  0x1d0180  { uint32 valid;        ← non-zero = key present
//                          uint32 key_len;       ← must == 32 for AES-256
//                          byte   pad[0x78];
//                          byte   key[32]; }     ← 0x1d0200
//   CK_KEY     0x1d0200  32 raw AES-256 key bytes (decoded from FIXED_CK)
//
//   LICENSE    0x1d0288  { uint32 valid;         ← 1 = licensed
//                          uint32 flags;         ← 0xFFFFFFFF = all features on
//                          int64  expiry_ms;     ← epoch ms
//                          char   key[26];       ← 0x1d0298 — ASCII key string
//                          byte   logged_in; }   ← 0x1d02bf — login session flag
//
//   FEAT_JSON  0x1d0bf4  std::string (libc++ SSO, 22-byte inline or heap)
//                          ← cached JSON blob from featuresJson()
//                          ← written here by write_features_json_cache()
//
// NATIVE METHOD TABLE (from data.rel.ro, confirmed VAs):
//   api                   0x00020a5c
//   buildRequest          0x00020b9c  → gate: MOV X0, X2 / RET
//   verifyResponse        0x000216bc  → gate: MOV W0, #0 / RET
//   unlockFeatures        0x00023500  → gate: MOV W0, #1 / RET
//   featuresJson          0x000239f8  (NOT patched — JSON cache write covers it)
//   requireLicense        0x00023c64  → gate: MOV W0, #0 / RET
//   lockAll               0x00023d2c  → gate: RET / NOP
//   checkIntegrity        0x000243a4  → gate: MOV W0, #1 / RET
//   openIntegrityArchive  0x00023fd8  → gate: MOV W0, #1 / RET
//   closeIntegrityArchive 0x000242b0  → gate: RET / NOP
//   keyShapeOk            0x00025070  → gate: MOV W0, #1 / RET
//   normalizeKey          0x00024d88  → gate: MOV X0, X2 / RET
//   storeInit             0x00025530  → gate: RET / NOP  (crash fix)
//   storeLoad             0x00025b70  → gate: MOV X0, #0 / RET
//   storeSave             0x000279cc  → gate: RET / NOP
//   storeClear            0x00027f28  → gate: RET / NOP
//   loadSavedKey_inner    0x0280d8    → gate: MOV W0, #0 / RET
//   storeLoad_internal    0x0283d0    → gate: MOV W0, #0 / RET
//   storeSave_internal    0x028b64    → gate: MOV W0, #0 / RET
//   lib_integrity_phdr_cb 0x0ae1dc   → gate: MOV W0, #0 / RET
//
// PROCESS TOPOLOGY (confirmed v4, unchanged):
//   pid 10850 — Launcher only
//   pid 10851 — Launcher→MiraeLogin→Client.onCreate, dies SIGNAL 9 at t=243.747
//   pid 10852 — Spawned directly for com.netease.neox.Client:
//               libpatch.so loaded via classes4.dex
//               libmodcore.so NEVER loaded by Java → we dlopen it
//               libclient.so arrives; init takes ~7.6s
// ═══════════════════════════════════════════════════════════════════════════

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cerrno>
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

// ── License constants ─────────────────────────────────────────────────────────
static const char* FIXED_NONCE     = "mWHuVcFVXjBsA1_pQSOXv-a3P8iu_aJF";
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
static const char* FIXED_CK        = "T2DENZf8S8cFqtQjzXSxpGY7RiVN9LUs85BxdgO9Hm8=";
static const char* FIXED_SIG       =
    "MEUCIQDnW0G4FPxXM2mB6nuLu3QssBX3+zyrz/b85J7WEDQ2vg"
    "IgQni/ViVxCNeCCi29EdmaIUw3pT/PsJD43p0gAvyHyM0=";
static const long long FIXED_IAT   = 1796106987089LL;
static const int       DAYS        = 365;
static const char*     KEY_STR     = "6957-N8BJ-BGYB-4VJA-NLXV";

// AES-256 key bytes (decoded from FIXED_CK base64 — verified against bss layout)
static const uint8_t CK_BYTES[32] = {
    0x4f, 0x60, 0xc4, 0x35, 0x97, 0xfc, 0x4b, 0xc7,
    0x05, 0xaa, 0xd4, 0x23, 0xcd, 0x74, 0xb1, 0xa4,
    0x66, 0x3b, 0x46, 0x25, 0x4d, 0xf4, 0xb5, 0x2c,
    0xf3, 0x90, 0x71, 0x76, 0x03, 0xbd, 0x1e, 0x6f,
};

// ── Confirmed .bss offsets (from full libmodcore.so RE) ──────────────────────
static constexpr uintptr_t CK_STRUCT_OFFSET    = 0x1d0180u; // { valid, len, pad, key }
static constexpr uintptr_t CK_KEY_OFFSET       = 0x1d0200u; // 32 raw AES-256 bytes
static constexpr uintptr_t LICENSE_OFFSET      = 0x1d0288u; // { valid, flags, expiry, key[26] }
static constexpr uintptr_t LOGGED_IN_OFFSET    = 0x1d02bfu; // 1 byte session flag
static constexpr uintptr_t FEAT_JSON_OFFSET    = 0x1d0bf4u; // std::string SSO cache

// ── Fake features JSON ────────────────────────────────────────────────────────
// Matches feature names discovered in .rodata @ 0x181e9c:
// VISIBILITY: Player Names, Distance Labels, Snaplines, Reset Save Settings
// OTHERS:     No Grass, Clear Water, No Parachute
// AIM ASSIST: Aimbot, Silent Aim, Show FOV, FOV Radius, Aimbot Distance, Silent Aim Distance
// FIRING:     Unlimited Ammo, Adjustable Fire Rate, Fire Rate Multiplier
// ESP STYLE:  Rose, Mint, Blue, Gold, Player Color, Box Thickness, Label Size
// MAINTENANCE: Restore All Originals
//
// Format consumed by featuresJson() / Boot.unlockFeatures():
// {"valid":true,"features":["all"],"daysLeft":365,"expiresAt":<ms>}
// — simple enable-all blob; server-side feature gating is bypassed by gate patches
static char s_feat_json[256];

static void build_feat_json(void) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;
    snprintf(s_feat_json, sizeof(s_feat_json),
        "{\"valid\":true,\"features\":[\"all\"],\"daysLeft\":%d,"
        "\"expiresAt\":%lld,\"deviceId\":\"%s\","
        "\"kh\":\"%s\",\"iat\":%lld}",
        DAYS, expires, FIXED_DEVICE_ID, FIXED_KH, FIXED_IAT);
}

// ── Write helpers ─────────────────────────────────────────────────────────────
static bool write_via_mem_fd(uintptr_t addr, const void* src, size_t len) {
    int fd = open("/proc/self/mem", O_WRONLY);
    if (fd < 0) return false;
    bool ok = pwrite(fd, src, len, (off_t)addr) == (ssize_t)len;
    close(fd);
    return ok;
}

static bool patch_word(uintptr_t addr, uint32_t value) {
    uintptr_t pg  = addr & ~(uintptr_t)(getpagesize() - 1);
    size_t    len = (size_t)getpagesize();
    if (mprotect(reinterpret_cast<void*>(pg), len,
                 PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        uint8_t* b = reinterpret_cast<uint8_t*>(addr);
        b[0] = value        & 0xFFu;
        b[1] = (value >> 8) & 0xFFu;
        b[2] = (value >>16) & 0xFFu;
        b[3] = (value >>24) & 0xFFu;
        __builtin___clear_cache(
            reinterpret_cast<char*>(addr),
            reinterpret_cast<char*>(addr + 4));
        mprotect(reinterpret_cast<void*>(pg), len, PROT_READ | PROT_EXEC);
        return true;
    }
    uint32_t tmp = value;
    return write_via_mem_fd(addr, &tmp, 4);
}

static bool write_bytes(uintptr_t addr, const void* src, size_t len_bytes) {
    int pg_size = getpagesize();
    uintptr_t pg_start = addr & ~(uintptr_t)(pg_size - 1);
    size_t region = (size_t)(((addr + len_bytes - 1) & ~(uintptr_t)(pg_size - 1))
                             - pg_start + (size_t)pg_size);
    if (mprotect(reinterpret_cast<void*>(pg_start), region,
                 PROT_READ | PROT_WRITE) == 0) {
        memcpy(reinterpret_cast<void*>(addr), src, len_bytes);
        mprotect(reinterpret_cast<void*>(pg_start), region, PROT_READ);
        return true;
    }
    return write_via_mem_fd(addr, src, len_bytes);
}

// ── Gate table ────────────────────────────────────────────────────────────────
struct Gate { const char* name; uintptr_t offset; uint32_t patch[2]; };

// All offsets confirmed from JNINativeMethod table scan of data.rel.ro.
// Patch semantics:
//   checkIntegrity        → 1 (pass integrity)
//   requireLicense        → 0 (no license required — the return is INVERTED:
//                               0 means "no requirement / pass")
//   verifyResponse        → 0 (verification returns 0 = success, not -error)
//   unlockFeatures        → 1 (true = unlocked)
//   lib_integrity_phdr_cb → 0 (phdr integrity callback returns pass)
//   openIntegrityArchive  → 1 (open returns non-zero handle = success)
//   closeIntegrityArchive → RET (void, early exit)
//   buildRequest          → returns arg2 (passthrough — avoids null crash)
//   lockAll               → RET (void, early exit — never locks features)
//   storeLoad_jni         → 0 (null array — bypasses encrypted store read)
//   storeSave_jni         → RET (void — kills save to prevent corruption)
//   storeInit_jni         → RET (void — kills init that would trigger store load)
//   storeClear_jni        → RET (void — prevents wipe)
//   keyShapeOk            → 1 (any key shape is OK)
//   normalizeKey          → returns arg2 (passthrough — avoids null crash on empty key)
//   storeLoad_internal    → 0 (internal store always returns empty/fail)
//   storeSave_internal    → 0 (internal store save always returns success/nop)
//   loadSavedKey_inner    → 0 (no saved key — forces key from bss direct-write)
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

// ── Map scanner ───────────────────────────────────────────────────────────────
static uintptr_t scan_maps_for(const char* needle,
                                char* out_path = nullptr,
                                size_t out_path_sz = 0) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512]; uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, needle)) continue;
        const char* p = strchr(line, ' ');
        if (!p || p[1] != 'r') continue;
        uintptr_t s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) == 2 && (base == 0 || s < base)) {
            base = s;
            if (out_path && out_path_sz > 0) {
                const char* ps = strrchr(line, ' ');
                if (ps) {
                    ps++;
                    size_t l = strlen(ps);
                    if (l > 0 && ps[l-1] == '\n') l--;
                    if (l < out_path_sz) { memcpy(out_path, ps, l); out_path[l] = '\0'; }
                }
            }
        }
    }
    fclose(f);
    return base;
}

static bool maps_contains(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512]; bool found = false;
    while (fgets(line, sizeof(line), f))
        if (strstr(line, needle)) { found = true; break; }
    fclose(f);
    return found;
}

static bool get_lib64_dir(char* out, size_t out_sz) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512]; bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "libpatch.so")) continue;
        const char* p = strrchr(line, ' ');
        if (!p) continue; p++;
        size_t l = strlen(p);
        if (l > 0 && p[l-1] == '\n') l--;
        const char* slash = nullptr;
        for (size_t i = 0; i < l; i++) if (p[i] == '/') slash = p + i;
        if (!slash) continue;
        size_t dir_len = (size_t)(slash - p) + 1;
        if (dir_len >= out_sz) continue;
        memcpy(out, p, dir_len); out[dir_len] = '\0';
        found = true; break;
    }
    fclose(f);
    return found;
}

// src/patch.cpp  line 292–298  — replace find_base()

static uintptr_t find_base(void) {
    const char* names[] = { "libmodcore.so", "libmodcore" };
    for (size_t i = 0; i < 2; ++i) {
        uintptr_t b = scan_maps_for(names[i]);
        if (b) { LOGI("base 0x%lx via '%s'", (unsigned long)b, names[i]); return b; }
    }
    return 0;
}

// ── Write std::string SSO cache (libc++ AArch64) ──────────────────────────────
//
// libc++ std::string short-string layout (len < 23 chars):
//   byte[0..21]  = data (inline)
//   byte[22]     = size encoded as (22 - len) | 0 in short mode — actually:
//                  the size byte = len << 1 | 0 in short mode (clang libc++ v11+)
// BUT for our features JSON (length ~100 bytes) we need the long-string form:
//   { uintptr_t data_ptr;   // pointer to heap-alloc'd bytes
//     size_t    size;       // length (no terminator)
//     size_t    capacity; } // capacity | (1ULL << 63) in long mode
//
// Since we can't heap-alloc from a bare memory write without calling malloc,
// we store the JSON in a static buffer and point the std::string at it.
// The buffer must stay alive for the process lifetime — static char[] works.
//
// IMPORTANT: libc++ checks bit 63 of the first pointer word to distinguish
// short vs long form:
//   long form:  capacity_word | (1ULL << 63) is set
//   short form: capacity_word & (1ULL << 63) is clear
// In long form:
//   [0..7]   = char* ptr  (must NOT have bit63 set — heap ptr is in low 48 bits)
//   [8..15]  = size_t size
//   [16..23] = size_t capacity | (1ULL << 63)
//
// We use a static buffer for data_ptr (safe — static lifetime, process-wide).
// The std::string object at FEAT_JSON_OFFSET is 24 bytes in bss.
static char s_feat_json_buf[512];  // static buffer pointed to by the fake std::string

static bool write_features_json_cache(uintptr_t base) {
    // copy JSON into static buf so the pointer stays valid
    build_feat_json();
    size_t json_len = strlen(s_feat_json);
    if (json_len >= sizeof(s_feat_json_buf) - 1) {
        LOGE("feat json too long: %zu", json_len);
        return false;
    }
    memcpy(s_feat_json_buf, s_feat_json, json_len + 1);

    uintptr_t str_obj = base + FEAT_JSON_OFFSET;

    // Build long-form std::string in-place:
    // The data lives in s_feat_json_buf (global static — process lifetime OK).
    uintptr_t data_ptr = reinterpret_cast<uintptr_t>(s_feat_json_buf);
    size_t    cap_word = (size_t)json_len | ((size_t)1 << 63);  // long-form flag

    uint8_t str_layout[24] = {};
    memcpy(str_layout + 0,  &data_ptr, sizeof(uintptr_t));  // ptr
    memcpy(str_layout + 8,  &json_len, sizeof(size_t));     // size
    memcpy(str_layout + 16, &cap_word, sizeof(size_t));     // capacity | long-flag

    bool ok = write_bytes(str_obj, str_layout, 24);
    LOGI("feat_json cache %s at 0x%lx len=%zu",
         ok ? "written" : "FAILED", (unsigned long)str_obj, json_len);
    return ok;
}

// ── License + CK state write ──────────────────────────────────────────────────
static void write_license_state(uintptr_t base) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    // ── CK struct at 0x1d0180 ──
    {
        uintptr_t ck_struct = base + CK_STRUCT_OFFSET;
        uint32_t  flag_len[2] = { 1u, 32u };
        if (write_bytes(ck_struct, flag_len, sizeof(flag_len)))
            LOGI("ck_struct valid+len at 0x%lx", (unsigned long)ck_struct);
        else
            LOGE("ck_struct write FAILED");
    }

    // ── CK key bytes at 0x1d0200 ──
    {
        uintptr_t ck_key = base + CK_KEY_OFFSET;
        if (write_bytes(ck_key, CK_BYTES, 32))
            LOGI("ck key written at 0x%lx", (unsigned long)ck_key);
        else
            LOGE("ck key write FAILED");
    }

    // ── License singleton at 0x1d0288 ──
    // Layout: { uint32 valid, uint32 flags, int64 expiry_ms, char[26] key, ... byte logged_in }
    {
        uintptr_t lic = base + LICENSE_OFFSET;

        uint32_t valid = 1u;
        uint32_t flags = 0xFFFFFFFFu;  // all feature bits set

        write_bytes(lic + 0x00, &valid,   4);
        write_bytes(lic + 0x04, &flags,   4);
        write_bytes(lic + 0x08, &expires, 8);

        // key string at +0x10 (25 chars + null = 26 bytes)
        char key_str[26] = {};
        strncpy(key_str, KEY_STR, sizeof(key_str) - 1);
        write_bytes(lic + 0x10, key_str, sizeof(key_str));

        LOGI("license singleton at 0x%lx — valid, flags=0xFFFFFFFF, expires=%lld",
             (unsigned long)lic, expires);
    }

    // ── logged_in session flag at 0x1d02bf (confirmed from verifyResponse ADRP trace) ──
    // This is the byte that makes the mod menu think the user is logged in.
    // verifyResponse writes this after a successful server round-trip;
    // we write it directly so the menu transitions to its logged-in state.
    {
        uintptr_t flag_addr = base + LOGGED_IN_OFFSET;
        uint8_t   flag_val  = 1u;
        if (write_bytes(flag_addr, &flag_val, 1))
            LOGI("logged_in flag set at 0x%lx", (unsigned long)flag_addr);
        else
            LOGE("logged_in flag write FAILED");
    }

    // ── features JSON cache at 0x1d0bf4 ──
    // Pre-populate the std::string that featuresJson() returns.
    // Without this, featuresJson() returns an empty string → mod menu shows no features.
    write_features_json_cache(base);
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
static void* inject_libmodcore(void) {
    char lib64[512] = {};
    if (!get_lib64_dir(lib64, sizeof(lib64))) {
        LOGE("inject: could not determine lib64 dir");
        return nullptr;
    }
    char path[600] = {};
    snprintf(path, sizeof(path), "%slibmodcore.so", lib64);
    LOGI("inject: dlopen %s", path);
    void* h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (!h) LOGE("inject: dlopen failed: %s", dlerror());
    else     LOGI("inject: libmodcore.so loaded");
    return h;
}

// ── Spin-wait thread ──────────────────────────────────────────────────────────
static void* wait_and_patch(void*) {
    uintptr_t base            = 0;
    bool      client_process  = false;
    bool      inject_attempted = false;
    void*     modcore_handle  = nullptr;

    for (int i = 0; i < 1200 && !base; ++i) {
        usleep(10000);

        if (!client_process && maps_contains("libclient.so"))
            if (!maps_contains("libmodcore"))
                client_process = true;

        if (client_process && !inject_attempted && (i % 10) == 0) {
            modcore_handle = inject_libmodcore();
            if (modcore_handle) {
                inject_attempted = true;
                usleep(20000);
            }
        }
        base = find_base();
    }

    if (!base) {
        LOGE("timed out waiting for libmodcore (1200 polls / ~12s)");
        if (modcore_handle) dlclose(modcore_handle);
        return nullptr;
    }
    if (!client_process) usleep(20000);
    apply_all(base);
    return nullptr;
}

// ── JNI_OnLoad ───────────────────────────────────────────────────────────────
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad v5 — built by Olivia");
    build_feat_json();  // pre-build JSON so static buffer is populated

    uintptr_t base = find_base();
    if (base) {
        usleep(20000);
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
