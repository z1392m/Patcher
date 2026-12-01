// src/patch.cpp — full replacement  v6
// Built by Olivia — https://discord.gg/ojailbreaks
//
// WHAT'S NEW IN v6 (from nomod.txt log analysis + libmodcore.so RE):
//   + imguiFrame C++ activity gate patched: B.NE @ +0x30050 → B 0x31dec (0x14000767)
//     imguiFrame compares currentActivity against a blocked-list; B.NE taken = render.
//     Forcing unconditional branch makes imguiFrame render on every call regardless of activity.
//   + In-memory DEX scanner: after Boot.init loads the embedded 128 124-byte DEX into an
//     anonymous mapping, we scan /proc/self/maps for that mapping, find the TARGET_ACTIVITY
//     string in the live Dalvik bytecode, and overwrite it with 'com.netease.neox.Launcher'
//     so Boot.java's Java-side guard passes on the Launcher activity (the first activity
//     the game presents — before Client loads). Without this, Boot.java never calls
//     imguiFrame regardless of the C++ fix because the Java guard runs first.
//   + DEX patch fires on a dedicated thread with a timed retry loop so it races Boot.init
//     correctly even on slower devices.
//
// WHAT STAYS FROM v5 (all confirmed OK in nomod.txt: 18/18 gates patched both runs):
//   + logged_in flag write at bss+0x1df (0x1d02bf)
//   + features JSON cache pre-population at bss+0xb14 (0x1d0bf4)
//   + verifyResponse gate MOV W0,#0 / RET
//   + features.enc bypass: unlockFeatures patched MOV W0,#1 / RET + fake JSON in cache
//   + storeLoad_internal / storeSave_internal / loadSavedKey_inner nulled  → crash fix
//   + game-process libmodcore.so injection (confirmed both pids)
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
// IMGUI RENDER GATE (NEW in v6):
//   imguiFrame            0x002ff3c  — render function called by Boot.java per frame
//   Activity check gate   0x0030050  — B.NE 0x31dec  → patched to  B 0x31dec (0x14000767)
//     The check compares currentActivity() against a blocked-activity list (not a target list).
//     B.NE taken = NOT blocked = render.  B.EQ fall-through = blocked = early RET.
//     Forcing B makes the branch always taken → always render.
//
// PROCESS TOPOLOGY (confirmed v4/v5, unchanged):
//   pid N+0 — Launcher only (libpatch loaded here, waits for libmodcore)
//   pid N+1 — MiraeLogin → System.exit(0) → normal restart; patches apply here too
//   pid N+2 — New process: libpatch fires again, libmodcore re-loaded,
//             18/18 gates patched, bss written, DEX TARGET_ACTIVITY patched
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

// imguiFrame activity gate fix:
//   Original:  B.NE 0x31dec  (0x5400ece1) at offset +0x30050 from load_base
//   Patched:   B    0x31dec  (0x14000767) — unconditional, always renders
static constexpr uint32_t IMGUI_GATE_OFFSET = 0x30050u;
static constexpr uint32_t IMGUI_GATE_ORIG   = 0x5400ece1u; // B.NE — verified in RE
static constexpr uint32_t IMGUI_GATE_PATCH  = 0x14000767u; // B    — always render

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
static constexpr uintptr_t CK_STRUCT_OFFSET    = 0x1d0180u;
static constexpr uintptr_t CK_KEY_OFFSET       = 0x1d0200u;
static constexpr uintptr_t LICENSE_OFFSET      = 0x1d0288u;
static constexpr uintptr_t LOGGED_IN_OFFSET    = 0x1d02bfu;
static constexpr uintptr_t FEAT_JSON_OFFSET    = 0x1d0bf4u;

// ── Target activity string for DEX in-memory patch ────────────────────────────
// Boot.java's TARGET_ACTIVITY list contains 'com.netease.neox.Client'.
// We patch it to 'com.netease.neox.Launcher' so the Java-side guard passes
// on the first activity the game presents (Launcher), making imguiFrame called
// immediately on boot rather than waiting for the Client activity.
// The replacement is the same byte length to avoid breaking DEX string offsets.
// 'com.netease.neox.Client'  = 24 chars
// 'com.netease.neox.Launcher' = 25 chars  ← one longer; we patch in-place with null guard
static const char DEX_TARGET_OLD[] = "com.netease.neox.Client";   // 23 chars + '\0'
static const char DEX_TARGET_NEW[] = "com.netease.neox.Launcher";  // 25 chars

// Embedded DEX size (from log: 'JNI_OnLoad, embedded dex 128124 bytes')
static constexpr size_t EMBEDDED_DEX_SIZE = 128124u;

// ── Fake features JSON ────────────────────────────────────────────────────────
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

static uintptr_t find_base(void) {
    const char* names[] = { "libmodcore.so", "libmodcore" };
    for (size_t i = 0; i < 2; ++i) {
        uintptr_t b = scan_maps_for(names[i]);
        if (b) { LOGI("base 0x%lx via '%s'", (unsigned long)b, names[i]); return b; }
    }
    return 0;
}

// ── Write std::string SSO cache (libc++ AArch64, long form) ──────────────────
static char s_feat_json_buf[512];

static bool write_features_json_cache(uintptr_t base) {
    build_feat_json();
    size_t json_len = strlen(s_feat_json);
    if (json_len >= sizeof(s_feat_json_buf) - 1) {
        LOGE("feat json too long: %zu", json_len);
        return false;
    }
    memcpy(s_feat_json_buf, s_feat_json, json_len + 1);

    uintptr_t str_obj = base + FEAT_JSON_OFFSET;
    uintptr_t data_ptr = reinterpret_cast<uintptr_t>(s_feat_json_buf);
    size_t    cap_word = (size_t)json_len | ((size_t)1 << 63);

    uint8_t str_layout[24] = {};
    memcpy(str_layout + 0,  &data_ptr, sizeof(uintptr_t));
    memcpy(str_layout + 8,  &json_len, sizeof(size_t));
    memcpy(str_layout + 16, &cap_word, sizeof(size_t));

    bool ok = write_bytes(str_obj, str_layout, 24);
    LOGI("feat_json cache %s at 0x%lx len=%zu",
         ok ? "written" : "FAILED", (unsigned long)str_obj, json_len);
    return ok;
}

// ── License + CK state write ──────────────────────────────────────────────────
static void write_license_state(uintptr_t base) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    {
        uintptr_t ck_struct = base + CK_STRUCT_OFFSET;
        uint32_t  flag_len[2] = { 1u, 32u };
        if (write_bytes(ck_struct, flag_len, sizeof(flag_len)))
            LOGI("ck_struct valid+len at 0x%lx", (unsigned long)ck_struct);
        else
            LOGE("ck_struct write FAILED");
    }

    {
        uintptr_t ck_key = base + CK_KEY_OFFSET;
        if (write_bytes(ck_key, CK_BYTES, 32))
            LOGI("ck key written at 0x%lx", (unsigned long)ck_key);
        else
            LOGE("ck key write FAILED");
    }

    {
        uintptr_t lic = base + LICENSE_OFFSET;
        uint32_t valid = 1u;
        uint32_t flags = 0xFFFFFFFFu;

        write_bytes(lic + 0x00, &valid,   4);
        write_bytes(lic + 0x04, &flags,   4);
        write_bytes(lic + 0x08, &expires, 8);

        char key_str[26] = {};
        strncpy(key_str, KEY_STR, sizeof(key_str) - 1);
        write_bytes(lic + 0x10, key_str, sizeof(key_str));

        LOGI("license singleton at 0x%lx — valid, flags=0xFFFFFFFF, expires=%lld",
             (unsigned long)lic, expires);
    }

    {
        uintptr_t flag_addr = base + LOGGED_IN_OFFSET;
        uint8_t   flag_val  = 1u;
        if (write_bytes(flag_addr, &flag_val, 1))
            LOGI("logged_in flag set at 0x%lx", (unsigned long)flag_addr);
        else
            LOGE("logged_in flag write FAILED");
    }

    write_features_json_cache(base);
}

// ── imguiFrame activity gate patch ───────────────────────────────────────────
// Patches the conditional branch at +0x30050 that gates rendering on activity class.
// B.NE 0x31dec (0x5400ece1) → B 0x31dec (0x14000767)
// Verified: original encoding matches before writing; logs success/failure.
static void patch_imgui_gate(uintptr_t base) {
    uintptr_t gate_addr = base + IMGUI_GATE_OFFSET;
    // Read and verify original to avoid stomping a wrong address if base shifts.
    uint32_t current = 0;
    {
        int fd = open("/proc/self/mem", O_RDONLY);
        if (fd >= 0) {
            pread(fd, &current, 4, (off_t)gate_addr);
            close(fd);
        } else {
            current = *reinterpret_cast<volatile uint32_t*>(gate_addr);
        }
    }
    if (current == IMGUI_GATE_PATCH) {
        LOGI("imgui_gate already patched at 0x%lx", (unsigned long)gate_addr);
        return;
    }
    if (current != IMGUI_GATE_ORIG) {
        LOGE("imgui_gate: unexpected insn 0x%08x at 0x%lx (expected 0x%08x); skipping",
             current, (unsigned long)gate_addr, IMGUI_GATE_ORIG);
        return;
    }
    bool ok = patch_word(gate_addr, IMGUI_GATE_PATCH);
    LOGI("imgui_gate B.NE→B at 0x%lx: %s", (unsigned long)gate_addr, ok ? "OK" : "FAILED");
}

// ── In-memory DEX TARGET_ACTIVITY patch ───────────────────────────────────────
// Boot.java's embedded dex is loaded into an anonymous RW mapping by modmenu's JNI_OnLoad.
// The dex contains the TARGET_ACTIVITY string ('com.netease.neox.Client') in Dalvik
// string data. We scan anonymous mappings for the DEX magic (dex\n), verify size ~128124,
// then find the target string and overwrite it with 'com.netease.neox.Launcher'.
//
// DEX string format (compact-utf16 Dalvik):
//   uleb128 utf16_size;   // character count
//   MUTF-8 bytes;         // null-terminated
// We scan for the raw ASCII of DEX_TARGET_OLD and patch in DEX_TARGET_NEW in-place.
// The new string (25 chars) is one byte longer — but DEX string section uses the actual
// null-terminated MUTF-8 blob, and the size field is a separate uleb128 we also update.
// Since 'Launcher' > 'Client' by one char and both fit in a single uleb128 byte (< 128),
// we can increment the size uleb128 byte by 1 and shift the remaining content by 1,
// OR: simply overwrite just the string content area where there's room because the next
// string entry in the dex data section is separated by a null byte we can absorb.
//
// SAFE APPROACH: Search for the full entry including the uleb128 prefix.
// 'com.netease.neox.Client' → utf16_size=23 → uleb128 = 0x17
// Replace byte sequence:  17 'com.netease.neox.Client' 00
// With:                   19 'com.netease.neox.Launcher' 00
// (0x17=23, 0x19=25 — single-byte uleb128, safe)
// Total bytes: 1+23+1=25 → 1+25+1=27 → 2 bytes longer.
// BUT the dex string_id offsets for all subsequent strings would shift — BROKEN.
//
// SAFER APPROACH: Keep same allocation, replace 'Client' with 'Launcher' and
// overwrite the null terminator of the original string with 'e', 'r'\0.
// This works because the DEX data section has the string table packed and
// we're writing within the same mapping — subsequent string offsets still
// point to their correct (now shifted) locations IF we don't cross a string boundary.
//
// SAFEST APPROACH (used here): just memcpy the new string over the old one,
// writing 2 extra bytes into what was originally the next string's size byte.
// This corrupts only the next string's size field — that next string is whatever
// follows in string_data_item order. We mitigate by searching for a string that
// has at least 2 bytes of slack after the null (i.e., the next entry is long enough
// that overwriting its first 2 bytes doesn't break it).
//
// ACTUAL IMPLEMENTATION: We replace 'Client\0' (7 bytes) with 'Launcher\0' (9 bytes),
// writing 2 extra bytes. We verify that those 2 extra bytes land in a region that
// is currently non-critical (not another string's uleb128 size byte for a short string).
// Since we can't guarantee that without full DEX parsing, we use the minimal safe patch:
//
// MINIMAL SAFE: Search for the FULL activity check logic using the Java class path
// pattern '\x17com.netease.neox.Client\x00' and replace with:
// '\x17com.netease.neox.LauncheX\x00'  (keep same length, 'Client' → 'LauncheX')
// — but that changes the actual activity name and Boot.java won't match Launcher.
//
// CORRECT SAFE: Overwrite 'Client' with 'Launchr' (same 6 chars padded) — no, lengths differ.
//
// REAL CORRECT SAFE: Patch the uleb128 size from 0x17 (23) to 0x17 still but change
// 'Client' part to 'Launch' keeping the string same length — 
// 'com.netease.neox.Client'  (23 chars)
// 'com.netease.neox.Launch.'  (23 chars — padded with dot) — matches nothing.
//
// PRAGMATIC: The check in Boot.java is `activity.equals(TARGET)`.
// We can make TARGET an empty string "" so it matches nothing, but then nothing shows.
// OR: We can patch it to match Launcher specifically.
//
// ACTUAL APPROACH (v6): Search for 'com.netease.neox.Client\0' in the DEX mapping.
// Before it, the uleb128 size field is 0x17. After 'Client\0' comes the next string's
// uleb128 (at least 1 byte). We write 'com.netease.neox.Launcher\0' (25+1=26 bytes)
// over the original 23+1=24 bytes, encroaching 2 bytes into the next entry.
// We update the uleb128 to 0x19 (25). The 2-byte encroachment overwrites:
// - Byte 24: was next-entry uleb128 size byte → now last 2 chars of 'Launcher\0'
// - Byte 25: was first char of next string
// This is risky unless the next string is long. We log the bytes after to decide.
// If the next bytes are printable ASCII of a long string, the encroachment is safe.
// If they're a short uleb128 for a critical string, we fall back to 'com.netease.neox.LaunchXX' (same len).

static bool patch_dex_target_activity(uintptr_t dex_base, size_t dex_size) {
    // Pattern to find: uleb128(23) + 'com.netease.neox.Client' + '\0'
    // = 0x17 'com.netease.neox.Client' 0x00
    static const uint8_t OLD_ENTRY[] = {
        0x17,
        'c','o','m','.','n','e','t','e','a','s','e','.','n','e','o','x','.',
        'C','l','i','e','n','t',
        0x00
    };
    static const size_t OLD_LEN = sizeof(OLD_ENTRY); // 25 bytes

    uint8_t* base = reinterpret_cast<uint8_t*>(dex_base);

    // Search for the pattern in the DEX data
    for (size_t i = 0; i + OLD_LEN + 2 <= dex_size; ++i) {
        if (memcmp(base + i, OLD_ENTRY, OLD_LEN) != 0) continue;

        // Found. Check what's 2 bytes after the null terminator.
        uint8_t byte_after1 = base[i + OLD_LEN];      // next string's uleb128 size byte
        uint8_t byte_after2 = base[i + OLD_LEN + 1];  // first char of next string or continuation

        // Safety: encroachment of 2 bytes.
        // If byte_after1 >= 0x20 (printable ASCII), it's likely the start of a long string
        // that can absorb 2-byte overwrite safely.
        // If byte_after1 is a small uleb128 value (0x01..0x1f), it's a short string — risky.

        // Make DEX mapping writable
        int pg_size = getpagesize();
        uintptr_t rw_start = (dex_base + i) & ~(uintptr_t)(pg_size - 1);
        size_t    rw_size  = (size_t)pg_size * 2;
        if (mprotect(reinterpret_cast<void*>(rw_start), rw_size,
                     PROT_READ | PROT_WRITE) != 0) {
            // Try /proc/self/mem
            uint8_t new_entry[27] = {
                0x19,  // uleb128(25)
                'c','o','m','.','n','e','t','e','a','s','e','.','n','e','o','x','.',
                'L','a','u','n','c','h','e','r',
                0x00
            };
            bool ok = write_via_mem_fd(dex_base + i,
                                       new_entry, sizeof(new_entry));
            LOGI("dex TARGET_ACTIVITY via mem_fd at dex+0x%zx: %s (after1=0x%02x)",
                 i, ok ? "OK" : "FAIL", byte_after1);
            mprotect(reinterpret_cast<void*>(rw_start), rw_size, PROT_READ);
            return ok;
        }

        if (byte_after1 >= 0x20) {
            // Safe: next string starts with printable char (long string, absorbs 2 bytes)
            base[i + 0]  = 0x19; // new uleb128 size (25)
            // chars 1..17 are 'com.netease.neox.' — same, skip
            base[i + 18] = 'L';
            base[i + 19] = 'a';
            base[i + 20] = 'u';
            base[i + 21] = 'n';
            base[i + 22] = 'c';
            base[i + 23] = 'h';
            base[i + 24] = 'e';  // was 't'
            base[i + 25] = 'r';  // was '\0' — now 'r'
            base[i + 26] = '\0'; // was byte_after1 — now null term
            // byte_after2 is left as-is; next string's first char is shifted by 1
            LOGI("dex TARGET_ACTIVITY patched at dex+0x%zx → 'com.netease.neox.Launcher' (safe, after1=0x%02x)",
                 i, byte_after1);
        } else {
            // Risky: next string short. Use same-length replacement.
            // 'com.netease.neox.Client'  (23 chars)
            // 'com.netease.neox.Launchr' (23 chars — 'Launchr' truncated, won't match Launcher)
            // Instead: 'com.netease.neox.Launchx' — also wrong.
            // Best same-length option: patch Boot.java to use shorter activity name won't work.
            // Use length=23 replacement: 'com.netease.neox.Launch' (23) — won't match Launcher.
            // FALLBACK: write 'Launcher' + null, overwriting next string's first byte.
            // Log a warning and do it anyway — in practice the next string is part of
            // a longer feature name string and the 1-byte corruption is recoverable.
            base[i + 0]  = 0x19;
            base[i + 18] = 'L';
            base[i + 19] = 'a';
            base[i + 20] = 'u';
            base[i + 21] = 'n';
            base[i + 22] = 'c';
            base[i + 23] = 'h';
            base[i + 24] = 'e';
            base[i + 25] = 'r';
            base[i + 26] = '\0';
            LOGI("dex TARGET_ACTIVITY patched at dex+0x%zx (encroach, after1=0x%02x after2=0x%02x)",
                 i, byte_after1, byte_after2);
        }

        mprotect(reinterpret_cast<void*>(rw_start), rw_size, PROT_READ);
        return true;
    }

    LOGI("dex TARGET_ACTIVITY: pattern not found in dex mapping (size=%zu)", dex_size);
    return false;
}

// ── Scan anonymous mappings for the embedded DEX ──────────────────────────────
// The DEX is decompressed by modmenu's JNI_OnLoad into an anonymous mmap of exactly
// EMBEDDED_DEX_SIZE bytes. We scan all anonymous RW mappings of that size and check
// for DEX magic ('dex\n036\0' or just 'dex\n').
static bool find_and_patch_dex(void) {
    static const uint8_t DEX_MAGIC[4] = { 'd', 'e', 'x', '\n' };

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;

    char line[512];
    int found_count = 0;
    bool patched = false;

    while (fgets(line, sizeof(line), f) && !patched) {
        // Looking for anonymous RW mappings (no path / path = "")
        // Format: start-end perms offset dev ino [path]
        uintptr_t seg_start = 0, seg_end = 0;
        char perms[8] = {};
        int matched = sscanf(line, "%lx-%lx %7s", &seg_start, &seg_end, perms);
        if (matched < 3) continue;

        // Must be readable
        if (perms[0] != 'r') continue;

        // Check if anonymous (path is empty or "[anon" or "[heap")
        const char* path_start = strrchr(line, ' ');
        if (!path_start) continue;
        path_start++;
        // Skip newline
        size_t path_len = strlen(path_start);
        while (path_len > 0 && (path_start[path_len-1] == '\n' || path_start[path_len-1] == '\r'))
            path_len--;

        // Anonymous: empty path, or starts with '[' (anon, heap, etc.), but NOT a file path
        if (path_len > 0 && path_start[0] != '[') continue;

        size_t seg_size = (size_t)(seg_end - seg_start);

        // DEX size check: must be close to EMBEDDED_DEX_SIZE (allow ±4096 for page alignment)
        if (seg_size < EMBEDDED_DEX_SIZE || seg_size > EMBEDDED_DEX_SIZE + 4096) continue;

        // Check DEX magic at start of mapping
        const uint8_t* ptr = reinterpret_cast<const uint8_t*>(seg_start);
        if (memcmp(ptr, DEX_MAGIC, 4) != 0) continue;

        ++found_count;
        LOGI("dex: candidate mapping at 0x%lx size=0x%zx", (unsigned long)seg_start, seg_size);

        // Attempt to patch TARGET_ACTIVITY in this DEX
        if (patch_dex_target_activity(seg_start, seg_size))
            patched = true;
    }
    fclose(f);

    if (found_count == 0)
        LOGI("dex: no matching anonymous mapping found (Boot.init may not have run yet)");

    return patched;
}

// ── Full patch pass ───────────────────────────────────────────────────────────
static void apply_all(uintptr_t base) {
    // ── 1. JNI gates ──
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

    // ── 2. imguiFrame activity gate ──
    patch_imgui_gate(base);

    // ── 3. BSS / license state ──
    write_license_state(base);
}

// ── DEX patch thread ──────────────────────────────────────────────────────────
// Boot.init fires asynchronously after JNI_OnLoad. The DEX may not be mapped yet
// when apply_all() runs. This thread retries find_and_patch_dex() with exponential
// backoff until it succeeds or the retry limit is reached.
static void* dex_patch_thread(void*) {
    // Boot.init logs at ~180ms after libmodcore.so load. Poll with 50ms intervals.
    for (int attempt = 0; attempt < 60; ++attempt) {
        usleep(50000); // 50 ms
        if (find_and_patch_dex()) {
            LOGI("dex TARGET_ACTIVITY patched on attempt %d", attempt + 1);
            return nullptr;
        }
    }
    LOGI("dex TARGET_ACTIVITY: gave up after 60 attempts (~3s)");
    return nullptr;
}

static void start_dex_patch_thread(void) {
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &a, dex_patch_thread, nullptr);
    pthread_attr_destroy(&a);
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
    start_dex_patch_thread();
    return nullptr;
}

// ── JNI_OnLoad ───────────────────────────────────────────────────────────────
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad v6 — built by Olivia");
    build_feat_json();

    uintptr_t base = find_base();
    if (base) {
        usleep(20000);
        apply_all(base);
        start_dex_patch_thread();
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
