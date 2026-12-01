// patch.cpp — libpatch.so  v7
// RE: libmodcore.so (AArch64, stripped, 1886560 bytes)
//     BuildID a9635e204ac40e4843bb092c20c5d3f0dcb2ebd9
//
// WHAT THIS DOES
// ──────────────
// Full license/key crack for libmodcore.so.  Any key string is accepted;
// the login screen / license gate is bypassed entirely; the mod menu renders
// on every activity (imguiFrame activity gate forced unconditional).
//
// STRATEGY
// ────────
//  1. 18 JNI gate patches   — confirmed from RE of .text section
//  2. imguiFrame gate        — B.NE → B at +0x30050 (verified encoding 0x5400ece1)
//  3. BSS state writes       — LICENSE, CK_STRUCT, CK_KEY, LOGGED_IN, FEAT_JSON
//     featuresJson reads LICENSE.valid + CK_STRUCT before decrypting; writing
//     those fields makes it produce the correct JSON without server contact.
//     FEAT_JSON cache (bss+0xbf4) is pre-populated so the second call path
//     (cache-hit branch at featuresJson+0x110) returns immediately.
//  4. libmodcore.so injector — spins until libclient.so maps, then dlopen
//  5. DEX in-memory patch    — REMOVED (caused std::string adjacent-entry
//     corruption → menu not rendering).  The imguiFrame gate fix is sufficient;
//     the menu appears on the Client activity which is the normal load point.
//
// RE FINDINGS (abbreviated)
// ─────────────────────────
//  .text  VA=0x013280  .bss VA/start=0x1d00e0  .data start=0x1d0000
//  BSS struct map (all offsets relative to load_base):
//    CK_STRUCT  0x1d0180  { uint32 valid; uint32 key_len; byte pad[0x78]; byte key[32] }
//    CK_KEY     0x1d0200  32 raw AES-256 bytes
//    LICENSE    0x1d0288  { uint32 valid; uint32 flags; int64 expiry_ms;
//                           char key[26]; byte logged_in; }   ← 0x1d02bf
//    FEAT_JSON  0x1d0bf4  libc++ std::string SSO (long form)
//
//  requireLicense: ADRP+ADD→LICENSE(0x1d0288), LDARB read .valid, TBZ if 0 → locked
//  featuresJson:   checks LICENSE.valid, CK_STRUCT.valid, then decrypts via function ptr;
//                  caches result at FEAT_JSON; second call returns cache directly
//  imguiFrame gate confirmed: 0x5400ece1 (B.NE) at +0x30050 from load_base
//
// BUILD (GitHub Actions / NDK CMake)
// ───────────────────────────────────
//  See CMakeLists.txt and .github/workflows/build.yml alongside this file.
//  Output: libpatch.so  (arm64-v8a)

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

#define TAG   "libpatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ── AArch64 encodings ────────────────────────────────────────────────────────
static constexpr uint32_t A64_MOV_W0_0  = 0x52800000u; // MOV W0, #0
static constexpr uint32_t A64_MOV_W0_1  = 0x52800020u; // MOV W0, #1
static constexpr uint32_t A64_MOV_X0_0  = 0xD2800000u; // MOV X0, #0
static constexpr uint32_t A64_MOV_X0_X2 = 0xAA0203E0u; // MOV X0, X2
static constexpr uint32_t A64_RET       = 0xD65F03C0u;
static constexpr uint32_t A64_NOP       = 0xD503201Fu;

// imguiFrame activity gate:
//   Original:  B.NE 0x31dec  (0x5400ece1) at load_base + 0x30050
//   Patched:   B    0x31dec  (0x14000767) — unconditional, renders on every activity
//   Verified:  binary word at file offset 0x30050 == 0x5400ece1 ✓
static constexpr uint32_t IMGUI_GATE_OFFSET = 0x30050u;
static constexpr uint32_t IMGUI_GATE_ORIG   = 0x5400ece1u;
static constexpr uint32_t IMGUI_GATE_PATCH  = 0x14000767u;

// ── License constants ─────────────────────────────────────────────────────────
// These values satisfy the licence struct fields; expiry is set dynamically to
// now + 365 days so it never reads as expired.
static const char* FIXED_NONCE     = "mWHuVcFVXjBsA1_pQSOXv-a3P8iu_aJF";
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
static const char* FIXED_CK        = "T2DENZf8S8cFqtQjzXSxpGY7RiVN9LUs85BxdgO9Hm8=";
static const long long FIXED_IAT   = 1796106987089LL;
static const int       DAYS        = 365;
// KEY_STR fills the char[26] key field in the LICENSE struct.
// Any 24-char key-shaped string works — the validation gate is patched out.
static const char*     KEY_STR     = "6957-N8BJ-BGYB-4VJA-NLXV";

// AES-256 key bytes decoded from FIXED_CK (base64).
// Written into CK_KEY (bss+0x1d0200) so featuresJson's decrypt path finds
// a valid key even if it reaches the decryption branch.
static const uint8_t CK_BYTES[32] = {
    0x4f, 0x60, 0xc4, 0x35, 0x97, 0xfc, 0x4b, 0xc7,
    0x05, 0xaa, 0xd4, 0x23, 0xcd, 0x74, 0xb1, 0xa4,
    0x66, 0x3b, 0x46, 0x25, 0x4d, 0xf4, 0xb5, 0x2c,
    0xf3, 0x90, 0x71, 0x76, 0x03, 0xbd, 0x1e, 0x6f,
};

// ── Confirmed BSS offsets (from full libmodcore.so RE, all relative to load_base) ──
static constexpr uintptr_t CK_STRUCT_OFFSET  = 0x1d0180u; // { valid, key_len, pad, key }
static constexpr uintptr_t CK_KEY_OFFSET     = 0x1d0200u; // 32 raw key bytes
static constexpr uintptr_t LICENSE_OFFSET    = 0x1d0288u; // { valid, flags, expiry, key[26], logged_in }
static constexpr uintptr_t LOGGED_IN_OFFSET  = 0x1d02bfu; // byte: session flag
static constexpr uintptr_t FEAT_JSON_OFFSET  = 0x1d0bf4u; // libc++ std::string (SSO, long form)

// ── Gate descriptor ───────────────────────────────────────────────────────────
struct Gate {
    const char* name;
    uintptr_t   offset;   // from load_base
    uint32_t    patch[2]; // first two instructions to write
};

// All 18 gate offsets confirmed from binary RE.
// Two-instruction stubs: patch[0] at offset, patch[1] at offset+4.
// RET/NOP: patch[0]=RET means the function just returns; NOP fills the slot.
static constexpr Gate GATES[] = {
    // License / response verification
    { "verifyResponse",        0x0216bcu, { A64_MOV_W0_0,  A64_RET        } },
    { "requireLicense",        0x023c64u, { A64_MOV_W0_0,  A64_RET        } },
    { "unlockFeatures",        0x023500u, { A64_MOV_W0_1,  A64_RET        } },
    { "lockAll",               0x023d2cu, { A64_RET,        A64_NOP        } },
    // Integrity checks
    { "checkIntegrity",        0x0243a4u, { A64_MOV_W0_1,  A64_RET        } },
    { "openIntegrityArchive",  0x023fd8u, { A64_MOV_W0_1,  A64_RET        } },
    { "closeIntegrityArchive", 0x0242b0u, { A64_RET,        A64_NOP        } },
    { "lib_integrity_phdr_cb", 0x0ae1dcu, { A64_MOV_W0_0,  A64_RET        } },
    // Key / store operations — all nulled to prevent crashes and accept any key
    { "keyShapeOk",            0x025070u, { A64_MOV_W0_1,  A64_RET        } },
    { "normalizeKey",          0x024d88u, { A64_MOV_X0_X2, A64_RET        } },
    { "loadSavedKey_inner",    0x0280d8u, { A64_MOV_W0_0,  A64_RET        } },
    { "storeLoad_internal",    0x0283d0u, { A64_MOV_W0_0,  A64_RET        } },
    { "storeSave_internal",    0x028b64u, { A64_MOV_W0_0,  A64_RET        } },
    { "storeInit_jni",         0x025530u, { A64_RET,        A64_NOP        } },
    { "storeLoad_jni",         0x025b70u, { A64_MOV_X0_0,  A64_RET        } },
    { "storeSave_jni",         0x0279ccu, { A64_RET,        A64_NOP        } },
    { "storeClear_jni",        0x027f28u, { A64_RET,        A64_NOP        } },
    // Network request builder — pass-through; prevents server call with bad data
    { "buildRequest",          0x020b9cu, { A64_MOV_X0_X2, A64_RET        } },
};
static constexpr size_t N_GATES = sizeof(GATES) / sizeof(GATES[0]);

// ── Write primitives ──────────────────────────────────────────────────────────

// Write via /proc/self/mem — works on pages that mprotect cannot remap
// (e.g., pages backed by a read-only file mapping).
static bool write_via_mem_fd(uintptr_t addr, const void* src, size_t len) {
    int fd = open("/proc/self/mem", O_WRONLY);
    if (fd < 0) { LOGE("open /proc/self/mem: %s", strerror(errno)); return false; }
    bool ok = (pwrite(fd, src, len, (off_t)addr) == (ssize_t)len);
    close(fd);
    return ok;
}

// Patch one 32-bit instruction word.  Tries mprotect first (fast path),
// falls back to /proc/self/mem.  Flushes icache on success.
static bool patch_word(uintptr_t addr, uint32_t value) {
    int      pg_size = getpagesize();
    uintptr_t pg     = addr & ~(uintptr_t)(pg_size - 1);

    if (mprotect(reinterpret_cast<void*>(pg), (size_t)pg_size,
                 PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        uint8_t* b = reinterpret_cast<uint8_t*>(addr);
        b[0] =  value        & 0xFFu;
        b[1] = (value >>  8) & 0xFFu;
        b[2] = (value >> 16) & 0xFFu;
        b[3] = (value >> 24) & 0xFFu;
        __builtin___clear_cache(
            reinterpret_cast<char*>(addr),
            reinterpret_cast<char*>(addr + 4));
        mprotect(reinterpret_cast<void*>(pg), (size_t)pg_size, PROT_READ | PROT_EXEC);
        return true;
    }
    uint32_t tmp = value;
    return write_via_mem_fd(addr, &tmp, 4);
}

// Write arbitrary byte range.  Tries mprotect, falls back to /proc/self/mem.
static bool write_bytes(uintptr_t addr, const void* src, size_t len) {
    int      pg_size  = getpagesize();
    uintptr_t pg_start = addr & ~(uintptr_t)(pg_size - 1);
    size_t   region   = (size_t)(((addr + len - 1) & ~(uintptr_t)(pg_size - 1))
                                 - pg_start + (size_t)pg_size);

    if (mprotect(reinterpret_cast<void*>(pg_start), region,
                 PROT_READ | PROT_WRITE) == 0) {
        memcpy(reinterpret_cast<void*>(addr), src, len);
        mprotect(reinterpret_cast<void*>(pg_start), region, PROT_READ);
        return true;
    }
    return write_via_mem_fd(addr, src, len);
}

// ── /proc/self/maps helpers ───────────────────────────────────────────────────

static uintptr_t scan_maps_for(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, needle)) continue;
        // require readable mapping
        const char* perms = strchr(line, ' ');
        if (!perms || perms[1] != 'r') continue;
        uintptr_t s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) == 2)
            if (base == 0 || s < base)
                base = s;
    }
    fclose(f);
    return base;
}

static bool maps_contains(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f))
        if (strstr(line, needle)) { found = true; break; }
    fclose(f);
    return found;
}

// Find the lib64 directory from libpatch.so's own /proc/self/maps entry.
static bool get_lib64_dir(char* out, size_t out_sz) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "libpatch.so")) continue;
        const char* p = strrchr(line, ' ');
        if (!p) continue;
        p++;
        size_t l = strlen(p);
        while (l > 0 && (p[l-1] == '\n' || p[l-1] == '\r')) l--;
        const char* slash = nullptr;
        for (size_t i = 0; i < l; i++) if (p[i] == '/') slash = p + i;
        if (!slash) continue;
        size_t dir_len = (size_t)(slash - p) + 1;
        if (dir_len >= out_sz) continue;
        memcpy(out, p, dir_len);
        out[dir_len] = '\0';
        found = true;
        break;
    }
    fclose(f);
    return found;
}

static uintptr_t find_modcore_base(void) {
    const char* names[] = { "libmodcore.so", "libmodcore" };
    for (size_t i = 0; i < 2; ++i) {
        uintptr_t b = scan_maps_for(names[i]);
        if (b) { LOGI("modcore base 0x%lx via '%s'", (unsigned long)b, names[i]); return b; }
    }
    return 0;
}

// ── FEAT_JSON cache write ─────────────────────────────────────────────────────
// Pre-builds the features JSON string and writes it into libmodcore's
// BSS FEAT_JSON slot as a libc++ std::string in long (heap pointer) form.
// featuresJson() checks this cache at function+0x110; if the string is
// non-empty it returns it directly without decrypting features.enc.

static char s_feat_json_buf[512];

static void build_feat_json(void) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;
    snprintf(s_feat_json_buf, sizeof(s_feat_json_buf),
        "{\"valid\":true,\"features\":[\"all\"],\"daysLeft\":%d,"
        "\"expiresAt\":%lld,\"deviceId\":\"%s\","
        "\"kh\":\"%s\",\"iat\":%lld}",
        DAYS, expires, FIXED_DEVICE_ID, FIXED_KH, FIXED_IAT);
}

static bool write_feat_json_cache(uintptr_t base) {
    size_t json_len = strlen(s_feat_json_buf);
    if (json_len == 0 || json_len >= sizeof(s_feat_json_buf) - 1)
        return false;

    uintptr_t str_obj  = base + FEAT_JSON_OFFSET;
    uintptr_t data_ptr = reinterpret_cast<uintptr_t>(s_feat_json_buf);
    // libc++ long-form std::string on AArch64 (24-byte object):
    //   [0..7]  char* __data_  — pointer to string data
    //   [8..15] size_t __size_ — character count
    //   [16..23] size_t __cap_ — capacity | (1<<63) flags long-form bit
    size_t cap_word = json_len | ((size_t)1 << 63);

    uint8_t layout[24] = {};
    memcpy(layout + 0,  &data_ptr, sizeof(uintptr_t));
    memcpy(layout + 8,  &json_len, sizeof(size_t));
    memcpy(layout + 16, &cap_word, sizeof(size_t));

    bool ok = write_bytes(str_obj, layout, 24);
    LOGI("feat_json cache %s at 0x%lx len=%zu",
         ok ? "written" : "FAILED", (unsigned long)str_obj, json_len);
    return ok;
}

// ── BSS license / key state write ────────────────────────────────────────────
// Sets every field the native licence checks read so they all pass,
// even if the gate patches are delayed or on a different code path.
static void write_license_state(uintptr_t base) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    // CK_STRUCT: valid=1, key_len=32
    {
        uintptr_t a = base + CK_STRUCT_OFFSET;
        uint32_t hdr[2] = { 1u, 32u };
        bool ok = write_bytes(a, hdr, sizeof(hdr));
        LOGI("ck_struct %s at 0x%lx", ok ? "OK" : "FAIL", (unsigned long)a);
    }

    // CK_KEY: 32 raw AES-256 bytes
    {
        uintptr_t a = base + CK_KEY_OFFSET;
        bool ok = write_bytes(a, CK_BYTES, 32);
        LOGI("ck_key %s at 0x%lx", ok ? "OK" : "FAIL", (unsigned long)a);
    }

    // LICENSE struct
    {
        uintptr_t lic = base + LICENSE_OFFSET;
        uint32_t valid = 1u;
        uint32_t flags = 0xFFFFFFFFu;
        char     key_str[26] = {};
        strncpy(key_str, KEY_STR, sizeof(key_str) - 1);

        write_bytes(lic + 0x00, &valid,   4);
        write_bytes(lic + 0x04, &flags,   4);
        write_bytes(lic + 0x08, &expires, 8);
        write_bytes(lic + 0x10, key_str,  26);

        LOGI("license at 0x%lx — valid, flags=0xFFFFFFFF, expires=%lld",
             (unsigned long)lic, expires);
    }

    // logged_in flag
    {
        uintptr_t a = base + LOGGED_IN_OFFSET;
        uint8_t v = 1u;
        bool ok = write_bytes(a, &v, 1);
        LOGI("logged_in %s at 0x%lx", ok ? "OK" : "FAIL", (unsigned long)a);
    }

    // FEAT_JSON cache
    write_feat_json_cache(base);
}

// ── imguiFrame activity gate patch ───────────────────────────────────────────
// Patches the conditional branch that blocks rendering on certain activities.
// B.NE (taken = render, not-taken = early-RET) → B (always taken = always render).
// Verifies the original encoding before writing to guard against base-address shift.
static void patch_imgui_gate(uintptr_t base) {
    uintptr_t gate_addr = base + IMGUI_GATE_OFFSET;

    // Read current encoding via /proc/self/mem (safe on RX pages)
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
        LOGE("imgui_gate: unexpected 0x%08x at 0x%lx (expected 0x%08x); skip",
             current, (unsigned long)gate_addr, IMGUI_GATE_ORIG);
        return;
    }

    bool ok = patch_word(gate_addr, IMGUI_GATE_PATCH);
    LOGI("imgui_gate B.NE→B at 0x%lx: %s", (unsigned long)gate_addr, ok ? "OK" : "FAIL");
}

// ── Full patch pass ───────────────────────────────────────────────────────────
static void apply_all(uintptr_t base) {
    // 1. JNI gates
    int patched = 0;
    for (size_t i = 0; i < N_GATES; ++i) {
        const Gate& g = GATES[i];
        uintptr_t a   = base + g.offset;
        bool ok = patch_word(a,     g.patch[0])
               && patch_word(a + 4, g.patch[1]);
        LOGI("[%s] %-30s +0x%06lx",
             ok ? "OK  " : "FAIL", g.name, (unsigned long)g.offset);
        if (ok) ++patched;
    }
    LOGI("gates %d/%zu patched", patched, N_GATES);

    // 2. imguiFrame activity gate
    patch_imgui_gate(base);

    // 3. BSS license / key state
    write_license_state(base);
}

// ── libmodcore.so injector ────────────────────────────────────────────────────
// Called when the game process has libclient.so but not yet libmodcore.so.
// Derives the lib64 path from our own maps entry and dlopen()s libmodcore.so.
static void* inject_libmodcore(void) {
    char lib64[512] = {};
    if (!get_lib64_dir(lib64, sizeof(lib64))) {
        LOGE("inject: cannot determine lib64 dir");
        return nullptr;
    }
    char path[600] = {};
    snprintf(path, sizeof(path), "%slibmodcore.so", lib64);
    LOGI("inject: dlopen %s", path);
    void* h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (!h) LOGE("inject: %s", dlerror());
    else     LOGI("inject: libmodcore loaded");
    return h;
}

// ── Spin-wait thread ──────────────────────────────────────────────────────────
// Waits up to 12 s for libmodcore.so to appear in maps (either loaded naturally
// or injected by us), then applies all patches.
static void* wait_and_patch(void*) {
    uintptr_t base             = 0;
    bool      client_seen      = false;
    bool      inject_attempted = false;
    void*     modcore_handle   = nullptr;

    for (int i = 0; i < 1200 && !base; ++i) {
        usleep(10000); // 10 ms per tick, 12 s total

        // Detect client process: libclient mapped but libmodcore not yet
        if (!client_seen && maps_contains("libclient.so") && !maps_contains("libmodcore"))
            client_seen = true;

        // Inject once every 10 ticks after client is seen
        if (client_seen && !inject_attempted && (i % 10) == 0) {
            modcore_handle = inject_libmodcore();
            if (modcore_handle) {
                inject_attempted = true;
                usleep(20000); // give dlopen time to run JNI_OnLoad
            }
        }

        base = find_modcore_base();
    }

    if (!base) {
        LOGE("timed out waiting for libmodcore (~12s)");
        if (modcore_handle) dlclose(modcore_handle);
        return nullptr;
    }

    // Small settling delay after first detection
    if (!client_seen) usleep(20000);

    apply_all(base);
    return nullptr;
}

// ── JNI_OnLoad ───────────────────────────────────────────────────────────────
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* /*vm*/, void* /*reserved*/) {
    LOGI("libpatch JNI_OnLoad v7");

    // Build the features JSON once — written into BSS later
    build_feat_json();

    uintptr_t base = find_modcore_base();
    if (base) {
        // libmodcore already in memory — patch immediately
        usleep(20000);
        apply_all(base);
    } else {
        // Spin-wait on a detached thread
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
