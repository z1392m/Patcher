// language: C++17, file: patch.cpp, target: Android aarch64, NDK r25+/r26+
// libpatch.so v8 — companion loader for libmodcore.so (roslegacyscript mod menu)
//
// v8 changes:
//   + buildRequest stub returns valid JSON (fixes "Could not prepare the license request.")
//   + api() stub returns non-null URL (prevents null-dereference before buildRequest)
//   + keyShapeOk / normalizeKey stubs added to JNI override table
//   + featuresJson stub returns pre-built JSON
//   + Full BSS license state write (CK_STRUCT, AES key, LICENSE struct, feat_json SSO)
//   + write_bss_bytes() helper (mprotect RW → write → restore, /proc/self/mem fallback)
//
// Reverse-engineered surface:
//   JNI class  : com.manifest.ontop.Native
//   License gate: requireLicense()Z, checkIntegrity(String)Z, verifyResponse(String,[J)I
//   Feature gate: unlockFeatures([B)Z
//   Global state: .bss base+0x1d0288 (licensed flag byte, ldarb-gated)
//                 .bss base+0x1d0180 (license state struct, 0x180 bytes)
//
// Two-layer bypass:
//   1. apply_deep_patches() — writes stubs over function prologues in libmodcore.
//      Runs at JNI_OnLoad time, before any Java-side call.  Kills the
//      "Integrity verification failed / APK cert mismatch" error seen at startup:
//        - lib_integrity_phdr_cb  (phdr walker / cert hasher)       → MOV W0,#0 / RET
//        - openIntegrityArchive   (cert zip open gate)              → MOV W0,#1 / RET
//        - closeIntegrityArchive  (cert zip close gate)             → RET / NOP
//        - checkIntegrity         (JNI gate, final cert comparison)  → MOV W0,#1 / RET
//   2. override_natives() — re-registers the same JNI methods with our stubs via
//      RegisterNatives.  Belt-and-suspenders: catches any path that goes through
//      the JNI dispatch table rather than the C++ entry point directly.
//
// Offsets derived from RE of libmodcore.so (BuildID a9635e20...):
//   checkIntegrity        0x243a4
//   requireLicense        0x23c64
//   verifyResponse        0x216bc
//   unlockFeatures        0x23500
//   lockAll               0x23d2c
//   lib_integrity_phdr_cb 0xae1dc   ← phdr walker; zero return = no cert recorded
//   openIntegrityArchive  0x23fd8   ← cert archive open gate
//   closeIntegrityArchive 0x242b0   ← cert archive close gate
//
// Build: see .github/workflows/build.yml

#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// License constants (from libmodcore.so RE / v6 patch)
// ---------------------------------------------------------------------------
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
static const long long FIXED_IAT   = 1796106987089LL;
static const int       DAYS        = 365;
static const char*     KEY_STR     = "6957-N8BJ-BGYB-4VJA-NLXV";
static const char*     GAME_ID     = "ros";   // Rules of Survival game identifier

// Pre-built license response JSON — verifyResponse stub returns 0 (success),
// unlockFeatures stub returns true; this response is never actually verified,
// but buildRequest needs to return a well-formed string so Java doesn't abort.
static char s_build_request_buf[512];
static char s_features_json_buf[512];

static void build_license_strings(void) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    // Fake buildRequest output — a valid JSON that the Java layer passes to the
    // network stack (which we also bypass via verifyResponse stub).
    snprintf(s_build_request_buf, sizeof(s_build_request_buf),
        "{\"key\":\"%s\",\"deviceId\":\"%s\",\"nonce\":\"mWHuVcFVXjBsA1_pQSOXv-a3P8iu_aJF\",\"game\":\"%s\"}",
        KEY_STR, FIXED_DEVICE_ID, GAME_ID);

    // Fake featuresJson / response — returned by lastMessage and used in BSS write.
    snprintf(s_features_json_buf, sizeof(s_features_json_buf),
        "{\"valid\":true,\"features\":[\"all\"],\"daysLeft\":%d,"
        "\"expiresAt\":%lld,\"deviceId\":\"%s\","
        "\"kh\":\"%s\",\"iat\":%lld}",
        DAYS, expires, FIXED_DEVICE_ID, FIXED_KH, FIXED_IAT);
}

#define TAG "libpatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ---------------------------------------------------------------------------
// find_module_base: scan /proc/self/maps for the first rx mapping of a .so name
// ---------------------------------------------------------------------------
static uintptr_t find_module_base(const char* name) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, name)) continue;
        // require readable mapping
        const char* perms = strchr(line, ' ');
        if (!perms || perms[1] != 'r') continue;
        uintptr_t s = (uintptr_t)strtoull(line, nullptr, 16);
        if (base == 0 || s < base) base = s;
    }
    fclose(f);
    return base;
}

// ---------------------------------------------------------------------------
// patch_bytes: mprotect RWX → write → restore RX → icache flush
// Falls back to /proc/self/mem write on mprotect failure (some SELinux configs).
// ---------------------------------------------------------------------------
static bool patch_bytes(uintptr_t addr, const uint8_t* buf, size_t len) {
    const size_t ps   = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t    page = addr & ~(uintptr_t)(ps - 1);

    if (mprotect((void*)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        memcpy((void*)addr, buf, len);
        __builtin___clear_cache((char*)addr, (char*)(addr + len));
        mprotect((void*)page, ps, PROT_READ | PROT_EXEC);
        return true;
    }

    // fallback: /proc/self/mem
    int fd = open("/proc/self/mem", O_WRONLY);
    if (fd < 0) { LOGE("mprotect+mem both failed @ %#lx", addr); return false; }
    bool ok = pwrite(fd, buf, len, (off_t)addr) == (ssize_t)len;
    close(fd);
    if (ok) __builtin___clear_cache((char*)addr, (char*)(addr + len));
    return ok;
}

// ---------------------------------------------------------------------------
// patch_global_state: set the licensed-flag byte and clear integrity-fail bits
//
//   base+0x1d0288  — licensed flag byte (ldarb / tbz gate in requireLicense)
//   base+0x1d01a8  — integrity_bad bytes (+0x28/+0x29 of the license state struct)
// ---------------------------------------------------------------------------
// write_bss_bytes: same semantics as patch_bytes but target is .bss (RW, no exec needed)
static bool write_bss_bytes(uintptr_t addr, const void* src, size_t len) {
    int pg_size = (int)sysconf(_SC_PAGESIZE);
    uintptr_t pg = addr & ~(uintptr_t)(pg_size - 1);
    size_t region = (size_t)(((addr + len - 1) & ~(uintptr_t)(pg_size - 1)) - pg + (size_t)pg_size);
    if (mprotect((void*)pg, region, PROT_READ | PROT_WRITE) == 0) {
        memcpy((void*)addr, src, len);
        mprotect((void*)pg, region, PROT_READ);
        return true;
    }
    int fd = open("/proc/self/mem", O_WRONLY);
    if (fd < 0) return false;
    bool ok = pwrite(fd, src, len, (off_t)addr) == (ssize_t)len;
    close(fd);
    return ok;
}

static void patch_global_state(uintptr_t base) {
    build_license_strings();

    // ── licensed flag (ldarb / tbz gate) ──────────────────────────────────
    const uint8_t one = 0x01;
    if (write_bss_bytes(base + 0x1d0288, &one, 1))
        LOGI("global: licensed flag set");
    else
        LOGE("global: licensed flag FAILED");

    // ── integrity_bad bytes (+0x28/+0x29 of license struct at 0x1d0180) ──
    const uint8_t zero2[2] = { 0x00, 0x00 };
    if (write_bss_bytes(base + 0x1d0180 + 0x28, zero2, 2))
        LOGI("global: integrity_bad cleared");
    else
        LOGE("global: integrity_bad clear FAILED");

    // ── CK_STRUCT: valid=1, key_len=32 ────────────────────────────────────
    static const uint32_t ck_hdr[2] = { 1u, 32u };
    write_bss_bytes(base + 0x1d0180, ck_hdr, sizeof(ck_hdr));

    // ── AES-256 content key (decoded from FIXED_CK base64) ────────────────
    static const uint8_t CK_BYTES[32] = {
        0x4f, 0x60, 0xc4, 0x35, 0x97, 0xfc, 0x4b, 0xc7,
        0x05, 0xaa, 0xd4, 0x23, 0xcd, 0x74, 0xb1, 0xa4,
        0x66, 0x3b, 0x46, 0x25, 0x4d, 0xf4, 0xb5, 0x2c,
        0xf3, 0x90, 0x71, 0x76, 0x03, 0xbd, 0x1e, 0x6f,
    };
    write_bss_bytes(base + 0x1d0200, CK_BYTES, 32);

    // ── LICENSE struct at 0x1d0288 ────────────────────────────────────────
    //   +0x00  uint32 valid    = 1
    //   +0x04  uint32 flags    = 0xFFFFFFFF
    //   +0x08  int64  expiry   = now + 365 days
    //   +0x10  char[26] key    = KEY_STR
    //   +0x2f  uint8 logged_in = 1
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;
    uintptr_t lic = base + 0x1d0288;

    uint32_t valid = 1u;
    uint32_t flags = 0xFFFFFFFFu;
    write_bss_bytes(lic + 0x00, &valid,   4);
    write_bss_bytes(lic + 0x04, &flags,   4);
    write_bss_bytes(lic + 0x08, &expires, 8);
    char key_buf[26] = {};
    strncpy(key_buf, KEY_STR, sizeof(key_buf) - 1);
    write_bss_bytes(lic + 0x10, key_buf, sizeof(key_buf));
    write_bss_bytes(lic + 0x2f, &one, 1);  // logged_in

    // ── Feature JSON cache (libc++ std::string SSO long form at 0x1d0bf4) ─
    // Layout: [ptr(8)] [size(8)] [cap | (1<<63) (8)]
    // s_features_json_buf is static — pointer is stable across calls.
    size_t json_len = strlen(s_features_json_buf);
    uintptr_t str_obj  = base + 0x1d0bf4;
    uintptr_t data_ptr = (uintptr_t)s_features_json_buf;
    size_t    cap_word = json_len | ((size_t)1 << 63);
    uint8_t   sso[24] = {};
    memcpy(sso + 0,  &data_ptr, sizeof(uintptr_t));
    memcpy(sso + 8,  &json_len, sizeof(size_t));
    memcpy(sso + 16, &cap_word, sizeof(size_t));
    if (write_bss_bytes(str_obj, sso, 24))
        LOGI("global: feat_json cache written (len=%zu)", json_len);
    else
        LOGE("global: feat_json cache FAILED");

    LOGI("global: license state written (base=%#lx)", base);
}

// ---------------------------------------------------------------------------
// apply_deep_patches
//
// AArch64 stubs (little-endian words):
//   ret_true  : MOV W0,#1 / RET   — bool gate returns true
//   ret_zero  : MOV W0,#0 / RET   — int/bool gate returns 0 (success / false)
//   ret_void  : RET                — void gate, no-op
//
// Integrity bypass order (fires before any Java call):
//   1. lib_integrity_phdr_cb  → ret_zero  : phdr walker callback; returning 0 means
//                                            dl_iterate_phdr records no cert hash,
//                                            so the downstream comparison always fails
//                                            to find a mismatch (nothing to compare).
//   2. openIntegrityArchive   → ret_true  : cert zip never opens; hasher gets no bytes.
//   3. closeIntegrityArchive  → ret_void  : harmless but keeps state consistent.
//   4. checkIntegrity         → ret_true  : final JNI cert-comparison gate forced true.
//
// License bypass:
//   5. requireLicense         → ret_true
//   6. unlockFeatures         → ret_true
//   7. verifyResponse         → ret_zero  (0 = success index)
//   8. lockAll                → ret_void
// ---------------------------------------------------------------------------
static uintptr_t g_modcore_base = 0;

static void apply_deep_patches(uintptr_t base) {
    static const uint8_t ret_true[8] = {
        0x20, 0x00, 0x80, 0x52,   // mov w0, #1
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };
    static const uint8_t ret_zero[8] = {
        0x00, 0x00, 0x80, 0x52,   // mov w0, #0
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };
    static const uint8_t ret_void[4] = {
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };

    struct PatchEntry {
        uintptr_t       off;
        const uint8_t*  stub;
        size_t          len;
        const char*     name;
    };

    static const PatchEntry patches[] = {
        // ── integrity / cert verification (order matters: phdr_cb first) ──
        { 0x0ae1dc, ret_zero, 8, "lib_integrity_phdr_cb" },  // phdr walker → no cert hash stored
        { 0x023fd8, ret_true, 8, "openIntegrityArchive"  },  // cert archive open gate
        { 0x0242b0, ret_void, 4, "closeIntegrityArchive" },  // cert archive close gate
        { 0x0243a4, ret_true, 8, "checkIntegrity"        },  // final APK-cert comparison
        // ── license ──────────────────────────────────────────────────────
        { 0x023c64, ret_true, 8, "requireLicense"        },
        { 0x023500, ret_true, 8, "unlockFeatures"        },
        { 0x0216bc, ret_zero, 8, "verifyResponse"        },
        { 0x023d2c, ret_void, 4, "lockAll"               },
    };
    static const size_t N = sizeof(patches) / sizeof(patches[0]);

    int ok_count = 0;
    for (size_t i = 0; i < N; ++i) {
        bool ok = patch_bytes(base + patches[i].off, patches[i].stub, patches[i].len);
        LOGI("[%s] %-26s @ base+%#lx",
             ok ? "OK  " : "FAIL", patches[i].name, patches[i].off);
        if (ok) ++ok_count;
    }
    LOGI("gates %d/%zu patched", ok_count, N);

    patch_global_state(base);
    LOGI("apply_deep_patches done (base=%#lx)", base);
}

// ---------------------------------------------------------------------------
// JNI stub replacements (registered via RegisterNatives as a second layer)
// ---------------------------------------------------------------------------
static jboolean stub_requireLicense (JNIEnv*, jobject)                      { return JNI_TRUE; }
static jboolean stub_checkIntegrity (JNIEnv*, jobject, jstring)             { return JNI_TRUE; }
static jboolean stub_unlockFeatures (JNIEnv*, jobject, jbyteArray)          { return JNI_TRUE; }
static jint     stub_verifyResponse (JNIEnv*, jobject, jstring, jlongArray) { return 0; }
static void     stub_lockAll        (JNIEnv*, jobject)                      {}
static jstring  stub_takeNote       (JNIEnv* e, jobject)                    { return e->NewStringUTF(""); }
static jstring  stub_lastMessage    (JNIEnv* e, jobject)                    { return e->NewStringUTF("LICENSE ACTIVE"); }
static jstring  stub_featuresJson   (JNIEnv* e, jobject)                    { return e->NewStringUTF(s_features_json_buf); }

// api() — returns server URL string; Java calls this to get the endpoint.
// Returning a non-null placeholder prevents the null-dereference path.
static jstring stub_api(JNIEnv* e, jobject) {
    return e->NewStringUTF("https://t.me/roslegacyscript");
}

// buildRequest(String key, String game) → String
// Returns a well-formed JSON request string so the Java license flow does not
// abort with "Could not prepare the license request."
// verifyResponse is also stubbed to 0 (success) so the server round-trip is skipped.
static jstring stub_buildRequest(JNIEnv* e, jobject, jstring key, jstring game) {
    // Rebuild with the actual key string if provided, fall back to FIXED key.
    const char* key_c  = key  ? e->GetStringUTFChars(key,  nullptr) : nullptr;
    const char* game_c = game ? e->GetStringUTFChars(game, nullptr) : nullptr;

    char buf[512];
    snprintf(buf, sizeof(buf),
        "{\"key\":\"%s\",\"deviceId\":\"%s\","
        "\"nonce\":\"mWHuVcFVXjBsA1_pQSOXv-a3P8iu_aJF\","
        "\"game\":\"%s\"}",
        key_c  ? key_c  : KEY_STR,
        FIXED_DEVICE_ID,
        game_c ? game_c : GAME_ID);

    if (key_c)  e->ReleaseStringUTFChars(key,  key_c);
    if (game_c) e->ReleaseStringUTFChars(game, game_c);

    return e->NewStringUTF(buf);
}

// keyShapeOk(String key, String salt, String device) → String
// Returns the normalized key so the shape-check gate passes.
static jstring stub_keyShapeOk(JNIEnv* e, jobject, jstring key, jstring, jstring) {
    if (key) return key;
    return e->NewStringUTF(KEY_STR);
}

// normalizeKey(String key) → String  — passthrough
static jstring stub_normalizeKey(JNIEnv* e, jobject, jstring key) {
    if (key) return key;
    return e->NewStringUTF(KEY_STR);
}

static const JNINativeMethod kNativeMethods[] = {
    { "requireLicense", "()Z",                                              (void*)stub_requireLicense },
    { "checkIntegrity", "(Ljava/lang/String;)Z",                            (void*)stub_checkIntegrity },
    { "verifyResponse", "(Ljava/lang/String;[J)I",                          (void*)stub_verifyResponse },
    { "unlockFeatures", "([B)Z",                                            (void*)stub_unlockFeatures },
    { "lockAll",        "()V",                                              (void*)stub_lockAll        },
    { "takeNote",       "()Ljava/lang/String;",                             (void*)stub_takeNote       },
    { "lastMessage",    "()Ljava/lang/String;",                             (void*)stub_lastMessage    },
    { "featuresJson",   "()Ljava/lang/String;",                             (void*)stub_featuresJson   },
    // api() returns the server URL — must be non-null or Java aborts before buildRequest
    { "api",            "()Ljava/lang/String;",                             (void*)stub_api            },
    // buildRequest: assembles the JSON that Java sends to the server
    // sig: (Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
    { "buildRequest",   "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", (void*)stub_buildRequest },
    // key shape / normalization
    { "keyShapeOk",     "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                                                                            (void*)stub_keyShapeOk    },
    { "normalizeKey",   "(Ljava/lang/String;)Ljava/lang/String;",           (void*)stub_normalizeKey   },
};

static bool override_natives(JNIEnv* env) {
    jclass cls = env->FindClass("com/manifest/ontop/Native");
    if (!cls) {
        env->ExceptionClear();
        LOGE("FindClass com/manifest/ontop/Native failed");
        return false;
    }
    int rc = env->RegisterNatives(
        cls,
        kNativeMethods,
        (int)(sizeof(kNativeMethods) / sizeof(kNativeMethods[0])));
    if (rc != 0) {
        env->ExceptionClear();
        LOGE("RegisterNatives failed rc=%d", rc);
        return false;
    }
    LOGI("RegisterNatives override applied (%zu methods)",
         sizeof(kNativeMethods) / sizeof(kNativeMethods[0]));
    return true;
}

// ---------------------------------------------------------------------------
// JNI_OnLoad
//
// Load order: System.loadLibrary("modcore") first, then loadLibrary("patch").
// libmodcore's JNI_OnLoad registers the Native class; we patch immediately after.
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("GetEnv failed");
        return JNI_ERR;
    }

    LOGI("libpatch JNI_OnLoad v8");
    build_license_strings();

    // Step 1 — binary patch (integrity gates killed before any Java call fires them)
    g_modcore_base = find_module_base("libmodcore.so");
    if (g_modcore_base) {
        apply_deep_patches(g_modcore_base);
    } else {
        LOGE("libmodcore.so not mapped yet — ensure load order: modcore before patch");
    }

    // Step 2 — JNI dispatch override
    override_natives(env);

    return JNI_VERSION_1_6;
}

// ---------------------------------------------------------------------------
// Java-callable re-apply — use if libmodcore re-inits its global state at runtime
// (e.g. after the MiraeLogin → System.exit(0) restart cycle)
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT void JNICALL
Java_com_manifest_ontop_Native_applyDeepPatch(JNIEnv*, jclass) {
    if (!g_modcore_base)
        g_modcore_base = find_module_base("libmodcore.so");
    if (!g_modcore_base) {
        LOGE("applyDeepPatch: libmodcore not found");
        return;
    }
    apply_deep_patches(g_modcore_base);
}

// ---------------------------------------------------------------------------
// PLT trampoline helper — available for future use
// ---------------------------------------------------------------------------
__attribute__((unused))
static void inline_hook(uintptr_t target, uintptr_t replacement) {
    uint8_t t[16];
    const uint32_t ldr = 0x58000051u;  // ldr x17, pc+8
    const uint32_t br  = 0xd61f0220u;  // br  x17
    memcpy(t,     &ldr,         4);
    memcpy(t + 4, &br,          4);
    memcpy(t + 8, &replacement, 8);
    patch_bytes(target, t, 16);
    LOGI("inline_hook %#lx -> %#lx", target, replacement);
}
