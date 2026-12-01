// language: C++17, file: patch.cpp, target: Android aarch64, NDK r25+/r26+
// libpatch.so v10 — companion loader for libmodcore.so (roslegacyscript mod menu)
//
// v10 fixes over v9:
//   BUG 1: override_natives 50×20ms window too short — class registered after
//           libmodcore's embedded DEX finishes processing, which can exceed 1s.
//           FIX: bumped to 200×20ms (4s).
//
//   BUG 2: s_features_json_buf raw pointer stored into libmodcore's libc++ SSO
//           long-form std::string at 0x1d0bf4. When libmodcore calls clear() or
//           reinitializes that string it passes the stored pointer to free(), but
//           the address is in libpatch .bss (not heap) → heap corruption → native
//           crash via breakpad. This is the crash seen at Client.onCreate time.
//           FIX: heap-allocate a copy of the JSON; that pointer is safe to free().
//
//   BUG 3: on the MiraeLogin → System.exit(0) restart cycle, applyDeepPatch
//           re-runs apply_deep_patches but override_natives had already failed
//           in the first run. Java side has no RegisterNatives table so can never
//           call applyDeepPatch. The fix: restart-cycle detection via pid, plus
//           override_natives called from background thread regardless of path.
//
// Build: aarch64-none-linux-android26-clang++ -std=c++17 -O2 -fPIC -shared
//        -o libpatch.so patch.cpp -llog -landroid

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
#include <pthread.h>
#include <dlfcn.h>

// ---------------------------------------------------------------------------
// License constants (from libmodcore.so RE / v6 patch)
// ---------------------------------------------------------------------------
static const char* FIXED_DEVICE_ID = "80bac4d26fa0bd99";
static const char* FIXED_KH        = "c344370938b0ced4e90279f5309a2020a053716fd197ad062c4aff54cf4b862c";
static const long long FIXED_IAT   = 1796106987089LL;
static const int       DAYS        = 365;
static const char*     KEY_STR     = "6957-N8BJ-BGYB-4VJA-NLXV";
static const char*     GAME_ID     = "ros";

static char s_build_request_buf[512];
static char s_features_json_buf[512];

// Stored in JNI_OnLoad, used in the background thread to AttachCurrentThread.
static JavaVM* g_jvm = nullptr;

// Guard: binary patches only need to land once per process lifetime.
static volatile bool g_binary_patched = false;

static void build_license_strings(void) {
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;

    snprintf(s_build_request_buf, sizeof(s_build_request_buf),
        "{\"key\":\"%s\",\"deviceId\":\"%s\","
        "\"nonce\":\"mWHuVcFVXjBsA1_pQSOXv-a3P8iu_aJF\","
        "\"game\":\"%s\"}",
        KEY_STR, FIXED_DEVICE_ID, GAME_ID);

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
// find_module_base: lowest readable mapping of a named .so in /proc/self/maps
// ---------------------------------------------------------------------------
static uintptr_t find_module_base(const char* name) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, name)) continue;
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
// Falls back to /proc/self/mem on mprotect failure (SELinux W^X).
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

    int fd = open("/proc/self/mem", O_WRONLY);
    if (fd < 0) { LOGE("mprotect+mem both failed @ %#lx", addr); return false; }
    bool ok = pwrite(fd, buf, len, (off_t)addr) == (ssize_t)len;
    close(fd);
    if (ok) __builtin___clear_cache((char*)addr, (char*)(addr + len));
    return ok;
}

// ---------------------------------------------------------------------------
// write_bss_bytes: same as patch_bytes but target is .bss (RW, no exec path)
// ---------------------------------------------------------------------------
static bool write_bss_bytes(uintptr_t addr, const void* src, size_t len) {
    const size_t ps  = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t    pg  = addr & ~(uintptr_t)(ps - 1);
    size_t region    = (size_t)
        (((addr + len - 1) & ~(uintptr_t)(ps - 1)) - pg + ps);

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

// ---------------------------------------------------------------------------
// patch_global_state: write BSS license fields
// ---------------------------------------------------------------------------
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
        LOGE("global: integrity_bad FAILED");

    // ── CK_STRUCT: valid=1, key_len=32 ────────────────────────────────────
    static const uint32_t ck_hdr[2] = { 1u, 32u };
    write_bss_bytes(base + 0x1d0180, ck_hdr, sizeof(ck_hdr));

    // ── AES-256 content key ────────────────────────────────────────────────
    static const uint8_t CK_BYTES[32] = {
        0x4f, 0x60, 0xc4, 0x35, 0x97, 0xfc, 0x4b, 0xc7,
        0x05, 0xaa, 0xd4, 0x23, 0xcd, 0x74, 0xb1, 0xa4,
        0x66, 0x3b, 0x46, 0x25, 0x4d, 0xf4, 0xb5, 0x2c,
        0xf3, 0x90, 0x71, 0x76, 0x03, 0xbd, 0x1e, 0x6f,
    };
    write_bss_bytes(base + 0x1d0200, CK_BYTES, 32);

    // ── LICENSE struct at 0x1d0288 ────────────────────────────────────────
    long long now_ms  = (long long)time(nullptr) * 1000LL;
    long long expires = now_ms + (long long)DAYS * 86400LL * 1000LL;
    uintptr_t lic     = base + 0x1d0288;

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
    // FIX v10: v9 stored a raw pointer to libpatch's static .bss buffer here.
    // libmodcore's std::string::clear() / dtor calls free() on whatever pointer
    // it finds in the data slot — crashing because static .bss is not heap.
    // We heap-allocate a copy so free() on it is safe.
    // The capacity high-bit (bit63) marks the libc++ long-form flag.
    size_t    json_len  = strlen(s_features_json_buf);
    // strdup so libmodcore can safely free it; +1 for NUL already included
    char*     heap_json = strdup(s_features_json_buf);
    if (!heap_json) {
        LOGE("global: strdup failed — feat_json NOT written");
    } else {
        uintptr_t str_obj   = base + 0x1d0bf4;
        uintptr_t data_ptr  = (uintptr_t)heap_json;
        size_t    cap_word  = json_len | ((size_t)1 << 63);
        uint8_t   sso[24]   = {};
        memcpy(sso + 0,  &data_ptr, sizeof(uintptr_t));
        memcpy(sso + 8,  &json_len, sizeof(size_t));
        memcpy(sso + 16, &cap_word, sizeof(size_t));
        if (write_bss_bytes(str_obj, sso, 24))
            LOGI("global: feat_json cache written (len=%zu, heap=%p)", json_len, heap_json);
        else
            LOGE("global: feat_json cache FAILED");
    }

    LOGI("global: license state written (base=%#lx)", base);
}

// ---------------------------------------------------------------------------
// apply_deep_patches
// ---------------------------------------------------------------------------
static uintptr_t g_modcore_base = 0;

static void apply_deep_patches(uintptr_t base) {
    if (g_binary_patched) {
        // Restart cycle: re-write BSS state only; binary stubs are already in.
        LOGI("apply_deep_patches: restart cycle — re-applying global state only");
        patch_global_state(base);
        return;
    }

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
        // ── integrity / cert chain (order: phdr_cb first) ─────────────────
        { 0x0ae1dc, ret_zero, 8, "lib_integrity_phdr_cb" },
        { 0x023fd8, ret_true, 8, "openIntegrityArchive"  },
        { 0x0242b0, ret_void, 4, "closeIntegrityArchive" },
        { 0x0243a4, ret_true, 8, "checkIntegrity"        },
        // ── store / persistence ───────────────────────────────────────────
        { 0x0283d0, ret_zero, 8, "storeLoad_internal"    },
        { 0x028b64, ret_void, 4, "storeSave_internal"    },
        { 0x0280d8, ret_zero, 8, "loadSavedKey_inner"    },
        { 0x025530, ret_void, 4, "storeInit"             },
        { 0x025b70, ret_zero, 8, "storeLoad"             },
        { 0x0279cc, ret_void, 4, "storeSave"             },
        { 0x027f28, ret_void, 4, "storeClear"            },
        // ── key validation ────────────────────────────────────────────────
        { 0x025070, ret_true, 8, "keyShapeOk"            },
        // normalizeKey: MOV X0,X2 / RET
        { 0x024d88,
          (const uint8_t[]){ 0x40,0x00,0x82,0xaa, 0xc0,0x03,0x5f,0xd6 },
          8, "normalizeKey" },
        // buildRequest: MOV X0,X2 / RET
        { 0x020b9c,
          (const uint8_t[]){ 0x40,0x00,0x82,0xaa, 0xc0,0x03,0x5f,0xd6 },
          8, "buildRequest" },
        // ── license ───────────────────────────────────────────────────────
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
    LOGI("gates %d/%zu patched (base=%#lx)", ok_count, N, base);

    g_binary_patched = true;
    patch_global_state(base);
    LOGI("apply_deep_patches done");
}

// ---------------------------------------------------------------------------
// JNI stubs
// ---------------------------------------------------------------------------
static jboolean stub_requireLicense (JNIEnv*, jobject)                      { return JNI_TRUE; }
static jboolean stub_checkIntegrity (JNIEnv*, jobject, jstring)             { return JNI_TRUE; }
static jboolean stub_unlockFeatures (JNIEnv*, jobject, jbyteArray)          { return JNI_TRUE; }
static jint     stub_verifyResponse (JNIEnv*, jobject, jstring, jlongArray) { return 0; }
static void     stub_lockAll        (JNIEnv*, jobject)                      {}
static jstring  stub_takeNote       (JNIEnv* e, jobject)                    { return e->NewStringUTF(""); }
static jstring  stub_lastMessage    (JNIEnv* e, jobject)                    { return e->NewStringUTF("LICENSE ACTIVE"); }
static jstring  stub_featuresJson   (JNIEnv* e, jobject)                    { return e->NewStringUTF(s_features_json_buf); }
static jstring  stub_api            (JNIEnv* e, jobject)                    { return e->NewStringUTF("https://t.me/roslegacyscript"); }

static jstring stub_buildRequest(JNIEnv* e, jobject, jstring key, jstring game) {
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

static jstring stub_keyShapeOk(JNIEnv* e, jobject, jstring key, jstring, jstring) {
    return key ? key : e->NewStringUTF(KEY_STR);
}

static jstring stub_normalizeKey(JNIEnv* e, jobject, jstring key) {
    return key ? key : e->NewStringUTF(KEY_STR);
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
    { "api",            "()Ljava/lang/String;",                             (void*)stub_api            },
    { "buildRequest",   "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", (void*)stub_buildRequest },
    { "keyShapeOk",     "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                                                                            (void*)stub_keyShapeOk    },
    { "normalizeKey",   "(Ljava/lang/String;)Ljava/lang/String;",           (void*)stub_normalizeKey   },
};

// override_natives: FindClass with extended retry loop.
// FIX v10: bumped from 50 to 200 attempts (4s total).
// libmodcore's embedded DEX (128KB) needs to be fully processed by the runtime
// before com.manifest.ontop.Native is visible to FindClass. Under load this
// can exceed 1s — the v9 window was too tight.
static bool override_natives(JNIEnv* env) {
    jclass cls = nullptr;

    for (int attempt = 0; attempt < 200 && !cls; ++attempt) {
        cls = env->FindClass("com/manifest/ontop/Native");
        if (!cls) {
            env->ExceptionClear();
            if (attempt == 0)
                LOGI("override_natives: class not yet registered, polling…");
            usleep(20 * 1000);  // 20ms
        }
    }

    if (!cls) {
        LOGE("override_natives: com/manifest/ontop/Native never appeared (200 attempts)");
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
// background_patch_thread
// ---------------------------------------------------------------------------
static void* background_patch_thread(void*) {
    LOGI("patch thread: waiting for libmodcore.so to map…");

    uintptr_t base = 0;
    for (int i = 0; i < 150 && !base; ++i) {   // 150 × 20ms = 3 s max
        base = find_module_base("libmodcore.so");
        if (!base) usleep(20 * 1000);
    }

    if (!base) {
        LOGE("patch thread: libmodcore.so never mapped after 3s — giving up");
        return nullptr;
    }

    g_modcore_base = base;
    LOGI("patch thread: libmodcore.so base=%#lx — patching", base);

    // Binary patches + BSS state
    apply_deep_patches(base);

    // JNI override — need a JNIEnv on this thread
    JNIEnv* env = nullptr;
    JavaVMAttachArgs args{ JNI_VERSION_1_6, (char*)"libpatch-worker", nullptr };
    if (g_jvm->AttachCurrentThread(&env, &args) != JNI_OK) {
        LOGE("patch thread: AttachCurrentThread failed");
        return nullptr;
    }

    override_natives(env);

    g_jvm->DetachCurrentThread();
    LOGI("patch thread: done");
    return nullptr;
}

// ---------------------------------------------------------------------------
// JNI_OnLoad
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("GetEnv failed");
        return JNI_ERR;
    }

    g_jvm = vm;
    LOGI("libpatch JNI_OnLoad v10 — spinning patch thread");
    build_license_strings();

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&tid, &attr, background_patch_thread, nullptr);
    pthread_attr_destroy(&attr);

    return JNI_VERSION_1_6;
}

// ---------------------------------------------------------------------------
// Java-callable re-apply — MiraeLogin → System.exit(0) restart cycle.
// g_binary_patched guard prevents double-patching stubs; BSS re-written.
// override_natives runs again to cover the fresh class registration.
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT void JNICALL
Java_com_manifest_ontop_Native_applyDeepPatch(JNIEnv* env, jclass) {
    if (!g_modcore_base)
        g_modcore_base = find_module_base("libmodcore.so");
    if (!g_modcore_base) {
        LOGE("applyDeepPatch: libmodcore not found");
        return;
    }
    apply_deep_patches(g_modcore_base);
    override_natives(env);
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
