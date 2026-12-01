// language: C++17, file: patch.cpp, target: Android aarch64, NDK r25+/r26+
// libpatch.so v11 — companion loader for libmodcore.so (roslegacyscript mod menu)
//
// v11 fixes over v10:
//   BUG 4: override_natives polls FindClass on a native thread's JNIEnv, which uses
//           the system class loader.  com/manifest/ontop/Native is loaded by the app's
//           custom class loader (the one that processed libmodcore's embedded DEX), so
//           FindClass on a system-loader JNIEnv will NEVER find it regardless of how
//           long we poll.  This is confirmed in the log: "override_natives: class not
//           yet registered, polling…" appears but "RegisterNatives override applied"
//           never appears in the entire session even though Client.onCreate fires 2 s
//           into the 4 s window.
//           FIX: cache the app ClassLoader object on the main thread in JNI_OnLoad
//           (where GetObjectClass / CallObjectMethod can reach the right loader), then
//           call ClassLoader.loadClass(name) from the patch thread instead of FindClass.
//
//   BUG 5: 200 × 20 ms = 4 s window is not enough on the restart cycle.  The embedded
//           DEX is re-processed from scratch on every process restart, and under tracing
//           / crash-handler overhead this exceeds 4 s.  Bumped to 500 × 20 ms (10 s).
//
//   BUG 6: If Client.onCreate fires before override_natives completes (confirmed in
//           log: modmenu "start on: com.netease.neox.Client" fires at +2.03 s while
//           polling is still running), the game's first call to Native.requireLicense()
//           hits the original libmodcore stub — not our override — and the license gate
//           kills the process.  FIX: an atomic "override done" flag is checked inside
//           applyDeepPatch; if override_natives hasn't landed yet, we call it again on
//           the calling thread (which IS the app main thread and HAS the right loader
//           visible, because Client.onCreate runs there).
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
#include <atomic>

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

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------

// Stored in JNI_OnLoad; used by patch thread to AttachCurrentThread.
static JavaVM* g_jvm = nullptr;

// App-side ClassLoader captured on the main thread in JNI_OnLoad.
// This is the loader that can see com/manifest/ontop/Native after the
// embedded DEX is processed.  A native-thread FindClass uses the system
// loader and will never find app-custom classes.
static jobject g_class_loader    = nullptr;
static jmethodID g_load_class_m  = nullptr;

// Guard: binary patches only need to land once per process lifetime.
static volatile bool g_binary_patched = false;

// Set to true once RegisterNatives override lands successfully.
// Checked in applyDeepPatch so a re-call from Client.onCreate can retry
// on the main thread when the patch thread hasn't won the race yet.
static std::atomic<bool> g_natives_overridden{false};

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

// ---------------------------------------------------------------------------
// find_native_class: use the cached app ClassLoader to look up the class.
//
// Android's FindClass on a native thread uses the system bootstrap loader,
// which cannot see classes registered via libmodcore's embedded DEX (those
// are loaded through the app's custom ClassLoader).  We must call
// ClassLoader.loadClass() through JNI to reach them.
//
// g_class_loader and g_load_class_m are set on the main thread in JNI_OnLoad
// where the right loader is accessible.
// ---------------------------------------------------------------------------
static jclass find_native_class(JNIEnv* env, const char* slash_name) {
    if (!g_class_loader || !g_load_class_m) {
        // Fallback: try FindClass (works only on main thread or if the class
        // was registered via the system loader).
        return env->FindClass(slash_name);
    }

    // Convert slash-notation to dot-notation for ClassLoader.loadClass().
    char dot_name[256];
    size_t len = strlen(slash_name);
    if (len >= sizeof(dot_name)) return nullptr;
    memcpy(dot_name, slash_name, len + 1);
    for (char* p = dot_name; *p; ++p)
        if (*p == '/') *p = '.';

    jstring jname = env->NewStringUTF(dot_name);
    if (!jname) return nullptr;

    jobject cls_obj = env->CallObjectMethod(g_class_loader, g_load_class_m, jname);
    env->DeleteLocalRef(jname);

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return nullptr;
    }
    return (jclass)cls_obj;
}

// ---------------------------------------------------------------------------
// override_natives: use app ClassLoader with extended retry loop.
//
// FIX v11 (BUG 4): replaced env->FindClass with find_native_class which
//   calls ClassLoader.loadClass() through the cached app loader.  FindClass
//   on a detached native thread uses the bootstrap system loader and can
//   never see classes added by libmodcore's embedded DEX.
//
// FIX v11 (BUG 5): bumped from 200 to 500 attempts (10 s total).
//   The embedded DEX re-processes on every restart cycle; under tracing
//   and crash-handler overhead on this device this has been seen to exceed
//   the previous 4 s window.
// ---------------------------------------------------------------------------
static bool override_natives(JNIEnv* env) {
    jclass cls = nullptr;

    for (int attempt = 0; attempt < 500 && !cls; ++attempt) {
        cls = find_native_class(env, "com/manifest/ontop/Native");
        if (!cls) {
            if (attempt == 0)
                LOGI("override_natives: class not yet registered, polling…");
            usleep(20 * 1000);  // 20 ms
        }
    }

    if (!cls) {
        LOGE("override_natives: com/manifest/ontop/Native never appeared (500 attempts)");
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
    g_natives_overridden.store(true, std::memory_order_release);
    return true;
}

// ---------------------------------------------------------------------------
// background_patch_thread
// ---------------------------------------------------------------------------
static void* background_patch_thread(void*) {
    LOGI("patch thread: waiting for libmodcore.so to map…");

    uintptr_t base = 0;
    for (int i = 0; i < 150 && !base; ++i) {   // 150 × 20 ms = 3 s max
        base = find_module_base("libmodcore.so");
        if (!base) usleep(20 * 1000);
    }

    if (!base) {
        LOGE("patch thread: libmodcore.so never mapped after 3 s — giving up");
        return nullptr;
    }

    g_modcore_base = base;
    LOGI("patch thread: libmodcore.so base=%#lx — patching", base);

    // Binary patches + BSS state
    apply_deep_patches(base);

    // JNI override — need a JNIEnv on this thread.
    // Note: even with the ClassLoader fix this may still lose the race to
    // Client.onCreate on heavily loaded devices.  applyDeepPatch handles
    // the fallback for that case.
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
    LOGI("libpatch JNI_OnLoad v11 — capturing app ClassLoader");
    build_license_strings();

    // ── Capture the app ClassLoader on the main thread ────────────────────
    // Thread.currentThread().getContextClassLoader() returns the app loader
    // that was set by the Android runtime before calling JNI_OnLoad.
    // We need this to call ClassLoader.loadClass() from the patch thread,
    // because FindClass on a native thread uses the bootstrap system loader
    // and cannot see classes registered via libmodcore's embedded DEX.
    do {
        jclass thread_cls = env->FindClass("java/lang/Thread");
        if (!thread_cls) { LOGE("JNI_OnLoad: FindClass Thread failed"); break; }

        jmethodID current_thread = env->GetStaticMethodID(
            thread_cls, "currentThread", "()Ljava/lang/Thread;");
        if (!current_thread) { LOGE("JNI_OnLoad: GetStaticMethodID currentThread failed"); break; }

        jobject thread_obj = env->CallStaticObjectMethod(thread_cls, current_thread);
        if (!thread_obj) { LOGE("JNI_OnLoad: currentThread() returned null"); break; }

        jmethodID get_loader = env->GetMethodID(
            thread_cls, "getContextClassLoader", "()Ljava/lang/ClassLoader;");
        if (!get_loader) { LOGE("JNI_OnLoad: GetMethodID getContextClassLoader failed"); break; }

        jobject loader = env->CallObjectMethod(thread_obj, get_loader);
        if (!loader) { LOGE("JNI_OnLoad: getContextClassLoader() returned null"); break; }

        jclass loader_cls = env->GetObjectClass(loader);
        if (!loader_cls) { LOGE("JNI_OnLoad: GetObjectClass loader failed"); break; }

        jmethodID load_class = env->GetMethodID(
            loader_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
        if (!load_class) { LOGE("JNI_OnLoad: GetMethodID loadClass failed"); break; }

        // Make global references so they survive past this call frame.
        g_class_loader  = env->NewGlobalRef(loader);
        g_load_class_m  = load_class;
        LOGI("JNI_OnLoad: app ClassLoader cached (%p)", g_class_loader);
    } while (false);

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
//
// FIX v11 (BUG 6): if the patch thread's override_natives hasn't landed yet
// when Client.onCreate calls this (confirmed in log: "modmenu: start on:
// com.netease.neox.Client" fires 2 s into the 4 s polling window), we call
// override_natives here on the calling thread — which IS the app main thread
// and has the right ClassLoader context — so the game's first native call
// hits our stubs instead of the original libmodcore license gate.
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

    // Always (re-)apply the JNI override from this thread.  If the patch
    // thread already won the race g_natives_overridden is true and we skip
    // the expensive 10 s poll; otherwise we try immediately on the calling
    // thread which has the full app ClassLoader visible.
    if (g_natives_overridden.load(std::memory_order_acquire)) {
        LOGI("applyDeepPatch: JNI override already landed, skipping");
    } else {
        LOGI("applyDeepPatch: patch thread hasn't landed override yet — retrying on caller thread");
        override_natives(env);
    }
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
