// language: C++17, file: patch.cpp, target: Android aarch64, NDK r25+/r26+
// libpatch.so — companion loader for libmodcore.so (roslegacyscript mod menu)
//
// Reverse-engineered surface:
//   JNI class  : com.manifest.ontop.Native
//   License gate: requireLicense()Z, checkIntegrity(String)Z, verifyResponse(String,[J)I
//   Feature gate: unlockFeatures([B)Z
//   Global state: .bss base+0x1d0288 (licensed flag byte, ldarb-gated)
//                 .bss base+0x1d0180 (license state struct, 0x180 bytes)
//
// Two-layer bypass:
//   1. apply_deep_patches() — writes "mov w0,#1; ret" over the function prologues
//      in libmodcore at their fixed offsets.  Runs at JNI_OnLoad time, before any
//      Java-side call.  This kills the "Integrity verification failed / APK cert
//      mismatch" error seen at startup (checkIntegrity fires before RegisterNatives).
//   2. override_natives() — re-registers the same JNI methods with our stubs via
//      RegisterNatives.  Belt-and-suspenders: catches any path that goes through
//      the JNI dispatch table rather than the C++ entry point directly.
//
// Build: see .github/workflows/build.yml

#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>   // strtoull — NDK r26 bionic requires explicit include
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define TAG "libpatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ---------------------------------------------------------------------------
// find_module_base: scan /proc/self/maps for the first mapping of a .so name
// ---------------------------------------------------------------------------
static uintptr_t find_module_base(const char* name) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, name)) {
            base = (uintptr_t)strtoull(line, nullptr, 16);
            break;
        }
    }
    fclose(f);
    return base;
}

// ---------------------------------------------------------------------------
// patch_bytes: mprotect RWX → write → restore RX → icache flush
// ---------------------------------------------------------------------------
static bool patch_bytes(uintptr_t addr, const uint8_t* buf, size_t len) {
    const size_t ps   = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t    page = addr & ~(uintptr_t)(ps - 1);
    if (mprotect((void*)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("mprotect failed @ %#lx", addr);
        return false;
    }
    memcpy((void*)addr, buf, len);
    __builtin___clear_cache((char*)addr, (char*)(addr + len));
    mprotect((void*)page, ps, PROT_READ | PROT_EXEC);
    return true;
}

// ---------------------------------------------------------------------------
// patch_global_state: set the licensed-flag byte and clear integrity-fail bits
//
//   base+0x1d0288  — licensed flag byte (ldarb / tbz gate in requireLicense)
//   base+0x1d01a8  — integrity_bad bytes (+0x28/+0x29 of the state struct)
//   base+0x1d01c8  — {ptr, ptr+0x20} pair for the content-key size check
// ---------------------------------------------------------------------------
static void patch_global_state(uintptr_t base) {
    // licensed-flag → 1
    const uint8_t one = 0x01;
    patch_bytes(base + 0x1d0288, &one, 1);

    // integrity_bad bytes → 0
    const uint8_t zero2[2] = {0x00, 0x00};
    patch_bytes(base + 0x1d0180 + 0x28, zero2, 2);

    // content-key pointer pair so unlockFeatures' "sub x8,x9,x8; cmp x8,#0x20" passes:
    //   [+0x48] = ptr to fake key,  [+0x50] = ptr + 0x20
    uintptr_t key_slot = base + 0x1d0180 + 0x48;
    uintptr_t key_end  = key_slot + 0x20;
    patch_bytes(key_slot,     (uint8_t*)&key_slot, 8);
    patch_bytes(key_slot + 8, (uint8_t*)&key_end,  8);
    uint8_t fake_key[32];
    memset(fake_key, 0x41, 32);
    patch_bytes(key_slot, fake_key, 32);   // fill the region the pointer points at

    LOGI("global state patched (base=%#lx)", base);
}

// ---------------------------------------------------------------------------
// apply_deep_patches: write "mov w0,#1; ret" over five function prologues
//
// Offsets derived from RE of libmodcore.so (BuildID a9635e20...):
//   0x216bc  verifyResponse   — returns 0 (success index) instead of 1
//   0x23500  unlockFeatures   — returns true
//   0x23c64  requireLicense   — returns true
//   0x23d2c  lockAll          — no-op (ret only)
//   0x243a4  checkIntegrity   — returns true  ← kills the startup APK-cert error
// ---------------------------------------------------------------------------
static uintptr_t g_modcore_base = 0;

static void apply_deep_patches(uintptr_t base) {
    // aarch64 stubs (little-endian)
    static const uint8_t ret_true[8] = {
        0x20, 0x00, 0x80, 0x52,   // mov w0, #1
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };
    static const uint8_t ret_zero[8] = {
        0x00, 0x00, 0x80, 0x52,   // mov w0, wzr  (#0)
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };
    static const uint8_t ret_void[4] = {
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };

    struct PatchEntry { uintptr_t off; const uint8_t* stub; size_t len; const char* name; };
    static const PatchEntry patches[] = {
        { 0x243a4, ret_true, 8, "checkIntegrity"  },   // first: kills startup error
        { 0x23c64, ret_true, 8, "requireLicense"  },
        { 0x23500, ret_true, 8, "unlockFeatures"  },
        { 0x216bc, ret_zero, 8, "verifyResponse"  },
        { 0x23d2c, ret_void, 4, "lockAll"         },
    };

    for (const auto& p : patches) {
        bool ok = patch_bytes(base + p.off, p.stub, p.len);
        LOGI("patch %-20s @ %#lx : %s", p.name, base + p.off, ok ? "ok" : "FAIL");
    }

    patch_global_state(base);
    LOGI("apply_deep_patches done");
}

// ---------------------------------------------------------------------------
// JNI stub replacements (registered via RegisterNatives as a second layer)
// ---------------------------------------------------------------------------
static jboolean stub_requireLicense (JNIEnv*, jobject)         { return JNI_TRUE; }
static jboolean stub_checkIntegrity (JNIEnv*, jobject, jstring){ return JNI_TRUE; }
static jboolean stub_unlockFeatures (JNIEnv*, jobject, jbyteArray){ return JNI_TRUE; }
static jint     stub_verifyResponse (JNIEnv*, jobject, jstring, jlongArray){ return 0; }
static void     stub_lockAll        (JNIEnv*, jobject)         {}
static jstring  stub_takeNote       (JNIEnv* e, jobject)       { return e->NewStringUTF(""); }
static jstring  stub_lastMessage    (JNIEnv* e, jobject)       { return e->NewStringUTF("LICENSE ACTIVE"); }

static const JNINativeMethod kNativeMethods[] = {
    { "requireLicense", "()Z",                    (void*)stub_requireLicense  },
    { "checkIntegrity", "(Ljava/lang/String;)Z",  (void*)stub_checkIntegrity  },
    { "verifyResponse", "(Ljava/lang/String;[J)I",(void*)stub_verifyResponse  },
    { "unlockFeatures", "([B)Z",                  (void*)stub_unlockFeatures  },
    { "lockAll",        "()V",                    (void*)stub_lockAll         },
    { "takeNote",       "()Ljava/lang/String;",   (void*)stub_takeNote        },
    { "lastMessage",    "()Ljava/lang/String;",   (void*)stub_lastMessage     },
};

static bool override_natives(JNIEnv* env) {
    jclass cls = env->FindClass("com/manifest/ontop/Native");
    if (!cls) { env->ExceptionClear(); LOGE("FindClass failed"); return false; }
    int rc = env->RegisterNatives(cls, kNativeMethods,
                                  (int)(sizeof(kNativeMethods)/sizeof(kNativeMethods[0])));
    if (rc != 0) { env->ExceptionClear(); LOGE("RegisterNatives failed rc=%d", rc); return false; }
    LOGI("RegisterNatives override applied (%zu methods)", sizeof(kNativeMethods)/sizeof(kNativeMethods[0]));
    return true;
}

// ---------------------------------------------------------------------------
// JNI_OnLoad — entry point
//
// Load order: System.loadLibrary("modcore") first, then loadLibrary("patch").
// libmodcore's JNI_OnLoad registers the Native class; we patch it right after.
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("GetEnv failed");
        return JNI_ERR;
    }

    LOGI("libpatch JNI_OnLoad");

    // Step 1 — binary patch (kills integrity check before any Java call fires it)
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
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT void JNICALL
Java_com_manifest_ontop_Native_applyDeepPatch(JNIEnv*, jclass) {
    if (!g_modcore_base)
        g_modcore_base = find_module_base("libmodcore.so");
    if (!g_modcore_base) { LOGE("applyDeepPatch: libmodcore not found"); return; }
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
    memcpy(t,    &ldr,         4);
    memcpy(t+4,  &br,          4);
    memcpy(t+8,  &replacement, 8);
    patch_bytes(target, t, 16);
    LOGI("inline_hook %#lx -> %#lx", target, replacement);
}
