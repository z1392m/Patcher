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
#include <unistd.h>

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
static void patch_global_state(uintptr_t base) {
    const uint8_t one      = 0x01;
    const uint8_t zero2[2] = { 0x00, 0x00 };

    if (patch_bytes(base + 0x1d0288, &one, 1))
        LOGI("global: licensed flag set");
    else
        LOGE("global: licensed flag FAILED");

    if (patch_bytes(base + 0x1d0180 + 0x28, zero2, 2))
        LOGI("global: integrity_bad cleared");
    else
        LOGE("global: integrity_bad clear FAILED");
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

static const JNINativeMethod kNativeMethods[] = {
    { "requireLicense", "()Z",                     (void*)stub_requireLicense },
    { "checkIntegrity", "(Ljava/lang/String;)Z",   (void*)stub_checkIntegrity },
    { "verifyResponse", "(Ljava/lang/String;[J)I",  (void*)stub_verifyResponse },
    { "unlockFeatures", "([B)Z",                   (void*)stub_unlockFeatures },
    { "lockAll",        "()V",                     (void*)stub_lockAll        },
    { "takeNote",       "()Ljava/lang/String;",    (void*)stub_takeNote       },
    { "lastMessage",    "()Ljava/lang/String;",    (void*)stub_lastMessage    },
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

    LOGI("libpatch JNI_OnLoad v7");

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
