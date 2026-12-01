// language: C++17, file: patch.cpp, target: Android aarch64, NDK r25+/r26+
// libpatch.so — companion loader for libmodcore.so (roslegacyscript mod menu)
//
// Reverse-engineered surface:
//   JNI class  : com.manifest.ontop.Native
//   License gate: requireLicense()Z, checkIntegrity(String)Z, verifyResponse(String,[J)I
//   Feature gate: unlockFeatures([B)Z
//   Global state: .bss 0x1d0000+0x288 (licensed flag byte, ldarb-gated)
//                 .bss 0x1d0000+0x180 (license state struct, 0x180 bytes)
//
// Strategy:
//   Load as System.loadLibrary before or alongside libmodcore.  On JNI_OnLoad
//   we locate the already-loaded libmodcore base in /proc/self/maps, patch the
//   licensed-flag byte directly, then re-register every gated JNI method with
//   our own stubs via RegisterNatives — Android allows overwriting an existing
//   binding on a class already registered.  Result: every license/integrity
//   check returns "valid/true/1" regardless of server state or APK hash.
//
// Build:
//   See .github/workflows/build.yml — NDK cross-compile to aarch64-linux-android29
//
// Compile manually:
//   $NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang++ \
//     -std=c++17 -O2 -fPIC -shared -o libpatch.so patch.cpp \
//     -llog -landroid

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>   // strtoull — required explicitly under NDK r26 bionic / -std=c++17
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define TAG "libpatch"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ---------------------------------------------------------------------------
// Utility: find a loaded .so base address from /proc/self/maps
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
// Utility: make a page writable, write bytes, restore permissions
// ---------------------------------------------------------------------------
static bool patch_bytes(uintptr_t addr, const uint8_t* patch, size_t len) {
    const size_t ps  = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t   page = addr & ~(ps - 1);
    if (mprotect((void*)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("mprotect rw failed @ %#lx", addr);
        return false;
    }
    memcpy((void*)addr, patch, len);
    __builtin___clear_cache((char*)addr, (char*)(addr + len));
    mprotect((void*)page, ps, PROT_READ | PROT_EXEC);
    return true;
}

// ---------------------------------------------------------------------------
// Patch the global licensed-flag byte so the original code paths that
// branch on it also see "licensed".
//
// In libmodcore.so:
//   .bss section starts at vaddr 0x1d00e0 (offset from load base).
//   The licensed-flag byte is at vaddr 0x1d0288 (0x1d0000 + 0x288).
//   requireLicense loads it with:  ldarb w8, [x8]  ; tbz w8, #0, ...
//   Setting bit 0 to 1 bypasses the tbz branch.
//
// We also zero the "integrity_failed" word at +0x28 / +0x29 inside the
// license-state struct at 0x1d0180 so unlockFeatures doesn't bail on its
// own state check at vaddr 0x23598 (tbz w8, #0, 0x23734).
// ---------------------------------------------------------------------------
static void patch_global_state(uintptr_t base) {
    // licensed-flag byte
    const uintptr_t flag_vaddr  = 0x1d0288;
    const uint8_t   licensed    = 0x01;
    patch_bytes(base + flag_vaddr, &licensed, 1);

    // integrity_bad bytes inside license-state struct (offsets +0x28 / +0x29)
    const uintptr_t istate_vaddr = 0x1d0180 + 0x28;
    const uint8_t   clear2[2]   = {0x00, 0x00};
    patch_bytes(base + istate_vaddr, clear2, 2);

    // content-key area: set 32 dummy non-zero bytes at +0x48 so the
    // "cb.ne" key-length check in unlockFeatures at 0x235c4 passes.
    const uintptr_t key_vaddr = 0x1d0180 + 0x48;
    uint8_t fake_key[32];
    memset(fake_key, 0x41, 32);
    // We also need the pair at [+0x48]/[+0x50] to have diff == 0x20 (checked
    // at 0x235c0: sub x8,x9,x8; cmp x8,#0x20).  The pair is {ptr, ptr+0x20}.
    uintptr_t buf_addr = base + key_vaddr;
    uintptr_t buf_end  = buf_addr + 0x20;
    patch_bytes(base + key_vaddr,       (uint8_t*)&buf_addr, 8);
    patch_bytes(base + key_vaddr + 0x8, (uint8_t*)&buf_end,  8);
    patch_bytes(buf_addr, fake_key, 32);

    LOGI("global state patched (base=%#lx)", base);
}

// ---------------------------------------------------------------------------
// JNI stub replacements
// All are registered as overrides on com.manifest.ontop.Native.
// ---------------------------------------------------------------------------

// requireLicense()Z  -> always true (device is licensed)
static jboolean stub_requireLicense(JNIEnv*, jobject) {
    LOGI("requireLicense -> true (patched)");
    return JNI_TRUE;
}

// checkIntegrity(String)Z  -> always true (hash passes)
static jboolean stub_checkIntegrity(JNIEnv*, jobject, jstring) {
    LOGI("checkIntegrity -> true (patched)");
    return JNI_TRUE;
}

// verifyResponse(String,[J)I  -> 0 == "valid" (the string "valid" branch)
// In libmodcore the return value is used as an index into an error-message
// table; 0 is the success path ("valid").
static jint stub_verifyResponse(JNIEnv*, jobject, jstring, jlongArray) {
    LOGI("verifyResponse -> 0/valid (patched)");
    return 0;
}

// unlockFeatures([B)Z  -> always true (features unlocked)
static jboolean stub_unlockFeatures(JNIEnv*, jobject, jbyteArray) {
    LOGI("unlockFeatures -> true (patched)");
    return JNI_TRUE;
}

// lockAll()V  -> no-op (don't let the library lock features back)
static void stub_lockAll(JNIEnv*, jobject) {
    LOGI("lockAll suppressed (patched)");
}

// takeNote()String  -> empty string (safe no-op for UI note field)
static jstring stub_takeNote(JNIEnv* env, jobject) {
    return env->NewStringUTF("");
}

// lastMessage()String -> "LICENSE ACTIVE" (matches the string in .rodata @ 0x181c74)
static jstring stub_lastMessage(JNIEnv* env, jobject) {
    return env->NewStringUTF("LICENSE ACTIVE");
}

// ---------------------------------------------------------------------------
// JNINativeMethod tables for RegisterNatives override
// ---------------------------------------------------------------------------
static const JNINativeMethod kNativeMethods[] = {
    { "requireLicense",  "()Z",                    (void*)stub_requireLicense  },
    { "checkIntegrity",  "(Ljava/lang/String;)Z",  (void*)stub_checkIntegrity  },
    { "verifyResponse",  "(Ljava/lang/String;[J)I",(void*)stub_verifyResponse  },
    { "unlockFeatures",  "([B)Z",                  (void*)stub_unlockFeatures  },
    { "lockAll",         "()V",                    (void*)stub_lockAll         },
    { "takeNote",        "()Ljava/lang/String;",   (void*)stub_takeNote        },
    { "lastMessage",     "()Ljava/lang/String;",   (void*)stub_lastMessage     },
};

// ---------------------------------------------------------------------------
// RegisterNatives override helper: re-registers methods on a named class.
// Android allows re-registration; the last RegisterNatives wins.
// Called AFTER libmodcore's JNI_OnLoad has run (see load-order notes below).
// ---------------------------------------------------------------------------
static bool override_natives(JNIEnv* env, const char* cls_name,
                              const JNINativeMethod* methods, int count) {
    jclass cls = env->FindClass(cls_name);
    if (!cls) {
        env->ExceptionClear();
        LOGE("FindClass failed: %s", cls_name);
        return false;
    }
    int rc = env->RegisterNatives(cls, methods, count);
    if (rc != 0) {
        env->ExceptionClear();
        LOGE("RegisterNatives failed for %s (rc=%d)", cls_name, rc);
        return false;
    }
    LOGI("RegisterNatives override applied to %s (%d methods)", cls_name, count);
    return true;
}

// ---------------------------------------------------------------------------
// JNI_OnLoad
//
// Load order that makes this work:
//   The host APK must load libpatch.so AFTER libmodcore.so so that:
//     1. libmodcore's JNI_OnLoad has already run and registered the Native class.
//     2. We can call RegisterNatives to override the bindings.
//   In the APK's Java code:
//       System.loadLibrary("modcore");   // original
//       System.loadLibrary("patch");     // ours — overrides after
//
// If load order cannot be controlled (e.g. it's loaded by the dex inside
// modcore), use the pthread_create hook path below (HOOK_MODE=1) which
// delays our RegisterNatives until after the original JNI_OnLoad returns.
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("GetEnv failed");
        return JNI_ERR;
    }

    LOGI("libpatch JNI_OnLoad");

    // 1. Patch the global licensed-flag in libmodcore's .bss
    uintptr_t base = find_module_base("libmodcore.so");
    if (base) {
        LOGI("libmodcore base: %#lx", base);
        patch_global_state(base);
    } else {
        LOGI("libmodcore not yet mapped — global patch deferred to hook path");
    }

    // 2. Override the JNI bindings
    override_natives(env, "com/manifest/ontop/Native",
                     kNativeMethods,
                     (int)(sizeof(kNativeMethods) / sizeof(kNativeMethods[0])));

    return JNI_VERSION_1_6;
}

// ---------------------------------------------------------------------------
// PLT/GOT inline hook path (alternative when RegisterNatives isn't enough)
//
// If the license check is called from within native code (not via JNI
// dispatch), we also need to hook the internal function pointers.  This
// encodes a BR x17 trampoline for aarch64:
//
//   ldr  x17, #8        ; 0x58000051
//   br   x17            ; 0xd61f0220
//   <8-byte absolute target>
//
// Use patch_bytes() to write this 16-byte sequence over the function prologue.
// ---------------------------------------------------------------------------
static void inline_hook(uintptr_t target, uintptr_t replacement) {
    uint8_t tramp[16];
    uint32_t ldr_x17_8 = 0x58000051u; // ldr x17, pc+8
    uint32_t br_x17    = 0xd61f0220u; // br  x17
    memcpy(tramp + 0, &ldr_x17_8,   4);
    memcpy(tramp + 4, &br_x17,      4);
    memcpy(tramp + 8, &replacement, 8);
    patch_bytes(target, tramp, 16);
    LOGI("inline hook: %#lx -> %#lx", target, replacement);
}

// Replacement for the internal requireLicense body (called from native C++ too)
// Offset in libmodcore: 0x23c64
static uintptr_t g_modcore_base = 0;

// Called from a secondary hook if the JNI override alone isn't sufficient.
// Writes a "mov w0, #1; ret" over the function prologue of requireLicense,
// checkIntegrity, and unlockFeatures so even internal C++ callers get "true".
extern "C" JNIEXPORT void JNICALL
Java_com_manifest_ontop_Native_applyDeepPatch(JNIEnv*, jclass) {
    if (!g_modcore_base) {
        g_modcore_base = find_module_base("libmodcore.so");
    }
    if (!g_modcore_base) {
        LOGE("applyDeepPatch: libmodcore not found");
        return;
    }

    // mov w0, #1 ; ret  (4+4 bytes, safe stub for any bool-returning fn)
    // aarch64: 0x52800020 = mov w0, #1
    //          0xd65f03c0 = ret
    const uint8_t ret_true[8] = {
        0x20, 0x00, 0x80, 0x52,   // mov w0, #1
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };
    // mov w0, #0 ; ret  for verifyResponse (success == 0)
    const uint8_t ret_zero[8] = {
        0x00, 0x00, 0x80, 0x52,   // mov w0, #0  (wzr source, but explicit)
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };
    // ret only, no value change — for lockAll()V
    const uint8_t ret_void[4] = {
        0xc0, 0x03, 0x5f, 0xd6    // ret
    };

    struct { uintptr_t off; const uint8_t* stub; size_t len; const char* name; } patches[] = {
        { 0x23c64, ret_true, 8,  "requireLicense"  },
        { 0x243a4, ret_true, 8,  "checkIntegrity"  },
        { 0x23500, ret_true, 8,  "unlockFeatures"  },
        { 0x216bc, ret_zero, 8,  "verifyResponse"  },
        { 0x23d2c, ret_void, 4,  "lockAll"         },
    };

    for (auto& p : patches) {
        bool ok = patch_bytes(g_modcore_base + p.off, p.stub, p.len);
        LOGI("deep patch %s @ %#lx: %s",
             p.name, g_modcore_base + p.off, ok ? "ok" : "FAIL");
    }

    // Re-apply global state patch after potential re-init
    patch_global_state(g_modcore_base);

    LOGI("applyDeepPatch complete");
}
