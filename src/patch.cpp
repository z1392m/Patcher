// patch.cpp - KernelX01 UI Patcher
// Preload before libdodik.so via lib injection or LD_PRELOAD

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <pthread.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <ctype.h>
#include <string>
#include <vector>

#define TAG "KernelX01Patch"
#define LOG(...) __android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__)

// --- Dobby hook (if available) ---
extern "C" {
    int DobbyHook(void* addr, void* hook, void** orig);
    int DobbyCodePatch(void* addr, uint8_t* patch, size_t size);
}

// Target library name
static const char* TARGET_LIB = "libdodik.so";

// Key to auto-inject
static const char* INJECT_KEY = "@kernelx01mods";

// Global: pointer to ImGui key input buffer (found at runtime)
static char* g_key_buf = nullptr;
static size_t g_key_buf_sz = 0;
static bool g_trigger_login = false;

// String replacement table
struct StrPatch {
    const char* from;
    const char* to;
};

static StrPatch g_patches[] = {
    { "BOSSMODGames ? KEY LOGIN",        "SECURE ACCESS"              },
    { "Enter your key from BOSSMODGames","Secure Login Access"         },
    { "BOSSMODGames",                    "@kernelx01mods"             },
    { "FREE KEY",                        "LOAD KEY"                   },
    { "Free Shared - Do Not Sell",       ""                           },  // hide
    { "Owner: @TheBOSSMOD",             ""                           },  // hide
    { nullptr, nullptr }
};

// ImGui button hook
typedef bool (*ImGui_Button_t)(const char* label, float w, float h);
static ImGui_Button_t orig_ImGui_Button = nullptr;

// ImGui Text hook  
typedef void (*ImGui_Text_t)(const char* fmt, ...);
static ImGui_Text_t orig_ImGui_Text = nullptr;

// ImGui TextColored hook
typedef void (*ImGui_TextColored_t)(float r, float g, float b, float a, const char* fmt, ...);
static ImGui_TextColored_t orig_ImGui_TextColored = nullptr;

// --- Memory utilities ---
static bool make_writable(void* addr, size_t size) {
    uintptr_t page = (uintptr_t)addr & ~(getpagesize() - 1);
    return mprotect((void*)page, size + ((uintptr_t)addr - page), PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
}

static void patch_string_in_mem(uint8_t* base, size_t len, const char* from, const char* to) {
    size_t from_len = strlen(from);
    size_t to_len = strlen(to);
    if (to_len > from_len) {
        LOG("patch_string_in_mem: to is longer than from, skipping %s", from);
        return;
    }
    for (size_t i = 0; i + from_len <= len; i++) {
        if (memcmp(base + i, from, from_len) == 0) {
            if (make_writable(base + i, from_len)) {
                memset(base + i, 0, from_len);
                memcpy(base + i, to, to_len);
                LOG("Patched '%s' -> '%s' at offset 0x%zx", from, to, i);
            }
        }
    }
}

// --- Get module base and size ---
static bool get_module_info(const char* name, uintptr_t* base, size_t* size) {
    char line[512];
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, name)) continue;
        if (!strstr(line, "r-xp") && !strstr(line, "r--p")) continue;
        uintptr_t start, end;
        if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
            if (*base == 0 || start < *base) *base = start;
            if (end > *base + *size) *size = end - *base;
        }
    }
    fclose(f);
    return *base != 0;
}

// --- Pattern scanner ---
static uintptr_t find_pattern(uintptr_t base, size_t size, const uint8_t* pattern, const char* mask) {
    size_t plen = strlen(mask);
    for (size_t i = 0; i + plen <= size; i++) {
        bool match = true;
        for (size_t j = 0; j < plen; j++) {
            if (mask[j] == 'x' && ((uint8_t*)(base + i))[j] != pattern[j]) {
                match = false;
                break;
            }
        }
        if (match) return base + i;
    }
    return 0;
}

// --- ImGui::Button hook ---
// Signature: bool Button(const char* label, const ImVec2& size = ImVec2(0,0))
// ARM64 ABI: x0=label, x1=w(float pair packed), x2=h

static bool hook_ImGui_Button(const char* label, float w, float h) {
    // Hide the Telegram button entirely
    if (label && (strstr(label, "TELEGRAM") || strstr(label, "@TheBOSSMOD") || strstr(label, "CLICK TO OPEN"))) {
        return false; // Don't render, don't click
    }
    
    // LOAD KEY button — auto-inject key and trigger login
    if (label && strstr(label, "LOAD KEY")) {
        bool pressed = orig_ImGui_Button(label, w, h);
        if (pressed) {
            if (g_key_buf && g_key_buf_sz > 0) {
                strncpy(g_key_buf, INJECT_KEY, g_key_buf_sz - 1);
                g_key_buf[g_key_buf_sz - 1] = '\0';
                g_trigger_login = true;
                LOG("LOAD KEY pressed: injected key '%s'", INJECT_KEY);
            }
        }
        return pressed;
    }
    
    return orig_ImGui_Button(label, w, h);
}

// --- ImGui::Text hook ---
static void hook_ImGui_Text(const char* fmt, ...) {
    if (!fmt) return;
    // Skip Cambodian/unwanted lines - detect by content
    // Cambodian Unicode ranges: 0x1780–0x17FF, encoded as UTF-8
    // Also skip the owner/free-shared lines
    if (strstr(fmt, "Free Shared") || 
        strstr(fmt, "@TheBOSSMOD") ||
        strstr(fmt, "Do Not Sell") ||
        (uint8_t)fmt[0] > 0xE0) {  // UTF-8 3-byte leading byte (Cambodian)
        return; // Skip rendering
    }
    
    // Replace BOSSMODGames with @kernelx01mods in format string
    if (strstr(fmt, "BOSSMODGames")) {
        std::string s(fmt);
        size_t pos;
        while ((pos = s.find("BOSSMODGames")) != std::string::npos)
            s.replace(pos, 12, "@kernelx01mods");
        orig_ImGui_Text("%s", s.c_str());
        return;
    }
    
    orig_ImGui_Text("%s", fmt);
}

// --- ImGui::TextColored hook ---
// Skip colored text lines we want to remove
static void hook_ImGui_TextColored(float r, float g, float b, float a, const char* fmt, ...) {
    if (!fmt) return;
    if (strstr(fmt, "Free Shared") || 
        strstr(fmt, "@TheBOSSMOD") ||
        strstr(fmt, "Do Not Sell") ||
        strstr(fmt, "Owner:") ||
        (uint8_t)fmt[0] > 0xE0) {
        return;
    }
    if (strstr(fmt, "BOSSMODGames")) {
        std::string s(fmt);
        size_t pos;
        while ((pos = s.find("BOSSMODGames")) != std::string::npos)
            s.replace(pos, 12, "@kernelx01mods");
        orig_ImGui_TextColored(r, g, b, a, "%s", s.c_str());
        return;
    }
    orig_ImGui_TextColored(r, g, b, a, "%s", fmt);
}

// --- Apply all patches after libdodik loads ---
static void apply_patches(void* lib_handle) {
    uintptr_t base = 0;
    size_t sz = 0;
    if (!get_module_info(TARGET_LIB, &base, &sz)) {
        LOG("Failed to find %s in /proc/self/maps", TARGET_LIB);
        return;
    }
    LOG("libdodik.so: base=0x%lx size=0x%zx", base, sz);

    // 1. Patch all static strings in .rodata
    for (int i = 0; g_patches[i].from; i++) {
        patch_string_in_mem((uint8_t*)base, sz, g_patches[i].from, g_patches[i].to);
    }

    // 2. Find and hook ImGui::Button
    // Pattern: look up "Button" export or scan for it
    // Since ImGui is statically linked, we need to find it by pattern or symbol
    // Try dlsym first (if debug symbols exist)
    void* btn_sym = dlsym(lib_handle, "_ZN5ImGui6ButtonEPKcRKN2Im4Vec2E");
    if (!btn_sym) {
        // ARM64 pattern for ImGui::Button prologue
        // stp x29, x30, [sp, #-0x20]!  -> E7 7B BE A9 or similar
        // We'll scan for the string "BOSSMODGames" references and walk back
        // This is game-specific — give the architecture note
        LOG("ImGui::Button symbol not found by name, pattern scan needed");
    } else {
        LOG("ImGui::Button at %p", btn_sym);
        DobbyHook(btn_sym, (void*)hook_ImGui_Button, (void**)&orig_ImGui_Button);
    }

    // 3. Find and hook ImGui::Text
    void* text_sym = dlsym(lib_handle, "_ZN5ImGui4TextEPKcz");
    if (text_sym) {
        LOG("ImGui::Text at %p", text_sym);
        DobbyHook(text_sym, (void*)hook_ImGui_Text, (void**)&orig_ImGui_Text);
    }

    // 4. Find and hook ImGui::TextColored
    void* tc_sym = dlsym(lib_handle, "_ZN5ImGui11TextColoredENS_6ImVec4EPKcz");
    if (tc_sym) {
        LOG("ImGui::TextColored at %p", tc_sym);
        DobbyHook(tc_sym, (void*)hook_ImGui_TextColored, (void**)&orig_ImGui_TextColored);
    }

    // 5. Find InputText buffer — scan for the key input label "BOSSMODGames\0" 
    // then trace back to find the buffer pointer via xref
    // This is the most complex part — give offset-based approach
    
    LOG("Patches applied successfully");
}

// --- dlopen hook to intercept libdodik loading ---
typedef void* (*dlopen_t)(const char*, int);
static dlopen_t orig_dlopen = nullptr;

static void* hook_dlopen(const char* path, int flags) {
    void* ret = orig_dlopen(path, flags);
    if (ret && path && strstr(path, TARGET_LIB)) {
        LOG("libdodik.so loaded at %p, applying patches", ret);
        apply_patches(ret);
    }
    return ret;
}

// --- Constructor: runs before JNI_OnLoad ---
__attribute__((constructor))
static void patch_init() {
    LOG("KernelX01 patch library loaded");
    
    // Hook dlopen to catch libdodik loading
    void* libc = dlopen("libc.so", RTLD_NOW);
    if (libc) {
        void* dlopen_sym = dlsym(libc, "android_dlopen_ext");
        if (!dlopen_sym) dlopen_sym = dlsym(RTLD_DEFAULT, "dlopen");
        if (dlopen_sym) {
            DobbyHook(dlopen_sym, (void*)hook_dlopen, (void**)&orig_dlopen);
            LOG("dlopen hooked at %p", dlopen_sym);
        }
    }
    
    // Also try patching immediately if libdodik is already loaded
    void* already = dlopen(TARGET_LIB, RTLD_NOLOAD | RTLD_NOW);
    if (already) {
        LOG("libdodik.so already loaded, patching immediately");
        apply_patches(already);
    }
}
