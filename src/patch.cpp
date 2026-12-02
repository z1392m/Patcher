// libpatcher.so — libmodcore.so runtime crack + logger
// Target: com.netease.tos (Rules of Survival) + libmodcore.so (Manifest mod)
// Arch: ARM64, Android, NDK
// 
// What this does:
//   1. __attribute__((constructor)) runs at dlopen time
//   2. Finds libmodcore.so base from /proc/self/maps
//   3. Sets license struct fields → requireLicense() passes
//   4. Patches requireLicense + verifyResponse in memory
//   5. Hooks verifyResponse via inline hook to also set state each call
//   6. Logs all addresses + memory state to /storage/emulated/0/cracklogs/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>
#include <dirent.h>

// ─── Offsets from libmodcore.so base ─────────────────────────────
// All verified from static analysis of build SHA1=8abf03a6a87271e3cb2eeb61ec9131879d52a178

#define OFF_verifyResponse   0x1ab4c   // JNI native fn
#define OFF_requireLicense   0x1c29c   // JNI native fn
#define OFF_featureAllowed   0x1c350   // JNI native fn
#define OFF_keyShapeOk       0x1de70   // JNI native fn
#define OFF_dex_integrity    0x1aff8   // CBZ that skips on mismatch
#define OFF_cert_cmp_branch  0x1cef8   // B.NE to cert fail path

// BSS globals
#define OFF_license_struct   0x2ee120  // 0x60+ byte license state struct
#define OFF_license_active   0x2ee238  // u8 active flag (separate from struct)

// License struct field byte offsets (from struct base):
#define LIC_suspended        0x28      // u8: must be 0
#define LIC_tier_valid       0x29      // u8: must be != 0
#define LIC_active           0x38      // u8: must be != 0
#define LIC_tier_level       0x30      // i64: B.GE check (set >= 1)
#define LIC_expiry           0x70      // i64: must be > current time

// ─── Logging ─────────────────────────────────────────────────────
static FILE *g_log = NULL;
static pthread_mutex_t g_logmtx = PTHREAD_MUTEX_INITIALIZER;

static void log_init() {
    system("mkdir -p /storage/emulated/0/cracklogs");
    char path[128];
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    snprintf(path, sizeof(path),
        "/storage/emulated/0/cracklogs/patcher_%04d%02d%02d_%02d%02d%02d.log",
        tm->tm_year+1900, tm->tm_mon+1, tm->tm_mday,
        tm->tm_hour, tm->tm_min, tm->tm_sec);
    g_log = fopen(path, "w");
    if (!g_log) {
        // Fallback: try /data/local/tmp
        g_log = fopen("/data/local/tmp/patcher.log", "w");
    }
}

static void logf(const char *fmt, ...) {
    pthread_mutex_lock(&g_logmtx);
    char buf[512]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    if (g_log) { fputs(buf, g_log); fputs("\n", g_log); fflush(g_log); }
    // Also print to logcat via stderr
    fprintf(stderr, "[PATCHER] %s\n", buf);
    pthread_mutex_unlock(&g_logmtx);
}

// ─── Memory utils ────────────────────────────────────────────────
static bool make_rwx(void *addr, size_t len) {
    uintptr_t page = (uintptr_t)addr & ~0xFFF;
    int r = mprotect((void*)page, len + ((uintptr_t)addr - page), PROT_READ|PROT_WRITE|PROT_EXEC);
    if (r != 0) logf("mprotect failed at %p: errno=%d", addr, errno);
    return r == 0;
}

static bool make_rx(void *addr, size_t len) {
    uintptr_t page = (uintptr_t)addr & ~0xFFF;
    mprotect((void*)page, len + ((uintptr_t)addr - page), PROT_READ|PROT_EXEC);
    return true;
}

// Write ARM64 instruction(s) to addr (must be RWX first)
static void write32(void *addr, uint32_t v) {
    __sync_synchronize();
    *(volatile uint32_t*)addr = v;
    __sync_synchronize();
    // Flush icache
    __builtin___clear_cache((char*)addr, (char*)addr + 4);
}

// Patch: MOV w0, #1 / RET
static void patch_always_true(uintptr_t addr) {
    if (!make_rwx((void*)addr, 8)) return;
    write32((void*)addr,     0x52800020);  // MOV w0, #1
    write32((void*)(addr+4), 0xD65F03C0);  // RET
    make_rx((void*)addr, 8);
    logf("  patched 0x%zx → MOV w0,#1 / RET", addr);
}

// Patch: NOP a single instruction
static void patch_nop(uintptr_t addr) {
    if (!make_rwx((void*)addr, 4)) return;
    write32((void*)addr, 0xD503201F);  // NOP
    make_rx((void*)addr, 4);
    logf("  patched 0x%zx → NOP", addr);
}

// Patch: unconditional B to offset +N instructions
static void patch_b(uintptr_t addr, int insn_offset) {
    if (!make_rwx((void*)addr, 4)) return;
    uint32_t b = 0x14000000 | (insn_offset & 0x3FFFFFF);
    write32((void*)addr, b);
    make_rx((void*)addr, 4);
    logf("  patched 0x%zx → B +%d insns", addr, insn_offset);
}

// ─── Find libmodcore.so base ──────────────────────────────────────
static uintptr_t find_modcore_base() {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) { logf("Cannot open /proc/self/maps"); return 0; }
    char line[512]; uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "libmodcore.so") && strstr(line, "r-xp")) {
            base = (uintptr_t)strtoul(line, NULL, 16);
            logf("libmodcore.so r-xp base: 0x%zx  [%s]", base, line);
            break;
        }
    }
    if (!base) {
        // Fallback: also accept r--p or no perms (some maps show it differently)
        rewind(f);
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, "libmodcore.so")) {
                uintptr_t candidate = (uintptr_t)strtoul(line, NULL, 16);
                if (!base || candidate < base) base = candidate;
                logf("libmodcore.so found (any): 0x%zx  [%s]", candidate, line);
            }
        }
    }
    fclose(f);
    return base;
}

// Also try dlopen approach as fallback
static uintptr_t find_modcore_base_dl() {
    void *h = dlopen("libmodcore.so", RTLD_NOLOAD | RTLD_NOW);
    if (!h) return 0;
    // Get any symbol — but it's stripped. Use dlinfo or parse /proc/self/maps.
    dlclose(h);
    return 0;
}

// ─── License state setter ─────────────────────────────────────────
static void set_license_state(uintptr_t base) {
    uint8_t *lic = (uint8_t*)(base + OFF_license_struct);
    logf("license struct @ %p", lic);

    // Log current state before writing
    logf("  PRE  [+0x28]=%02x [+0x29]=%02x [+0x38]=%02x",
         lic[LIC_suspended], lic[LIC_tier_valid], lic[LIC_active]);
    logf("  PRE  [+0x30]=0x%016llx [+0x70]=0x%016llx",
         *(int64_t*)(lic + LIC_tier_level), *(int64_t*)(lic + LIC_expiry));

    // Make the struct writable (it's in .bss — should already be RW)
    make_rwx(lic, 0x100);

    // Set fields
    lic[LIC_suspended]  = 0;        // not suspended
    lic[LIC_tier_valid] = 1;        // valid tier
    lic[LIC_active]     = 1;        // active license

    // tier_level: set to 1 (satisfies B.GE check at 0x19bac)
    *(int64_t*)(lic + LIC_tier_level) = 1;

    // expiry: max int64 — never expires
    *(int64_t*)(lic + LIC_expiry) = 0x7FFFFFFFFFFFFFFFLL;

    // license_active byte (separate flag)
    uint8_t *active_flag = (uint8_t*)(base + OFF_license_active);
    *active_flag = 1;

    logf("  POST [+0x28]=%02x [+0x29]=%02x [+0x38]=%02x",
         lic[LIC_suspended], lic[LIC_tier_valid], lic[LIC_active]);
    logf("  POST [+0x30]=0x%016llx [+0x70]=0x%016llx",
         *(int64_t*)(lic + LIC_tier_level), *(int64_t*)(lic + LIC_expiry));
    logf("  license_active @ %p = %d", active_flag, *active_flag);
}

// ─── Log key native function addresses ───────────────────────────
static void log_addresses(uintptr_t base) {
    logf("=== Native function addresses (runtime) ===");
    logf("  verifyResponse  @ 0x%zx", base + OFF_verifyResponse);
    logf("  requireLicense  @ 0x%zx", base + OFF_requireLicense);
    logf("  featureAllowed  @ 0x%zx", base + OFF_featureAllowed);
    logf("  keyShapeOk      @ 0x%zx", base + OFF_keyShapeOk);
    logf("  dex_integrity   @ 0x%zx", base + OFF_dex_integrity);
    logf("  cert_cmp_branch @ 0x%zx", base + OFF_cert_cmp_branch);
    logf("  license_struct  @ 0x%zx", base + OFF_license_struct);
    logf("  license_active  @ 0x%zx", base + OFF_license_active);

    // Log the first 8 bytes of each patched fn to verify
    for (const char *nm : {"verifyResponse", "requireLicense", "featureAllowed", "keyShapeOk"}) {
        // find offset
        uintptr_t off = 0;
        if (!strcmp(nm, "verifyResponse")) off = OFF_verifyResponse;
        else if (!strcmp(nm, "requireLicense")) off = OFF_requireLicense;
        else if (!strcmp(nm, "featureAllowed")) off = OFF_featureAllowed;
        else if (!strcmp(nm, "keyShapeOk")) off = OFF_keyShapeOk;
        uint8_t *p = (uint8_t*)(base + off);
        logf("  %s bytes: %02x %02x %02x %02x  %02x %02x %02x %02x",
             nm, p[0],p[1],p[2],p[3], p[4],p[5],p[6],p[7]);
    }
}

// ─── Verifyresponse hook: sets state AND returns 1 ────────────────
// We'll write a trampoline for verifyResponse that:
// 1. Sets license state struct
// 2. Returns 1
// This requires a code cave. We overwrite the first 16 bytes of verifyResponse
// with a branch to our cave, which does the struct write and returns 1.
//
// SIMPLER: just write 12 bytes of inline ARM64 that sets state.
// ARM64 inline:
//   ADRP x8, <page of license_struct>
//   ADD  x8, x8, <offset within page>
//   STRB w9, [x8, #0x28]  (clear suspended — but need w9=0)
//   ... etc.
// This gets complex. Better: use the approach below.

// ALTERNATIVE TRAMPOLINE — write shellcode to a RWX region, 
// patch verifyResponse start to BL to it.
//
// The shellcode does:
//   - set all struct fields (using absolute addresses from ADRP pattern)
//   - MOV w0, #1
//   - RET

// Build ADRP instruction for given PC and target page
static uint32_t make_adrp(uintptr_t pc, uintptr_t target_page) {
    intptr_t diff = (intptr_t)(target_page - (pc & ~0xFFF));
    intptr_t pages = diff / 4096;
    uint32_t immhi = (pages >> 2) & 0x7FFFF;
    uint32_t immlo = pages & 3;
    return 0x90000008 | (immlo << 29) | (immhi << 5);  // ADRP x8, target_page
}

static uint32_t make_add_imm(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x91000000 | (imm12 << 10) | (rn << 5) | rd;  // ADD x<rd>, x<rn>, #imm12
}

static uint32_t make_movz(uint32_t rd, uint16_t imm) {
    return 0x52800000 | ((uint32_t)imm << 5) | rd;  // MOV w<rd>, #imm (32-bit)
}

static uint32_t make_movz64(uint32_t rd, uint16_t imm) {
    return 0xD2800000 | ((uint32_t)imm << 5) | rd;  // MOV x<rd>, #imm (64-bit)
}

static uint32_t make_movk(uint32_t rd, uint16_t imm, uint32_t shift_16) {
    return 0x72800000 | (shift_16 << 21) | ((uint32_t)imm << 5) | rd; // MOVK w<rd>
}

static uint32_t make_movk64(uint32_t rd, uint16_t imm, uint32_t shift_16) {
    return 0xF2800000 | (shift_16 << 21) | ((uint32_t)imm << 5) | rd;
}

static uint32_t make_strb(uint32_t rt, uint32_t rn, uint32_t imm12) {
    return 0x39000000 | (imm12 << 10) | (rn << 5) | rt;
}

static uint32_t make_str64(uint32_t rt, uint32_t rn, uint32_t imm12_scaled) {
    return 0xF9000000 | (imm12_scaled << 10) | (rn << 5) | rt;
}

// ─── Inject verifyResponse trampoline ────────────────────────────
static void inject_verify_trampoline(uintptr_t base) {
    // Allocate RWX region for shellcode
    void *cave = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC,
                      MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (cave == MAP_FAILED) {
        logf("mmap cave failed: %d — using simple MOV+RET patch", errno);
        // Fallback: simple patch
        patch_always_true(base + OFF_verifyResponse);
        patch_always_true(base + OFF_requireLicense);
        return;
    }

    logf("shellcode cave @ %p", cave);

    // Write the cave shellcode:
    // The cave sets license struct fields using absolute addresses,
    // then returns 1.
    //
    // Struct base address (absolute, computed at runtime):
    uintptr_t lic_base = base + OFF_license_struct;
    uintptr_t act_addr = base + OFF_license_active;

    uint32_t *c = (uint32_t*)cave;
    uintptr_t cave_pc = (uintptr_t)cave;

    // We'll use x8=struct_ptr, x9=0, x10=1, x11=0x7FFFFFFFFFFFFFFF

    // MOV x8, #lic_base  (absolute addr, up to 64 bits via MOVZ+MOVK)
    // Split lic_base into 4 16-bit chunks
    *c++ = 0xD2800008 | (((lic_base >>  0) & 0xFFFF) << 5); // MOVZ x8, #chunk0
    *c++ = 0xF2A00008 | (((lic_base >> 16) & 0xFFFF) << 5); // MOVK x8, #chunk1, LSL 16
    *c++ = 0xF2C00008 | (((lic_base >> 32) & 0xFFFF) << 5); // MOVK x8, #chunk2, LSL 32
    *c++ = 0xF2E00008 | (((lic_base >> 48) & 0xFFFF) << 5); // MOVK x8, #chunk3, LSL 48

    // w9 = 0 (for clearing suspended)
    *c++ = 0x52800009;  // MOV w9, #0
    // w10 = 1 (for setting active/valid)
    *c++ = 0x5280002A;  // MOV w10, #1

    // STRB w9, [x8, #LIC_suspended]
    *c++ = make_strb(9, 8, LIC_suspended);
    // STRB w10, [x8, #LIC_tier_valid]
    *c++ = make_strb(10, 8, LIC_tier_valid);
    // STRB w10, [x8, #LIC_active]
    *c++ = make_strb(10, 8, LIC_active);

    // STR x10, [x8, #LIC_tier_level/8] (LDR64 offset scaled by 8)
    *c++ = make_str64(10, 8, LIC_tier_level / 8);

    // Set expiry = 0x7FFFFFFFFFFFFFFF
    // MOVZ x11, #0xFFFF; MOVK x11, #0xFFFF, LSL 16; MOVK x11, #0xFFFF, LSL 32; MOVK x11, #0x7FFF, LSL 48
    *c++ = 0xD280000B | (0xFFFF << 5);  // MOVZ x11, #0xFFFF
    *c++ = 0xF2A0000B | (0xFFFF << 5);  // MOVK x11, #0xFFFF, LSL16
    *c++ = 0xF2C0000B | (0xFFFF << 5);  // MOVK x11, #0xFFFF, LSL32
    *c++ = 0xF2E0000B | (0x7FFF << 5);  // MOVK x11, #0x7FFF, LSL48
    // STR x11, [x8, #LIC_expiry/8]
    *c++ = make_str64(11, 8, LIC_expiry / 8);

    // Set license_active byte
    // MOV x8, #act_addr
    *c++ = 0xD2800008 | (((act_addr >>  0) & 0xFFFF) << 5);
    *c++ = 0xF2A00008 | (((act_addr >> 16) & 0xFFFF) << 5);
    *c++ = 0xF2C00008 | (((act_addr >> 32) & 0xFFFF) << 5);
    *c++ = 0xF2E00008 | (((act_addr >> 48) & 0xFFFF) << 5);
    // STRB w10, [x8, #0]
    *c++ = make_strb(10, 8, 0);

    // MOV w0, #1
    *c++ = 0x52800020;
    // RET
    *c++ = 0xD65F03C0;

    __builtin___clear_cache((char*)cave, (char*)c);
    logf("cave shellcode written: %zu instructions", (uint32_t*)c - (uint32_t*)cave);

    // Now patch verifyResponse to BL to cave
    // BL encoding: 0x94000000 | imm26
    // imm26 = (cave - fn) / 4
    uintptr_t fn_addr = base + OFF_verifyResponse;
    intptr_t diff = (intptr_t)((uintptr_t)cave - fn_addr) / 4;
    if (diff < -(1<<25) || diff >= (1<<25)) {
        logf("cave too far for BL (%zd pages away) — using simple MOV+RET", diff/256);
        patch_always_true(fn_addr);
    } else {
        uint32_t bl = 0x94000000 | (diff & 0x3FFFFFF);
        if (!make_rwx((void*)fn_addr, 4)) return;
        write32((void*)fn_addr, bl);
        make_rx((void*)fn_addr, 4);
        logf("verifyResponse @ 0x%zx → BL cave @ %p (diff=%zd)", fn_addr, cave, diff);
    }
}

// ─── Periodic state refresh (runs in a background thread) ─────────
// The license struct might be cleared by the app between calls.
// Keep refreshing every 100ms to maintain the cracked state.
static uintptr_t g_base = 0;

static void* refresh_thread(void*) {
    sleep(2); // Wait for init to settle
    int cycle = 0;
    while (1) {
        if (g_base) {
            uint8_t *lic = (uint8_t*)(g_base + OFF_license_struct);
            uint8_t *act = (uint8_t*)(g_base + OFF_license_active);
            // Refresh all fields
            lic[LIC_suspended]  = 0;
            lic[LIC_tier_valid] = 1;
            lic[LIC_active]     = 1;
            *(int64_t*)(lic + LIC_tier_level) = 1;
            *(int64_t*)(lic + LIC_expiry)     = 0x7FFFFFFFFFFFFFFFLL;
            *act = 1;
            if (cycle % 100 == 0)  // Log every 10s
                logf("[refresh] cycle=%d struct=%p active=%d tier_valid=%d",
                     cycle, lic, lic[LIC_active], lic[LIC_tier_valid]);
        }
        cycle++;
        usleep(100000);  // 100ms
    }
    return NULL;
}

// ─── Main init ───────────────────────────────────────────────────
__attribute__((constructor))
static void patcher_init() {
    log_init();
    logf("=== libpatcher.so loaded ===");
    logf("PID=%d, time=%ld", getpid(), time(NULL));

    // Try to find libmodcore.so immediately
    uintptr_t base = find_modcore_base();
    
    if (!base) {
        logf("libmodcore.so not in maps yet — waiting 2s and retrying");
        sleep(2);
        base = find_modcore_base();
    }

    if (!base) {
        logf("FATAL: cannot find libmodcore.so base. Dump of /proc/self/maps:");
        FILE *f = fopen("/proc/self/maps", "r");
        char line[512];
        while (f && fgets(line, sizeof(line), f))
            logf("  %s", line);
        if (f) fclose(f);
        return;
    }

    logf("libmodcore.so base = 0x%zx", base);
    g_base = base;

    // Log all target addresses
    log_addresses(base);

    // 1. Set license state struct immediately
    set_license_state(base);

    // 2. Patch code — apply all patches
    logf("=== Applying code patches ===");

    // verifyResponse: trampoline that sets state + returns 1
    inject_verify_trampoline(base);

    // requireLicense: MOV w0,#1 / RET (struct already set, so this is redundant but safe)
    patch_always_true(base + OFF_requireLicense);

    // featureAllowed: MOV w0,#1 / RET
    patch_always_true(base + OFF_featureAllowed);

    // keyShapeOk: MOV w0,#1 / RET
    patch_always_true(base + OFF_keyShapeOk);

    // DEX integrity: B +4 (skip the CBZ)
    patch_b(base + OFF_dex_integrity, 4);

    // Cert compare: NOP the fail branch
    patch_nop(base + OFF_cert_cmp_branch);

    logf("=== All patches applied ===");

    // 3. Log final state
    uint8_t *lic = (uint8_t*)(base + OFF_license_struct);
    logf("Final license struct state:");
    logf("  suspended  [+0x28]: %d", lic[0x28]);
    logf("  tier_valid [+0x29]: %d", lic[0x29]);
    logf("  active     [+0x38]: %d", lic[0x38]);
    logf("  tier_level [+0x30]: %lld", *(int64_t*)(lic+0x30));
    logf("  expiry     [+0x70]: 0x%016llx", *(uint64_t*)(lic+0x70));
    logf("  global_act [+2ee238-base]: %d", *(uint8_t*)(base + OFF_license_active));

    // 4. Start refresh thread
    pthread_t tid;
    pthread_create(&tid, NULL, refresh_thread, NULL);
    pthread_detach(tid);
    logf("refresh thread started");

    // 5. Log second copy of maps for correlation
    logf("=== /proc/self/maps (libmodcore entries) ===");
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    while (f && fgets(line, sizeof(line), f))
        if (strstr(line, "libmodcore") || strstr(line, "libpatcher"))
            logf("  %s", line);
    if (f) fclose(f);

    logf("=== patcher_init complete ===");
}
