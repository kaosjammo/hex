// Metadata only. Never dereference the FIP or FDP values supplied to the FPU.
// Compare narrow and wide FX images before and after FNSTENV masks exceptions.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#endif

typedef struct { _Alignas(16) unsigned char data[512]; } Image;
static Image original, input, wide, narrow, legacy, masked;
static volatile unsigned kind, hits;

static void put(unsigned off, uint64_t bits, unsigned size) {
    memcpy(input.data + off, &bits, size);
}

static void prepare(unsigned n) {
    // Sweep both signs of bit 47 with independent high bits. The last
    // 256 cases per layout vary TOP, flags, precision and summary bits.
    int sweep = n >= 256;
    unsigned index = sweep ? n-256 : n;
    unsigned high = sweep ? index & 65535 : (index * 271 + 17) & 65535;
    unsigned signs = sweep ? index >> 16 : n & 3;
    uint64_t ip = ((uint64_t)high << 48) | ((uint64_t)(signs & 1) << 47)
                  | UINT64_C(0x7fff89abcdef);
    uint64_t dp = ((uint64_t)(high ^ 0xffff) << 48) | ((uint64_t)(signs >> 1) << 47)
                  | UINT64_C(0x12345678);
    unsigned cw = 0xe0bf | ((index & 3) << 8) | ((index & 12) << 8);
    if (sweep || (n & 4)) cw &= ~1u;
    unsigned sw = 1 | ((index & 7) << 11) | (index & 8 ? 0x8080 : 0)
                  | (index & 16 ? 0x4700 : 0) | (index & 32 ? 0x40 : 0);
    unsigned op = 0xf800 | (index & 0x7ff);
    memset(&input, 0, sizeof input);
    if (kind < 2 || kind >= 6) {
        put(0, cw, 2); put(2, sw, 2); put(6, op, 2);
        put(8, ip, 8); put(16, dp, 8); put(24, 0x1f80, 4);
    } else {
        unsigned s = kind & 1 ? 4 : 2;
        put(0, cw, 2); put(s, sw, 2); put(2*s, 0xffff, 2);
        put(3*s, ip, s); put(4*s, ip >> 32, 2);
        put(5*s, dp, s); put(6*s, dp >> 32, 2);
        if (s == 4) put(18, op, 2);
    }
}

#ifdef _WIN32
typedef LONG (WINAPI *Continue)(CONTEXT *, BOOLEAN);
static Continue resume;
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    CONTEXT *c = p->ContextRecord;
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        *(const uint16_t *)(uintptr_t)c->Rip != 0x008b || ++hits != 1)
        return EXCEPTION_CONTINUE_SEARCH;
    c->Rip += 2;
    memcpy(&c->FltSave, input.data, 24);
    if (kind == 6) return EXCEPTION_CONTINUE_EXECUTION;
    CONTEXT copy = *c;
    copy.ContextFlags &= ~(CONTEXT_XSTATE & ~CONTEXT_AMD64);
    memset(&c->FltSave, 0, 24);
    if (kind == 7) RtlRestoreContext(&copy, NULL);
    else resume(&copy, FALSE);
    ExitProcess(44);
}
#else
static void handler(int sig, siginfo_t *info, void *arg) {
    (void)info;
    ucontext_t *c = arg;
    uintptr_t ip = c->uc_mcontext.gregs[REG_RIP];
    if (sig != SIGSEGV || *(const uint16_t *)ip != 0x008b || ++hits != 1) _exit(45);
    c->uc_mcontext.gregs[REG_RIP] += 2;
    memcpy(c->uc_mcontext.fpregs, input.data, 24);
}
#endif

static void probe(unsigned n) {
    prepare(n);
    hits = 0;
#define RUN(load) __asm__ volatile( \
    "fxsave64 %[orig]; fninit; " load "; fxsave64 %[wide]; fxsave %[narrow]; " \
    "fnstenv %[legacy]; fxsave64 %[masked]; fninit; fxrstor64 %[orig]" \
    : [orig] "=m"(original), [wide] "=m"(wide), [narrow] "=m"(narrow), \
      [legacy] "=m"(legacy), [masked] "=m"(masked) \
    : [in] "m"(input) : "memory", "cc", "rax")
    switch (kind) {
    case 0: RUN("fxrstor %[in]"); break;
    case 1: RUN("fxrstor64 %[in]"); break;
    case 2: RUN("data16 fldenv %[in]"); break;
    case 3: RUN("fldenv %[in]"); break;
    case 4: RUN("data16 frstor %[in]"); break;
    case 5: RUN("frstor %[in]"); break;
    default: RUN("xor %%eax,%%eax; .byte 0x8b,0x00"); break;
    }
#undef RUN
    char hex[201];
    const char *digits = "0123456789abcdef";
    for (unsigned j = 0; j < 100; ++j) {
        unsigned char v = j < 24 ? wide.data[j] : j < 48 ? narrow.data[j-24]
                          : j < 76 ? legacy.data[j-48] : masked.data[j-76];
        hex[2*j] = digits[v >> 4];
        hex[2*j+1] = digits[v & 15];
    }
    hex[200] = 0;
    printf("POINTERS %u %u %u %s\n", kind, n, hits, hex);
}

int main(void) {
#ifdef _WIN32
    resume = (Continue)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtContinue");
    if (!resume || !AddVectoredExceptionHandler(1, handler)) return 46;
#else
    struct sigaction sa = {.sa_flags = SA_SIGINFO, .sa_sigaction = handler};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL)) return 46;
#endif
    for (kind = 0; kind < 9; ++kind) {
        unsigned count = 256 + (kind == 1 ? 4*65536 : 0);
        for (unsigned n = 0; n < count; ++n) probe(n);
    }
    return ferror(stdout);
}
