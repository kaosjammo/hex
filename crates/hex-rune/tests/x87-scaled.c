// Counted binary64 scaled additions with live x87 and XMM state. Force a
// fault on the first inaccessible double after at least two full batches.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define fail(n) ExitProcess(n)
#else
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#define fail(n) _exit(n)
#endif

static unsigned char *pages;
static volatile unsigned count, kind, edge;
static volatile uintptr_t load_ip, add_ip, store_ip;
static uint64_t snapshot[2], seed[16];

static void protect(int block) {
#ifdef _WIN32
    DWORD old;
    DWORD mode = !block ? PAGE_READWRITE : kind == 2 ? PAGE_READONLY : PAGE_NOACCESS;
    if (!VirtualProtect(pages + 4096, 4096, mode, &old)) fail(51);
#else
    int mode = !block ? PROT_READ|PROT_WRITE : kind == 2 ? PROT_READ : PROT_NONE;
    if (mprotect(pages + 4096, 4096, mode)) fail(51);
#endif
}

static void repair(const unsigned char *fx, uintptr_t pc, uintptr_t addr,
                   uintptr_t index, unsigned cf, int write) {
    if (++count != 1 || pc != (kind == 0 ? load_ip : kind == 1 ? add_ip : store_ip)) fail(52);
    if (!cf || write != (kind == 2) || addr != (uintptr_t)(pages + 4096) || index != edge) fail(53);
    if (fx[4] != 0x80 || ((fx[3] >> 3) & 7) != 7 || memcmp(seed, fx + 192, sizeof seed)) fail(54);
    memcpy(snapshot, fx + 176, 16);
    protect(0);
    // Retrying an already completed source load or add now gives a different result.
    memset(pages + 4096, 0, 8);
    if (kind) memset(pages + 8 * edge, 0, 8);
}

#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = p->ContextRecord;
    repair((const unsigned char *)&c->FltSave, c->Rip, p->ExceptionRecord->ExceptionInformation[1],
           c->Rax, c->EFlags & 1, (int)p->ExceptionRecord->ExceptionInformation[0]);
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c = ptr;
    if (sig != SIGSEGV) fail(55);
    greg_t *r = c->uc_mcontext.gregs;
    repair((const unsigned char *)c->uc_mcontext.fpregs, r[REG_RIP],
           (uintptr_t)info->si_addr, r[REG_RAX], r[REG_EFL] & 1, (r[REG_ERR] >> 1) & 1);
}
#endif

#define LANE(d) "movsd " #d "(%[x],%%rax,8),%%xmm1; mulsd %%xmm0,%%xmm1; " \
    "addsd " #d "(%[y],%%rax,8),%%xmm1; movsd %%xmm1," #d "(%[y],%%rax,8); "
#define LOOP(step, body) __asm__ volatile( \
    "fninit; fld1; ldmxcsr %[mx]; movq %[scale],%%xmm0; " \
    "movdqu 0(%[s]),%%xmm2; movdqu 16(%[s]),%%xmm3; movdqu 32(%[s]),%%xmm4; movdqu 48(%[s]),%%xmm5; " \
    "movdqu 64(%[s]),%%xmm6; movdqu 80(%[s]),%%xmm7; movdqu 96(%[s]),%%xmm8; movdqu 112(%[s]),%%xmm9; " \
    "leaq 1f(%%rip),%%rax; movq %%rax,%[ip]; leaq 2f(%%rip),%%rax; movq %%rax,%[add]; " \
    "leaq 3f(%%rip),%%rax; movq %%rax,%[st]; movq %[start],%%rax; " \
    "1: movsd (%[x],%%rax,8),%%xmm1; mulsd %%xmm0,%%xmm1; " \
    "2: addsd (%[y],%%rax,8),%%xmm1; 3: movsd %%xmm1,(%[y],%%rax,8); " body \
    "addq $" #step ",%%rax; cmpq $42,%%rax; jne 1b; " \
    "sete %[eq]; stmxcsr %[flags]; fstpl %[top]; fninit; ldmxcsr %[reset]; " \
    "movdqu %%xmm0,0(%[out]); movdqu %%xmm1,16(%[out]); movdqu %%xmm2,32(%[out]); " \
    "movdqu %%xmm3,48(%[out]); movdqu %%xmm4,64(%[out]); movdqu %%xmm5,80(%[out]); " \
    "movdqu %%xmm6,96(%[out]); movdqu %%xmm7,112(%[out]); movdqu %%xmm8,128(%[out]); movdqu %%xmm9,144(%[out])" \
    : "=&a"(idx), [ip] "=m"(load_ip), [add] "=m"(add_ip), [st] "=m"(store_ip), \
      [top] "=m"(top), [flags] "=m"(flags), [eq] "=m"(eq) \
    : [mx] "m"(mx), [reset] "m"(reset), [scale] "m"(scale), [s] "r"(seed), \
      [out] "r"(out), [start] "r"(start), [x] "r"(x), [y] "r"(y) \
    : "cc", "memory", "st", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9")

static void probe(unsigned n) {
    const uint64_t special[] = {0, 1ull<<63, 1, 0x7ff0000000000000, 0x7ff8123456789abc,
        0x7ff0123456789abc, 0x2fffffffffffffff, 0x3000000000000000, 0x4fffffffffffffff,
        0x5000000000000000, 0xb000000000000000, 0xcfffffffffffffff};
    count = 0;
    snapshot[0] = snapshot[1] = 0;
    uint64_t scale = 0xbff0000000000001, out[20], top, idx, start = 0;
    unsigned char *x = pages, *y = pages + 1024, eq;
    unsigned mode = n / 512, variant = n % 512;
    uint32_t mx = 0x1f84 | ((mode & 3) << 13) | ((mode & 4) << 13) | ((mode & 8) << 3);
    uint32_t flags, reset = 0x1f80;
    unsigned form = n % 4;
    if (variant < 24) {
        kind = variant / 8;
        edge = 13 + variant % 8;
        if (kind) y = pages + 4096 - edge * 8;
        else x = pages + 4096 - edge * 8;
        form = 0;
    } else if (variant < 48) {
        x += 256;
        y = x + ((int)variant - 36) * 8;
    } else if (variant < 64) {
        x += variant & 7;
        y += variant / 2 & 7;
    } else if (variant < 100) {
        start = variant - 64;
        form = 0;
    }
    for (unsigned i = 0; i < 42; ++i) {
        uint64_t u = 0x3ff0000000000001 + i * 0x135790abcdefull;
        uint64_t v = i % 2 ? u : u ^ (1ull<<63);
        memcpy(x + i*8, &u, 8);
        memcpy(y + i*8, &v, 8);
    }
    if (variant >= 100 && variant < 388) {
        // Place an exceptional operand in each position of the second
        // batch, after the first ordinary iteration and twelve more lanes.
        unsigned lane = (variant - 100) % 12;
        form = 0;
        memcpy(((variant - 100) % 24 < 12 ? x : y) + (13 + lane)*8,
               special + (variant - 100) / 24, 8);
    } else if (variant >= 388 && variant < 400) {
        scale = special[variant - 388];
    } else if (variant >= 400) {
        // Two NaNs require destination precedence. Also include the
        // case where a rejected batch would set spurious inexact.
        uint64_t a = special[(variant - 400) % 12];
        uint64_t b = special[(variant - 400) / 12 + 2];
        scale = 0x3ff0000000000000;
        for (unsigned i = 0; i < 42; ++i) {
            uint64_t one = scale;
            memcpy(x + i*8, &one, 8);
            memcpy(y + i*8, &one, 8);
        }
        memcpy(x + 20*8, &a, 8);
        memcpy(y + 20*8, &b, 8);
    }
    if (variant < 24) protect(1);
    switch (form) {
    case 0: LOOP(1, ""); break;
    case 1: LOOP(2, LANE(8)); break;
    case 2: LOOP(3, LANE(8) LANE(16)); break;
    default: LOOP(6, LANE(8) LANE(16) LANE(24) LANE(32) LANE(40)); break;
    }
    if (count != (variant < 24) || !eq || idx != 42 || top != 0x3ff0000000000000ull) fail(56);
    if (out[0] != scale || out[1] || out[3] || memcmp(seed, out + 4, sizeof seed)) fail(57);
    printf("SCALED %u %04x %016llx %016llx %016llx ", n, flags, (unsigned long long)out[2],
           (unsigned long long)snapshot[0], (unsigned long long)snapshot[1]);
    for (unsigned i = 0; i < 42; ++i) {
        uint64_t v;
        memcpy(&v, y + 8*i, 8);
        printf("%016llx", (unsigned long long)v);
    }
    putchar('\n');
}

int main(void) {
#ifdef _WIN32
    pages = VirtualAlloc(NULL, 8192, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (!pages || !AddVectoredExceptionHandler(1, handler)) return 50;
#else
    struct sigaction sa = {.sa_sigaction=handler, .sa_flags=SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    pages = mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_ANONYMOUS|MAP_PRIVATE, -1, 0);
    if (pages == MAP_FAILED || sigaction(SIGSEGV, &sa, NULL)) return 50;
#endif
    for (unsigned i = 0; i < 16; ++i) seed[i] = 0xd1b54a32d192ed03ull * (i+1);
    for (unsigned i = 0; i < 8192; ++i) probe(i);
    return ferror(stdout);
}
