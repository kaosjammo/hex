// Check balanced x87 expressions with every stack alignment. Only this
// private allocation contains the temporary stack and protected target.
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

static volatile uintptr_t pc, resume;
static volatile unsigned faults;
static unsigned char *page, *base;

static void check(uintptr_t ip, uintptr_t sp, uintptr_t addr, unsigned write, unsigned carry) {
    if (++faults != 1 || ip != pc || sp != (uintptr_t)base ||
        addr != (uintptr_t)page || write != 1 || !carry) fail(41);
}

#ifdef _WIN32
static LONG CALLBACK handle(EXCEPTION_POINTERS *p) {
    CONTEXT *c = p->ContextRecord;
    EXCEPTION_RECORD *r = p->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (uintptr_t)r->ExceptionAddress != c->Rip ||
        r->NumberParameters < 2) fail(42);
    check(c->Rip, c->Rsp, r->ExceptionInformation[1], (unsigned)r->ExceptionInformation[0], c->EFlags & 1);
    c->Rip = resume;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handle(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c = ptr;
    greg_t *r = c->uc_mcontext.gregs;
    if (sig != SIGSEGV || info->si_code != SEGV_ACCERR) fail(42);
    check(r[REG_RIP], r[REG_RSP], (uintptr_t)info->si_addr, (r[REG_ERR] >> 1) & 1, r[REG_EFL] & 1);
    r[REG_RIP] = resume;
}
#endif

static void run(unsigned op, unsigned split, unsigned mode, unsigned variant) {
    static _Alignas(16) unsigned char saved[512], image[512];
    const uint16_t cw = variant & 1 ? 0x037f : 0x027f;
    const uint64_t x = variant & 2 ? UINT64_C(0x3ff0000000000001) : UINT64_C(0x3ff0000000000000);
    const uint64_t y = variant & 2 ? UINT64_C(0x3ca0000000000000) : UINT64_C(0x3fe0000000000000);
    base = page - split - 32;
    memcpy(base, &x, 8);
    memcpy(base + 8, &y, 8);
    memcpy(base + 16, &cw, 2);
    memset(base + 24, 0xa5, mode ? 8 + split : 16);
    faults = 0;
    unsigned char carry;
#define RUN(body) __asm__ volatile( \
    "leaq 2f(%%rip),%%rax; movq %%rax,%[pc]; leaq 3f(%%rip),%%rax; movq %%rax,%[resume]; " \
    "fxsave64 %[saved]; fninit; fldz; fldz; fninit; movq %%rsp,%%r10; movq %[base],%%rsp; " \
    "fldcw 16(%%rsp); movl $5,%%ecx; stc; 1: " body "; 2: fstpl 32(%%rsp); decl %%ecx; jnz 1b; " \
    "3: movq %%r10,%%rsp; setc %[carry]; fxsave64 %[image]; fninit; fxrstor64 %[saved]" \
    : [pc] "=m"(pc), [resume] "=m"(resume), [carry] "=qm"(carry), \
      [saved] "=m"(saved), [image] "=m"(image) \
    : [base] "r"(base) : "rax", "rcx", "r10", "cc", "memory")
#define PAIR "fldl (%%rsp); fldl 8(%%rsp); "
    switch (op) {
    case 0: RUN(PAIR "faddp"); break;
    case 1: RUN(PAIR "fmulp"); break;
    case 2: RUN(PAIR "faddp; fld %%st(0); fmulp; fsqrt"); break;
    case 3: RUN("fldcw 16(%%rsp); " PAIR "faddp"); break;
    case 4: RUN("fldl (%%rsp); faddl 8(%%rsp)"); break;
    case 5: RUN("fldl (%%rsp); fsqrt"); break;
    default: fail(43);
    }
#undef PAIR
#undef RUN
    if (!carry || faults != !!mode) fail(44);
    if (mode)
        for (unsigned i = 0; i < split; ++i)
            if (base[32 + i] != 0xa5) fail(45);
    // Compare the status, occupancy and the physical payloads of MM6
    // and MM7 even when their corresponding stack slots are now empty.
    unsigned top = (image[3] >> 3) & 7;
    uint64_t result = 0;
    if (!mode) memcpy(&result, base + 32, 8);
    char hex[51];
    for (unsigned j = 0; j < 25; ++j) {
        unsigned idx = j < 5 ? j : 32 + 16 * ((6 + (j - 5) / 10 + 8 - top) & 7) + (j - 5) % 10;
        hex[j * 2] = "0123456789abcdef"[image[idx] >> 4];
        hex[j * 2 + 1] = "0123456789abcdef"[image[idx] & 15];
    }
    hex[50] = 0;
    printf("UNALIGNED %u %u %u %u %u %016llx %s\n", mode, op, split, variant, faults,
           (unsigned long long)result, hex);
}

int main(void) {
    enum { stack_size = 1024 * 1024 };
#ifdef _WIN32
    unsigned char *area = VirtualAlloc(NULL, stack_size + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!area || !AddVectoredExceptionHandler(1, handle)) return 31;
#else
    struct sigaction sa = {.sa_sigaction = handle, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    unsigned char *area = mmap(NULL, stack_size + 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED || sysconf(_SC_PAGESIZE) != 4096 || sigaction(SIGSEGV, &sa, NULL)) return 31;
#endif
    page = area + stack_size;
    for (unsigned mode = 0; mode < 3; ++mode) {
        if (mode) {
#ifdef _WIN32
            if (!VirtualProtect(page, 4096, mode == 1 ? PAGE_NOACCESS : PAGE_READONLY, &old)) return 32;
#else
            if (mprotect(page, 4096, mode == 1 ? PROT_NONE : PROT_READ)) return 32;
#endif
        }
        for (unsigned op = 0; op < 6; ++op)
            for (unsigned split = 0; split < 8; ++split)
                for (unsigned variant = 0; variant < 4; ++variant)
                    run(op, split, mode, variant);
    }
    return ferror(stdout);
}
