// Pending x87 exceptions, ordinary access faults and suppressed stores.
// All memory targets below are inside a private allocation.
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

typedef struct { _Alignas(16) unsigned char bytes[512]; } Image;
static Image input, after;
static volatile uintptr_t test_ip, resume_ip;
static volatile unsigned seen, kind, code, retry;
static volatile uint16_t fault_sw, fault_cw;
static volatile unsigned char fault_tw;
static unsigned char *page;

static void record(uintptr_t ip, const unsigned char *fx, unsigned reason, unsigned detail) {
    if (++seen != 1 || ip != test_ip) fail(41);
    kind = reason;
    code = detail;
    fault_cw = fx[0] | fx[1] << 8;
    fault_sw = fx[2] | fx[3] << 8;
    fault_tw = fx[4];
}

static void access_fault(uintptr_t ip, const unsigned char *fx, uintptr_t addr, unsigned write) {
    uintptr_t offset = addr - (uintptr_t)page;
    if (offset >= 512 || write > 1) fail(43);
    record(ip, fx, 1, (unsigned)(offset << 8) | write);
}

#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    CONTEXT *c = p->ContextRecord;
    EXCEPTION_RECORD *r = p->ExceptionRecord;
    if ((uintptr_t)r->ExceptionAddress != c->Rip) fail(42);
    if (r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        if (r->NumberParameters < 2) fail(43);
        access_fault(c->Rip, (const unsigned char *)&c->FltSave, r->ExceptionInformation[1],
                     (unsigned)r->ExceptionInformation[0]);
        if (retry) {
            c->Rdx = (uintptr_t)(page - 16);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    } else {
        record(c->Rip, (const unsigned char *)&c->FltSave, 2, r->ExceptionCode);
    }
    c->Rip = resume_ip;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c = ptr;
    greg_t *r = c->uc_mcontext.gregs;
    const unsigned char *fx = (const unsigned char *)c->uc_mcontext.fpregs;
    if (sig == SIGSEGV) {
        if (info->si_code != SEGV_ACCERR) fail(43);
        access_fault(r[REG_RIP], fx, (uintptr_t)info->si_addr, (r[REG_ERR] >> 1) & 1);
        if (retry) {
            r[REG_RDX] = (uintptr_t)(page - 16);
            return;
        }
    } else {
        if (sig != SIGFPE || (uintptr_t)info->si_addr != test_ip) fail(44);
        record(r[REG_RIP], fx, 2, info->si_code);
    }
    r[REG_RIP] = resume_ip;
}
#endif

static void put(unsigned offset, uint64_t value, unsigned size) {
    memcpy(input.bytes + offset, &value, size);
}

static void probe(unsigned op, unsigned n, unsigned mode, unsigned split) {
    unsigned char *dest = page - split;
    // Retry a read-only fault at the same PC with only RDX redirected.
    retry = mode == 3;
    if (mode == 2) dest = page - 16;
    memset(page - 16, 0xa5, 16);
    unsigned flags = n & 63;
    unsigned masks = n >> 6 & 63;
    unsigned cw = 0x340 | masks;
    unsigned sw = 0x3f00 | flags | (n & 4096 ? 64 : 0);
    unsigned tag = 128;
    uint64_t m = UINT64_C(1) << 63;
    unsigned e = 0x3fff;
    if (op != 0) {
        // A pending, masked or absent exception, or a fresh conversion.
        unsigned profile = n / 64;
        cw = 0x340 | (n & 63);
        sw = 0x3f00;
        switch (profile) {
        case 0: sw |= 63; break;
        case 1: sw |= 127; break;
        case 2: sw |= 3; break;
        case 3: sw |= 6; break;
        case 4: sw |= 12; break;
        case 5: sw |= 24; break;
        case 6: sw |= 48; break;
        case 7: break;
        case 8: tag = 0; break;
        case 9: e = 0x7fff; m |= 7; break;
        case 10: e = 0x7ffe; break;
        case 11: e = 1; break;
        case 12: m |= 1; break;
        case 13: e = 0; m = 1; break;
        }
    }
    put(0, cw, 2); put(2, sw, 2); put(4, tag, 1); put(6, 0x545, 2);
    put(8, 0x1234, 8); put(16, 0x9876, 8); put(24, 0x1f80, 4);
    put(32, m, 8); put(40, e, 2);
    seen = kind = code = fault_sw = fault_cw = fault_tw = 0;
#define RUN(ins) __asm__ volatile( \
    "leaq 1f(%%rip),%%rax; movq %%rax,%[pc]; leaq 2f(%%rip),%%rax; movq %%rax,%[resume]; " \
    "fxsave64 %[saved]; fxrstor64 %[input]; 1: " ins "; 2: fxsave64 %[out]; fninit; fxrstor64 %[saved]" \
    : [pc] "=m"(test_ip), [resume] "=m"(resume_ip), [saved] "=m"(saved), [out] "=m"(after), \
      [p] "+d"(dest) : [input] "m"(input) : "rax", "cc", "memory")
    static Image saved;
    switch (op) {
    case 0: RUN("fwait"); break;
    case 1: RUN("fldl (%[p])"); break;
    case 2: RUN("fldt (%[p])"); break;
    case 3: RUN("faddl (%[p])"); break;
    case 4: RUN("fldcw (%[p])"); break;
    case 5: RUN("fldenv (%[p])"); break;
    case 6: RUN("frstor (%[p])"); break;
    case 7: RUN("fstps (%[p])"); break;
    case 8: RUN("fstpl (%[p])"); break;
    case 9: RUN("fstpt (%[p])"); break;
    case 10: RUN("fistpl (%[p])"); break;
    case 11: RUN("fisttpl (%[p])"); break;
    case 12: RUN("fbstp (%[p])"); break;
    case 13: RUN("fnstcw (%[p])"); break;
    case 14: RUN("fnstsw (%[p])"); break;
    case 15: RUN("fnstenv (%[p])"); break;
    case 16: RUN("fnsave (%[p])"); break;
    case 17: RUN("fxsave64 (%[p])"); break;
    case 18: RUN("fxrstor64 (%[p])"); break;
    case 19: RUN("movq (%[p]),%%mm1"); break;
    case 20: RUN("movq %%mm1,(%[p])"); break;
    case 21: RUN("cvtpi2ps (%[p]),%%xmm1"); break;
    case 22: RUN("cvtpd2pi (%[p]),%%mm1"); break;
    case 23: RUN("fbld (%[p])"); break;
    case 24: RUN("fsts (%[p])"); break;
    case 25: RUN("fstl (%[p])"); break;
    case 26: RUN("fists (%[p])"); break;
    case 27: RUN("fistl (%[p])"); break;
    case 28: RUN("fistps (%[p])"); break;
    case 29: RUN("fistpq (%[p])"); break;
    case 30: RUN("fisttps (%[p])"); break;
    case 31: RUN("fisttpq (%[p])"); break;
    }
#undef RUN
    const unsigned char *a = after.bytes;
    // Include all writable bytes around the store, including the tail.
    uint64_t lo, hi;
    memcpy(&lo, page - 16, 8);
    memcpy(&hi, page - 8, 8);
    printf("PRIORITY %u %u %u %u %u %08x %04x%04x%02x %02x%02x%02x%02x%02x %016llx%016llx\n",
           mode, op, split, n, kind, code, fault_cw, fault_sw, fault_tw, a[1], a[0], a[3], a[2], a[4],
           (unsigned long long)lo, (unsigned long long)hi);
}

int main(void) {
#ifdef _WIN32
    unsigned char *area = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!area || !AddVectoredExceptionHandler(1, handler)) return 31;
#else
    struct sigaction sa = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    unsigned char *area = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED || sysconf(_SC_PAGESIZE) != 4096 ||
        sigaction(SIGFPE, &sa, NULL) || sigaction(SIGSEGV, &sa, NULL)) return 31;
#endif
    page = area + 4096;
    const unsigned widths[] = {
        [7] = 4, 8, 10, 4, 4, 10, [24] = 4, 8, 2, 4, 2, 8, 2, 8
    };
    for (unsigned mode = 0; mode < 4; ++mode) {
#ifdef _WIN32
        if (!VirtualProtect(page, 4096, mode ? PAGE_READONLY : PAGE_NOACCESS, &old)) return 32;
#else
        if (mprotect(page, 4096, mode ? PROT_READ : PROT_NONE)) return 32;
#endif
        for (unsigned op = 0; op < sizeof widths / sizeof *widths; ++op) {
            if (mode && !widths[op]) continue;
            unsigned start = mode == 3 ? 7 * 64 : 0;
            for (unsigned n = start; n < (op ? 896 : 8192); ++n) probe(op, n, mode, 0);
            // Test every crossing with each operand class and all exceptions
            // unmasked. The complete mask sweep above runs at offset zero.
            if (mode < 2)
                for (unsigned split = 1; split < widths[op]; ++split)
                    for (unsigned n = 0; n < 896; n += 64) probe(op, n, mode, split);
        }
    }
    return ferror(stdout);
}
