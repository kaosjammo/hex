// Differential check of MMX store selection, page faults and delayed #MF.
// All write targets and protections belong to the two pages allocated below.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#endif

static volatile uintptr_t fault_ip, resume_ip;
static volatile unsigned status, seen, write_access;
static volatile uintptr_t address;
#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    if (p->ContextRecord->Rip != fault_ip) return EXCEPTION_CONTINUE_SEARCH;
    if (p->ExceptionRecord->ExceptionCode == EXCEPTION_FLT_INVALID_OPERATION) {
        write_access = 2;
    } else if (p->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        address = p->ExceptionRecord->ExceptionInformation[1];
        write_access = p->ExceptionRecord->ExceptionInformation[0];
    } else return EXCEPTION_CONTINUE_SEARCH;
    status = p->ContextRecord->FltSave.StatusWord;
    p->ContextRecord->Rip = resume_ip;
    ++seen;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *ctx = ptr;
    if ((uintptr_t)ctx->uc_mcontext.gregs[REG_RIP] != fault_ip) _exit(41);
    if (sig == SIGFPE && info->si_code == FPE_FLTINV) {
        write_access = 2;
    } else if (sig == SIGSEGV && info->si_code == SEGV_ACCERR) {
        address = (uintptr_t)info->si_addr;
        write_access = (ctx->uc_mcontext.gregs[REG_ERR] >> 1) & 1;
    } else _exit(42);
    status = ctx->uc_mcontext.fpregs->swd;
    ctx->uc_mcontext.gregs[REG_RIP] = resume_ip;
    ++seen;
}
#endif

// Start with a sparse x87 stack. MM2 and MM5 refer to physical slots, even
// when the mask selects nothing or the register is tagged empty.
static void probe(unsigned char *edge, unsigned mode, unsigned n, unsigned op, unsigned mask) {
    unsigned char *p = edge - n;
    unsigned char before[108] = {0}, after[108];
    uint32_t header[7] = {0x037f, 0x0500 | ((mask & 7) << 11), 0xff3f};
    // Repeat the first eight masks with IE pending and unmasked.
    if (mask >= 256) {
        header[0] &= ~1u;
        header[1] |= 1;
    }
    memcpy(before, header, sizeof header);
    for (unsigned j = 0; j < 8; ++j) {
        unsigned phys = (j + mask) & 7;
        uint8_t *r = before + 28 + 10 * j;
        for (unsigned k = 0; k < 8; ++k)
            r[k] = phys == 5 ? (0x39 | (((mask >> k) & 1) << 7)) : 16 * phys + k;
        r[9] = 0x40;
    }
    int left = mode == 3 || mode == 4;
    for (unsigned j = 0; j < 8; ++j)
        if (!mode || (j < n) != left)
            p[j] = 0xa5;
    fault_ip = resume_ip = 0;
    seen = write_access = status = 0;
    address = (uintptr_t)p;
    unsigned char carry;
#define STORE(body) __asm__ volatile( \
    "leaq 1f(%%rip),%%rax; movq %%rax,%[fault]; leaq 2f(%%rip),%%rax; movq %%rax,%[resume]; " \
    "fninit; frstor %[before]; stc; 1: " body "; 2: sfence; setc %[carry]; fnsave %[after]" \
    : [fault] "=m"(fault_ip), [resume] "=m"(resume_ip), [carry] "=qm"(carry), [after] "=m"(after) \
    : [before] "m"(before), [p] "D"(p) : "rax", "cc", "memory", "mm2", "mm5")
    if (op == 0) STORE("maskmovq %%mm5,%%mm2");
    else if (op == 1) STORE("movntq %%mm2,(%[p])");
    else STORE("maskmovq %%mm5,%%mm5");
#undef STORE
    // Eight destination bytes, CW, SW, TW and all eight 80-bit registers.
    char hex[189];
    unsigned size = 0;
    const char digits[] = "0123456789abcdef";
    for (unsigned j = 0; j < 8 + sizeof after; ++j) {
        if (j >= 8 && j < 36 && ((j - 8) % 4 >= 2 || j >= 18)) continue;
        unsigned byte = j < 8 ? (!mode || (j < n) != left ? p[j] : 0) : after[j - 8];
        hex[size++] = digits[byte >> 4];
        hex[size++] = digits[byte & 15];
    }
    hex[size] = 0;
    printf("STREAM %u %u %u %u %u %u %u %04x %u %s\n", mode, n, op, mask, seen, write_access,
           (unsigned)(address - (uintptr_t)p), status, carry, hex);
}

int main(void) {
#ifdef _WIN32
    unsigned char *area = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!area || !AddVectoredExceptionHandler(1, handler)) return 2;
#else
    struct sigaction action = {.sa_flags = SA_SIGINFO, .sa_sigaction = handler};
    unsigned char *area = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED || sysconf(_SC_PAGESIZE) != 4096 ||
        sigaction(SIGSEGV, &action, NULL) || sigaction(SIGFPE, &action, NULL)) return 2;
#endif
    for (unsigned mode = 0; mode < 5; ++mode) {
        unsigned char *block = area + (mode <= 2 ? 4096 : 0);
#ifdef _WIN32
        if (!VirtualProtect(area, 8192, PAGE_READWRITE, &old) ||
            (mode && !VirtualProtect(block, 4096, mode & 1 ? PAGE_NOACCESS : PAGE_READONLY, &old))) return 3;
#else
        if (mprotect(area, 8192, PROT_READ | PROT_WRITE) ||
            (mode && mprotect(block, 4096, mode & 1 ? PROT_NONE : PROT_READ))) return 3;
#endif
        for (unsigned n = 0; n <= 8; ++n)
            for (unsigned op = 0; op < 3; ++op)
                for (unsigned mask = 0; mask < 264; ++mask)
                    probe(area + 4096, mode, n, op, mask);
    }
    return ferror(stdout);
}
