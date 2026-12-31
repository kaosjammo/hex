// Check access widths, exception state and visible writes at a page boundary.
// No memory outside this allocation is part of the test.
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
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        p->ContextRecord->Rip != fault_ip) return EXCEPTION_CONTINUE_SEARCH;
    address = p->ExceptionRecord->ExceptionInformation[1];
    write_access = p->ExceptionRecord->ExceptionInformation[0];
    status = p->ContextRecord->FltSave.StatusWord;
    p->ContextRecord->Rip = resume_ip;
    ++seen;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *ctx = ptr;
    if (sig != SIGSEGV || (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP] != fault_ip ||
        info->si_code != SEGV_ACCERR) _exit(41);
    address = (uintptr_t)info->si_addr;
    write_access = (ctx->uc_mcontext.gregs[REG_ERR] >> 1) & 1;
    status = ctx->uc_mcontext.fpregs->swd;
    ctx->uc_mcontext.gregs[REG_RIP] = resume_ip;
    ++seen;
}
#endif

int main(void) {
#ifdef _WIN32
    unsigned char *area = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!area || !VirtualProtect(area + 4096, 4096, PAGE_NOACCESS, &old) ||
        !AddVectoredExceptionHandler(1, handler)) return 2;
#else
    struct sigaction action = {.sa_flags = SA_SIGINFO, .sa_sigaction = handler};
    unsigned char *area = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED || sysconf(_SC_PAGESIZE) != 4096 ||
        mprotect(area + 4096, 4096, PROT_NONE) || sigaction(SIGSEGV, &action, NULL)) return 2;
#endif
    // Leave invalid unmasked with IE set. The no-wait stores must
    // still report a write fault, with ES and B visible to the handler.
    static const uint32_t pending[7] = {0x037e, 0x3801, 0xffff, 0, 0, 0, 0};
    const char *ops[] = {"fstpt", "fbstp", "fnstenv", "fnsave", "fxsave64", "fxrstor64",
                         "fnstenv16", "fnsave16", "fldenv", "frstor", "fldenv16", "frstor16",
                         "punpcklbw", "punpcklwd", "punpckldq", "paddw", "pinsrw", "movq", "movq-store",
                         "fnstcw", "fnstsw", "fnstcw-pending", "fnstsw-pending",
                         "fnstcw+2", "fnstsw+254", "fnstcw+4088", "fnstsw+8184"};
    const unsigned lengths[] = {10, 10, 28, 108, 512, 512, 14, 94, 28, 108, 14, 94, 9, 9, 9, 9, 9, 9, 8,
                                2, 2, 2, 2, 2, 2, 2, 2};
    _Alignas(16) unsigned char fx[512] = {0};
    __asm__ volatile("fninit; fxsave64 %0" : "=m"(fx) : : "memory");
    puts("protection,operation,accessible_bytes,faults,sw,visible_write,write_access,address_offset");
    for (unsigned ro = 0; ro < 2; ++ro) {
        if (ro) {
#ifdef _WIN32
            if (!VirtualProtect(area + 4096, 4096, PAGE_READONLY, &old)) return 3;
#else
            if (mprotect(area + 4096, 4096, PROT_READ)) return 3;
#endif
        }
        for (unsigned op = 0; op < sizeof lengths / sizeof *lengths; ++op) {
            if (ro && (op == 5 || (op >= 8 && op < 18))) continue;
            for (unsigned n = 0; n < lengths[op]; n += (op == 4 || op == 5) ? 16 : 1) {
                unsigned char *out = area + 4096 - n;
                if (op == 5) memcpy(out, fx, n);
                else memset(out, 0xa5, n);
                write_access = 0;
                address = (uintptr_t)(area + 4096);
                status = seen = 0;
#define STORE(instr) STORE_WITH("fld1", instr)
#define STORE_WITH(setup, instr) STORE_AT(setup, instr, 0)
// Only the effective address is dereferenced. Use integer arithmetic for
// base values that lie outside the allocation at large displacements.
#define STORE_AT(setup, instr, disp) __asm__ volatile( \
        "leaq 1f(%%rip),%%rax; movq %%rax,%[fault]; leaq 2f(%%rip),%%rax; movq %%rax,%[resume]; " \
        "fninit; " setup "; 1: " instr " " #disp "(%[out]); 2: fninit" \
        : [fault] "=m"(fault_ip), [resume] "=m"(resume_ip) \
        : [out] "r"((uintptr_t)out - (disp)), [env] "m"(pending) : "rax", "st", "memory")
                switch (op) {
                    case 0: STORE("fstpt"); break;
                    case 1: STORE("fbstp"); break;
                    case 2: STORE("fnstenv"); break;
                    case 3: STORE("fnsave"); break;
                    case 4: STORE("fxsave64"); break;
                    case 5: STORE("fxrstor64"); break;
                    case 6: STORE(".byte 0x66; fnstenv"); break;
                    case 7: STORE(".byte 0x66; fnsave"); break;
                    case 8: STORE("fldenv"); break;
                    case 9: STORE("frstor"); break;
                    case 10: STORE(".byte 0x66; fldenv"); break;
                    case 11: STORE(".byte 0x66; frstor"); break;
                    case 19: STORE("fnstcw"); break;
                    case 20: STORE("fnstsw"); break;
                    case 21: STORE_WITH("fldenv %[env]", "fnstcw"); break;
                    case 22: STORE_WITH("fldenv %[env]", "fnstsw"); break;
                    case 23: STORE_AT("fld1", "fnstcw", 2); break;
                    case 24: STORE_AT("fld1", "fnstsw", 254); break;
                    case 25: STORE_AT("fldenv %[env]", "fnstcw", 4088); break;
                    case 26: STORE_AT("fldenv %[env]", "fnstsw", 8184); break;
#undef STORE_AT
#undef STORE_WITH
#undef STORE
#define MMX(instr) __asm__ volatile( \
        "leaq 1f(%%rip),%%rax; movq %%rax,%[fault]; leaq 2f(%%rip),%%rax; movq %%rax,%[resume]; " \
        "fninit; fld1; 1: " instr "; 2: fninit" \
        : [fault] "=m"(fault_ip), [resume] "=m"(resume_ip) : [out] "r"(out) : "rax", "st", "mm7", "memory")
                    case 12: MMX("punpcklbw (%[out]),%%mm7"); break;
                    case 13: MMX("punpcklwd (%[out]),%%mm7"); break;
                    case 14: MMX("punpckldq (%[out]),%%mm7"); break;
                    case 15: MMX("paddw (%[out]),%%mm7"); break;
                    case 16: MMX("pinsrw $3,(%[out]),%%mm7"); break;
                    case 17: MMX("movq (%[out]),%%mm7"); break;
                    case 18: MMX("movq %%mm7,(%[out])"); break;
#undef MMX
                }
                unsigned changed = 0;
                for (unsigned j = 0; j < n; ++j)
                    changed |= out[j] != (op == 5 ? fx[j] : 0xa5);
                printf("%s,%s,%u,%u,%04x,%u,%u,%d\n", ro ? "ro" : "none", ops[op], n, seen, status, changed,
                       write_access, (int)(address - (uintptr_t)(area + 4096)));
            }
        }
    }
    return ferror(stdout);
}
