// Compare the delayed x87 exception boundary on Linux x86-64 and Win64 HEX.
// The handler records state before resuming at a non-waiting clear.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#endif

static volatile uintptr_t fault_at, resume_at;
static volatile unsigned seen, control, status, tags, exponent, reported;
static volatile uint64_t significand;
static volatile uintptr_t instruction, saved_ip, saved_dp;
static volatile unsigned opcode;
static volatile uint16_t before;
static volatile uint64_t result;
static const uint64_t large[2] = {0x8000000000000000ULL, 0x7ffe};
static const uint64_t small[2] = {0x8000000000000000ULL, 1};
static const uint64_t exact_float[2] = {0x8000000000000000ULL, 16383 - 149};
static const uint64_t exact_double[2] = {0x8000000000000000ULL, 16383 - 1074};
static const uint64_t negative_tiny[2] = {1, 0x8000};
static const double three = 3.0;
static const uint16_t unmask_precision = 0x035f;
static volatile unsigned char environment[28];
static const uint64_t tiny = 1;

#ifdef _WIN32
static LONG CALLBACK handle(EXCEPTION_POINTERS *p) {
    CONTEXT *c = p->ContextRecord;
    if (c->Rip != fault_at || (uintptr_t)p->ExceptionRecord->ExceptionAddress != fault_at)
        ExitProcess(41);
    reported = p->ExceptionRecord->ExceptionCode;
    memcpy((void *)&saved_ip, (char *)&c->FltSave + 8, 8);
    opcode = c->FltSave.ErrorOpcode;
    memcpy((void *)&saved_dp, (char *)&c->FltSave + 16, 8);
    control = c->FltSave.ControlWord;
    status = c->FltSave.StatusWord;
    tags = c->FltSave.TagWord;
    significand = c->FltSave.FloatRegisters[0].Low;
    exponent = c->FltSave.FloatRegisters[0].High & 0xffff;
    c->Rip = resume_at;
    ++seen;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handle(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c = ptr;
    struct _libc_fpstate *fx = c->uc_mcontext.fpregs;
    if (sig != SIGFPE || (uintptr_t)c->uc_mcontext.gregs[REG_RIP] != fault_at ||
        (uintptr_t)info->si_addr != fault_at) _exit(41);
    saved_ip = fx->rip;
    opcode = fx->fop;
    saved_dp = fx->rdp;
    control = fx->cwd;
    status = fx->swd;
    tags = fx->ftw & 255;
    uint64_t bits;
    memcpy(&bits, fx->_st[0].significand, 8);
    significand = bits;
    exponent = fx->_st[0].exponent;
    c->uc_mcontext.gregs[REG_RIP] = resume_at;
    ++seen;
}
#endif

static void report(const char *name, unsigned code, uintptr_t data, int legacy) {
    // Validate against the actual instruction label and memory object in
    // each binary. The legacy 28-byte FLDENV restores only low addresses.
    const unsigned char *pc = (const unsigned char *)instruction;
    uintptr_t mask = legacy ? UINT32_MAX : UINTPTR_MAX;
    if (saved_ip != (instruction & mask)) exit(44);
    if (saved_dp != (data & mask)) exit(45);
    if (opcode != (((pc[0] & 7u) << 8) | pc[1])) exit(46);
    unsigned live = (tags >> ((status >> 11) & 7)) & 1;
    printf("%s %04x %04x %02x %04x %016llx %016llx op=%03x\n", name, control, status, tags,
           live ? exponent : 0, (unsigned long long)(live ? significand : 0),
           (unsigned long long)result, opcode);
    if (seen != 1 || before != status || !(status & 0x80)) exit(42);
#ifdef _WIN32
    if (reported != code) exit(43);
#else
    (void)code;
#endif
}

// Numeric local labels let each case check both the precise fault address
// and the non-waiting FNSTSW before the trap. Do not rely on compiler labels.
#define CASE(name, cw, op, wait, code, data, legacy) do { \
    uint16_t mode = cw; seen = before = 0; result = 0x5a5a5a5a5a5a5a5aULL; \
    __asm__ volatile("leaq 1f(%%rip), %%rax; movq %%rax, %[fault]; " \
                     "leaq 2f(%%rip), %%rax; movq %%rax, %[resume]; " \
                     "leaq 3f(%%rip), %%rax; movq %%rax, %[ip]; " \
                     "fninit; fldcw %[mode]; " op "; fnstsw %[before]; " \
                     "1: " wait "; 2: fnclex; fninit" \
                     : [ip] "=m"(instruction), [fault] "=m"(fault_at), [resume] "=m"(resume_at), \
                       [before] "=m"(before), [out] "+m"(result) \
                     : [env] "m"(environment), [unmask] "m"(unmask_precision), [mode] "m"(mode), [large] "m"(large), [small] "m"(small), \
                       [three] "m"(three), [tiny] "m"(tiny), [neg] "m"(negative_tiny), \
                       [single] "m"(exact_float), [dbl] "m"(exact_double) \
                     : "rax", "memory", "st", "st(1)"); \
    report(name, code, (uintptr_t)(data), legacy); \
} while (0)

int main(void) {
#ifdef _WIN32
    if (!AddVectoredExceptionHandler(1, handle)) return 40;
#else
    struct sigaction sa = {.sa_flags = SA_SIGINFO, .sa_sigaction = handle};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGFPE, &sa, NULL)) return 40;
#endif
    CASE("zero", 0x37b, "fld1; fldz; 3: .byte 0xde, 0xf9", "fwait", 0xc000008e, 0, 0);
    CASE("invalid", 0x37e, "fld1; fchs; 3: fsqrt", "fld1", 0xc0000090, 0, 0);
    CASE("stack", 0x37e, "3: fsqrt", "fwait", 0xc0000092, 0, 0);
    CASE("denormal", 0x37d, "3: fldl %[tiny]", "fwait", 0xc000008d, &tiny, 0);
    CASE("precision", 0x35f, "fld1; 3: fdivl %[three]", "fwait", 0xc000008f, &three, 0);
    CASE("store", 0x35f, "fldpi; 3: fstpl %[out]", "fwait", 0xc000008f, &result, 0);
    CASE("overflow", 0x377, "fldt %[large]; 3: fmul %%st, %%st", "fwait", 0xc0000091, large, 0);
    CASE("underflow", 0x36f, "fldt %[small]; 3: fmul %%st, %%st", "fwait", 0xc0000093, small, 0);
    CASE("store-overflow", 0x377, "fldt %[large]; 3: fstpl %[out]", "fwait", 0xc0000091, &result, 0);
    CASE("store-underflow", 0x36f, "fldt %[small]; 3: fstpl %[out]", "fwait", 0xc0000093, &result, 0);
    CASE("late-unmask", 0x37f, "fld1; 3: fdivl %[three]; fldcw %[unmask]", "fwait", 0xc000008f, &three, 0);
    CASE("environment", 0x35f, "fldpi; 3: fstpl %[out]; fnstenv %[env]; fwait; fldenv %[env]", "fwait", 0xc000008f, &result, 1);
    CASE("denormal-add", 0x37d, "fld1; 3: faddl %[tiny]", "fwait", 0xc000008d, &tiny, 0);
    CASE("integer", 0x35f, "fldpi; 3: fistpl %[out]", "fwait", 0xc000008f, &result, 0);
    CASE("fnop", 0x37e, "fld1; fchs; 3: fsqrt", "fnop", 0xc0000090, 0, 0);
    CASE("sqrt-negative", 0x37c, "fldt %[neg]; 3: fsqrt", "fwait", 0xc0000090, negative_tiny, 0);
    CASE("sqrt-sticky", 0x37e, "fldl %[tiny]; fldt %[neg]; 3: fsqrt", "fwait", 0xc0000090, negative_tiny, 0);
    CASE("exact-float", 0x36f, "fldt %[single]; 3: fstps %[out]", "fwait", 0xc0000093, &result, 0);
    CASE("exact-double", 0x36f, "fldt %[dbl]; 3: fstpl %[out]", "fwait", 0xc0000093, &result, 0);
    CASE("mmx-read", 0x37e, "fld1; fchs; 3: fsqrt", "movq %%mm7,%[out]", 0xc0000090, 0, 0);
    CASE("mmx-add", 0x37e, "fld1; fchs; 3: fsqrt", "paddw %%mm6,%%mm7", 0xc0000090, 0, 0);
    CASE("mmx-memory", 0x37e, "fld1; fchs; 3: fsqrt", "pmaddwd %[tiny],%%mm7", 0xc0000090, 0, 0);
    CASE("emms", 0x37e, "fld1; fchs; 3: fsqrt", "emms", 0xc0000090, 0, 0);
    CASE("remainder", 0x36f, "fld1; fldt %[neg]; 3: fprem", "fwait", 0xc0000093, negative_tiny, 0);
    CASE("nearest", 0x36f, "fld1; fldt %[neg]; 3: fprem1", "fwait", 0xc0000093, negative_tiny, 0);
    CASE("scale-high", 0x757, "fldt %[large]; fld1; 3: fscale", "fwait", 0xc0000091, large, 0);
    CASE("scale-low", 0xb4f, "fldt %[large]; fchs; fld1; 3: fscale", "fwait", 0xc0000093, large, 0);
    return 0;
}
