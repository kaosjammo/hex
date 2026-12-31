// Guarded speculative FP reduction loops: N-body-shaped scalar+packed f32 loop
// and f64 dot-product loop across all 16 MXCSR modes, subnormal inputs/outputs,
// quiet/signaling NaNs, overflow, divide-by-zero, and page-boundary faults.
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
static volatile unsigned fault_count, fault_stream, fault_edge;
static volatile uintptr_t load_ip[4];
static volatile uint64_t seed_x87_ok;
static volatile uint32_t fault_ax_bits;
static volatile uint32_t fault_ayz_bits[4];

static void protect(int block) {
#ifdef _WIN32
    DWORD old;
    DWORD mode = block ? PAGE_NOACCESS : PAGE_READWRITE;
    if (!VirtualProtect(pages + 4096, 4096, mode, &old)) fail(51);
#else
    int mode = block ? PROT_NONE : (PROT_READ | PROT_WRITE);
    if (mprotect(pages + 4096, 4096, mode)) fail(51);
#endif
}

static void repair(const unsigned char *fx, uintptr_t pc, uintptr_t addr,
                   uintptr_t index, unsigned cf, int write) {
    if (++fault_count != 1) fail(52);
    if (pc != load_ip[fault_stream]) fail(53);
    if (!cf || write != 0 || addr != (uintptr_t)(pages + 4096) || index != fault_edge) fail(54);
    // Live x87 ST(0) = 1.0 must remain untouched across the speculative FP loop.
    if (fx[4] != 0x80 || ((fx[3] >> 3) & 7) != 7) fail(55);
    seed_x87_ok = 1;
    // Capture live accumulators XMM3 (offset 160+48=208) and XMM6 (offset 160+96=256).
    uint32_t tmp3[4], tmp6;
    memcpy(tmp3, fx + 160 + 3 * 16, 16);
    memcpy(&tmp6, fx + 160 + 6 * 16, 4);
    for (int i = 0; i < 4; i++) fault_ayz_bits[i] = tmp3[i];
    fault_ax_bits = tmp6;
    protect(0);
    // Mutate the faulting element so any skipped or repeated trip changes the output.
    uint32_t one = 0x3fc00000u; // 1.5f
    memcpy(pages + 4096, &one, 4);
}

#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = p->ContextRecord;
    repair((const unsigned char *)&c->FltSave, c->Rip, p->ExceptionRecord->ExceptionInformation[1],
           c->R11, c->EFlags & 1, (int)p->ExceptionRecord->ExceptionInformation[0]);
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c = ptr;
    if (sig != SIGSEGV) fail(56);
    greg_t *r = c->uc_mcontext.gregs;
    repair((const unsigned char *)c->uc_mcontext.fpregs, r[REG_RIP],
           (uintptr_t)info->si_addr, r[REG_R11], r[REG_EFL] & 1, (r[REG_ERR] >> 1) & 1);
}
#endif

static void run_nbody_kernel(const float *px, const float *py, const float *pz,
                             const float *mass, uint32_t mx, uint32_t init_ax,
                             const uint32_t init_ayz[4], uint32_t eps_bits,
                             uint32_t *out_xmm6, uint32_t *out_xmm3,
                             uint32_t *out_xmm11, uint32_t *out_mxcsr,
                             uint64_t *out_top) {
    uint32_t reset = 0x1f80;
    float pxi = 0.75f, dt = 0.25f;
    uint32_t pyzi[4] = {0xbf000000u, 0x3e800000u, 0x3f000000u, 0xbf400000u};
    uint32_t ax_init[4] = {init_ax, 0x12345678u, 0x9abcdef0u, 0xdeadbeefu};
    uint64_t r11_out;
    __asm__ volatile(
        "fninit; fld1; stc; ldmxcsr %[mx]\n"
        "movss %[eps], %%xmm0\n"
        "movss %[dt], %%xmm1\n"
        "movss %[pxi], %%xmm4\n"
        "movdqu (%[pyzi]), %%xmm5\n"
        "movdqu (%[axi]), %%xmm6\n"
        "movdqu (%[ayzi]), %%xmm3\n"
        "leaq 1f(%%rip), %%r11; movq %%r11, %[ip0]\n"
        "leaq 2f(%%rip), %%r11; movq %%r11, %[ip2]\n"
        "leaq 3f(%%rip), %%r11; movq %%r11, %[ip1]\n"
        "leaq 4f(%%rip), %%r11; movq %%r11, %[ip3]\n"
        "xorl %%r11d, %%r11d\n"
        "1: movss (%%r11, %[px]), %%xmm7\n"
        "2: movss (%%r11, %[pz]), %%xmm9\n"
        "3: movss (%%r11, %[py]), %%xmm8\n"
        "subss %%xmm4, %%xmm7\n"
        "unpcklps %%xmm9, %%xmm8\n"
        "subps %%xmm5, %%xmm8\n"
        "movaps %%xmm8, %%xmm9\n"
        "mulss %%xmm8, %%xmm9\n"
        "movaps %%xmm7, %%xmm10\n"
        "mulss %%xmm7, %%xmm10\n"
        "movaps %%xmm8, %%xmm11\n"
        "addss %%xmm9, %%xmm10\n"
        "shufps $0x55, %%xmm8, %%xmm11\n"
        "mulss %%xmm11, %%xmm11\n"
        "addss %%xmm10, %%xmm11\n"
        "addss %%xmm0, %%xmm11\n"
        "xorps %%xmm9, %%xmm9\n"
        "sqrtss %%xmm11, %%xmm9\n"
        "4: movss (%%r11, %[mass]), %%xmm10\n"
        "mulss %%xmm1, %%xmm10\n"
        "mulss %%xmm11, %%xmm9\n"
        "divss %%xmm9, %%xmm10\n"
        "mulss %%xmm10, %%xmm7\n"
        "shufps $0x00, %%xmm10, %%xmm10\n"
        "addss %%xmm7, %%xmm6\n"
        "mulps %%xmm8, %%xmm10\n"
        "addps %%xmm10, %%xmm3\n"
        "addq $4, %%r11\n"
        "cmpq $128, %%r11\n"
        "jne 1b\n"
        "stmxcsr %[omx]\n"
        "fstpl %[top]\n"
        "fninit; ldmxcsr %[reset]\n"
        "movdqu %%xmm6, (%[ox6])\n"
        "movdqu %%xmm3, (%[ox3])\n"
        "movdqu %%xmm11, (%[ox11])\n"
        : "=&r"(r11_out), [ip0] "=m"(load_ip[0]), [ip1] "=m"(load_ip[1]),
          [ip2] "=m"(load_ip[2]), [ip3] "=m"(load_ip[3]),
          [omx] "=m"(*out_mxcsr), [top] "=m"(*out_top)
        : [mx] "m"(mx), [reset] "m"(reset), [eps] "m"(eps_bits), [dt] "m"(dt),
          [pxi] "m"(pxi), [pyzi] "r"(pyzi), [axi] "r"(ax_init), [ayzi] "r"(init_ayz),
          [px] "r"(px), [py] "r"(py), [pz] "r"(pz), [mass] "r"(mass),
          [ox6] "r"(out_xmm6), [ox3] "r"(out_xmm3), [ox11] "r"(out_xmm11)
        : "r11", "cc", "memory", "st",
          "xmm0", "xmm1", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11");
    (void)r11_out;
}

static void run_dot64_kernel(const double *a, const double *b, uint64_t n,
                             uint32_t mx, uint64_t init_sum,
                             uint64_t *out_sum, uint32_t *out_mxcsr) {
    uint32_t reset = 0x1f80;
    uint64_t init_vec[2] = {init_sum, 0x0123456789abcdefULL};
    uint64_t out_vec[2];
    uint64_t i_out;
    __asm__ volatile(
        "ldmxcsr %[mx]\n"
        "movdqu (%[iv]), %%xmm0\n"
        "xorl %%eax, %%eax\n"
        "1: movsd (%[a], %%rax, 8), %%xmm1\n"
        "mulsd (%[b], %%rax, 8), %%xmm1\n"
        "addsd %%xmm1, %%xmm0\n"
        "addq $1, %%rax\n"
        "cmpq %[n], %%rax\n"
        "jne 1b\n"
        "stmxcsr %[omx]\n"
        "ldmxcsr %[reset]\n"
        "movdqu %%xmm0, (%[ov])\n"
        : "=&a"(i_out), [omx] "=m"(*out_mxcsr)
        : [mx] "m"(mx), [reset] "m"(reset), [iv] "r"(init_vec), [ov] "r"(out_vec),
          [a] "r"(a), [b] "r"(b), [n] "r"(n)
        : "cc", "memory", "xmm0", "xmm1");
    (void)i_out;
    out_sum[0] = out_vec[0];
    out_sum[1] = out_vec[1];
}

int main(void) {
#ifdef _WIN32
    pages = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pages || !AddVectoredExceptionHandler(1, handler)) fail(50);
#else
    pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) fail(50);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSEGV, &sa, NULL)) fail(50);
#endif

    // 1. N-body kernel across all 16 MXCSR modes and edge injections (subnormals, underflow, NaNs, Inf, zero).
    const uint32_t special_f32[] = {
        0x3f800000u, // normal 1.0f
        0x00000001u, // smallest +subnormal
        0x807fffffu, // largest -subnormal
        0x00800000u, // min normal (squares to subnormal -> UFC!)
        0x7f7fffffu, // max normal (overflow!)
        0x7fc01234u, // quiet NaN with payload
        0xffc05678u, // negative quiet NaN
        0x7f800001u, // signaling NaN
        0x7f800000u, // +Inf
        0x80000000u, // -0.0f
    };
    const int n_spec = (int)(sizeof(special_f32) / sizeof(special_f32[0]));
    uint32_t px_buf[32], py_buf[32], pz_buf[32], mass_buf[32];
    for (int mode = 0; mode < 8; mode++) {
        uint32_t mx = 0x1f80u | ((uint32_t)(mode & 3) << 13) |
                      ((uint32_t)((mode >> 2) & 1) << 15);
        for (int s = 0; s < n_spec; s++) {
            for (int k = 0; k < 32; k++) {
                float base = 1.25f + (float)k * 0.125f;
                float yv = -2.0f + (float)k * 0.25f;
                float zv = 0.5f + (float)k * 0.0625f;
                float mv = 0.75f + (float)(k & 7) * 0.125f;
                memcpy(&px_buf[k], &base, 4);
                memcpy(&py_buf[k], &yv, 4);
                memcpy(&pz_buf[k], &zv, 4);
                memcpy(&mass_buf[k], &mv, 4);
            }
            // Inject special value mid-loop (trip 17) into px (or mass for min_normal underflow).
            int pos = 17;
            if (s == 3) mass_buf[pos] = special_f32[s];
            else px_buf[pos] = special_f32[s];
            uint32_t eps = (s == 9) ? 0x00000000u : 0x3c23d70au;
            uint32_t init_ayz[4] = {0, 0x80000000u, 0x3f800000u, 0xbf800000u};
            uint32_t ox6[4], ox3[4], ox11[4], omx;
            uint64_t top;
            run_nbody_kernel((const float *)px_buf, (const float *)py_buf,
                             (const float *)pz_buf, (const float *)mass_buf,
                             mx, 0u, init_ayz, eps, ox6, ox3, ox11, &omx, &top);
            printf("FPLOOP NB %02d %02d %08x %08x %08x %08x %08x %08x %08x %08x %08x %016llx\n",
                   mode, s, omx, ox6[0], ox6[1], ox6[2], ox6[3],
                   ox3[0], ox3[1], ox3[2], ox3[3], (unsigned long long)top);
        }
    }

    // 2. Page-boundary fault tests on each of the 4 streams (px, py, pz, mass).
    // Place the target stream so trip `edge` (between 8 and 24) lands at pages + 4096.
    for (unsigned stream = 0; stream < 4; stream++) {
        for (unsigned edge = 8; edge <= 24; edge += 4) {
            fault_count = 0;
            fault_stream = stream;
            fault_edge = edge * 4;
            seed_x87_ok = 0;
            fault_ax_bits = 0;
            for (int i = 0; i < 4; i++) fault_ayz_bits[i] = 0;

            float *other[4];
            for (int k = 0; k < 32; k++) {
                float base = 1.5f + (float)k * 0.125f;
                float yv = -1.75f + (float)k * 0.25f;
                float zv = 0.75f + (float)k * 0.0625f;
                float mv = 0.5f + (float)(k & 7) * 0.125f;
                memcpy(&px_buf[k], &base, 4);
                memcpy(&py_buf[k], &yv, 4);
                memcpy(&pz_buf[k], &zv, 4);
                memcpy(&mass_buf[k], &mv, 4);
            }
            float *straddling = (float *)(pages + 4096 - edge * 4);
            for (int k = 0; k < 32; k++) {
                straddling[k] = 2.0f + (float)k * 0.125f;
            }
            other[0] = (float *)px_buf;
            other[1] = (float *)py_buf;
            other[2] = (float *)pz_buf;
            other[3] = (float *)mass_buf;
            other[stream] = straddling;

            protect(1);
            uint32_t init_ayz[4] = {0, 0, 0, 0};
            uint32_t ox6[4], ox3[4], ox11[4], omx;
            uint64_t top;
            run_nbody_kernel(other[0], other[1], other[2], other[3],
                             0x1f80u, 0u, init_ayz, 0x3c23d70au,
                             ox6, ox3, ox11, &omx, &top);
            if (fault_count != 1 || !seed_x87_ok) fail(60);
            printf("FPLOOP FLT %u %u %08x %08x %08x %08x %08x %08x %08x\n",
                   stream, edge, omx, fault_ax_bits, fault_ayz_bits[0], fault_ayz_bits[1],
                   ox6[0], ox3[0], ox3[1]);
        }
    }

    // 3. f64 dot-product kernel across all 16 MXCSR modes + edge injections.
    const uint64_t special_f64[] = {
        0x3ff0000000000000ULL, // 1.0
        0x0000000000000001ULL, // smallest +subnormal
        0x0010000000000000ULL, // min normal (underflow product with 0.5)
        0x7fefffffffffffffULL, // max normal
        0x7ff8123456789abcULL, // qNaN
        0x7ff0000000000001ULL, // sNaN
        0x7ff0000000000000ULL, // +Inf
        0x8000000000000000ULL, // -0.0
    };
    double a64[24], b64[24];
    for (int mode = 0; mode < 16; mode++) {
        uint32_t mx = 0x1f84u | ((uint32_t)(mode & 3) << 13) |
                      ((uint32_t)((mode >> 2) & 1) << 15) |
                      ((uint32_t)((mode >> 3) & 1) << 6);
        for (int s = 0; s < 8; s++) {
            for (int k = 0; k < 24; k++) {
                a64[k] = 1.25 + (double)k * 0.125;
                b64[k] = 0.5 + (double)(k & 3) * 0.25;
            }
            memcpy(&a64[13], &special_f64[s], 8);
            if (s == 2) b64[13] = 0.5; // min_normal * 0.5 -> exact subnormal!
            uint64_t out[2];
            uint32_t omx;
            run_dot64_kernel(a64, b64, 24, mx, 0ULL, out, &omx);
            printf("FPLOOP DOT %02d %02d %08x %016llx %016llx\n",
                   mode, s, omx, (unsigned long long)out[0], (unsigned long long)out[1]);
        }
    }
    return 0;
}
