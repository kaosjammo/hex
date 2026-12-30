#include <windows.h>
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

#ifndef PF_XSAVE_ENABLED
#define PF_XSAVE_ENABLED 17
#endif
#ifndef PF_AVX_INSTRUCTIONS_AVAILABLE
#define PF_AVX_INSTRUCTIONS_AVAILABLE 39
#endif
#ifndef PF_AVX2_INSTRUCTIONS_AVAILABLE
#define PF_AVX2_INSTRUCTIONS_AVAILABLE 40
#endif

static void fail(const char *msg, uint64_t a, uint64_t b) {
    fprintf(stderr, "FAIL: %s (got=0x%llx want=0x%llx)\n",
            msg, (unsigned long long)a, (unsigned long long)b);
    ExitProcess(1);
}

static void cpuidex(uint32_t leaf, uint32_t sub, uint32_t out[4]) {
    __asm__ __volatile__(
        "cpuid"
        : "=a"(out[0]), "=b"(out[1]), "=c"(out[2]), "=d"(out[3])
        : "a"(leaf), "c"(sub)
    );
}

static uint64_t xgetbv0(void) {
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    return ((uint64_t)hi << 32) | lo;
}

static void test_cpuid_and_xgetbv(void) {
    uint32_t r[4];
    cpuidex(0, 0, r);
    if (r[0] < 0x0d) fail("cpuid max leaf", r[0], 0x0d);

    cpuidex(1, 0, r);
    uint32_t need_ecx1 =
        (1u << 12) | (1u << 26) | (1u << 27) | (1u << 28) | (1u << 29); // FMA|XSAVE|OSXSAVE|AVX|F16C
    if ((r[2] & need_ecx1) != need_ecx1) fail("cpuid(1).ecx AVX/FMA/XSAVE/F16C", r[2], need_ecx1);

    cpuidex(7, 0, r);
    uint32_t need_ebx7 = (1u << 3) | (1u << 5) | (1u << 8) | (1u << 19); // BMI1|AVX2|BMI2|ADX
    if ((r[1] & need_ebx7) != need_ebx7) fail("cpuid(7,0).ebx AVX2/BMI/ADX", r[1], need_ebx7);

    cpuidex(0x0d, 0, r);
    if (r[0] != 7 || r[1] != 0x340 || r[2] != 0x340 || r[3] != 0)
        fail("cpuid(0x0d,0)", ((uint64_t)r[1] << 32) | r[0], (0x340ull << 32) | 7ull);

    cpuidex(0x0d, 1, r);
    if ((r[0] & 3u) != 3u || r[1] != 0x340 || r[2] != 0 || r[3] != 0)
        fail("cpuid(0x0d,1)", ((uint64_t)r[1] << 32) | r[0], (0x340ull << 32) | 3ull);

    cpuidex(0x0d, 2, r);
    if (r[0] != 0x100 || r[1] != 0x240 || r[2] != 0 || r[3] != 0)
        fail("cpuid(0x0d,2)", ((uint64_t)r[1] << 32) | r[0], (0x240ull << 32) | 0x100ull);

    uint64_t xcr0 = xgetbv0();
    if (xcr0 != 7) fail("xgetbv(0)", xcr0, 7);

    if (!IsProcessorFeaturePresent(PF_XSAVE_ENABLED)) fail("PF_XSAVE", 0, 1);
    if (!IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE)) fail("PF_AVX", 0, 1);
    if (!IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE)) fail("PF_AVX2", 0, 1);
}

static void test_xsave_roundtrip(void) {
    __attribute__((aligned(64))) uint8_t area[1024];
    __attribute__((aligned(32))) uint64_t src[16][4];
    __attribute__((aligned(32))) uint64_t dst[16][4];

    for (int r = 0; r < 16; r++) {
        for (int k = 0; k < 4; k++) {
            src[r][k] = 0x1111000000000001ull * (uint64_t)(r + 1)
                      ^ (0x0123456789abcdefull * (uint64_t)(k + 1));
        }
    }

    for (int mode = 0; mode < 3; mode++) {
        memset(area, 0, sizeof(area));
        memset(dst, 0, sizeof(dst));
        uint64_t *sptr = &src[0][0];
        uint64_t *dptr = &dst[0][0];
        uint8_t *aptr = area;

        __asm__ __volatile__(
            "vmovdqu 0x000(%[s]), %%ymm0\n\t"
            "vmovdqu 0x020(%[s]), %%ymm1\n\t"
            "vmovdqu 0x040(%[s]), %%ymm2\n\t"
            "vmovdqu 0x060(%[s]), %%ymm3\n\t"
            "vmovdqu 0x080(%[s]), %%ymm4\n\t"
            "vmovdqu 0x0a0(%[s]), %%ymm5\n\t"
            "vmovdqu 0x0c0(%[s]), %%ymm6\n\t"
            "vmovdqu 0x0e0(%[s]), %%ymm7\n\t"
            "vmovdqu 0x100(%[s]), %%ymm8\n\t"
            "vmovdqu 0x120(%[s]), %%ymm9\n\t"
            "vmovdqu 0x140(%[s]), %%ymm10\n\t"
            "vmovdqu 0x160(%[s]), %%ymm11\n\t"
            "vmovdqu 0x180(%[s]), %%ymm12\n\t"
            "vmovdqu 0x1a0(%[s]), %%ymm13\n\t"
            "vmovdqu 0x1c0(%[s]), %%ymm14\n\t"
            "vmovdqu 0x1e0(%[s]), %%ymm15\n\t"
            "mov $7, %%eax\n\t"
            "xor %%edx, %%edx\n\t"
            "cmp $0, %[m]\n\t"
            "je 1f\n\t"
            "cmp $1, %[m]\n\t"
            "je 2f\n\t"
            "xsavec (%[a])\n\t"
            "jmp 3f\n\t"
            "1: xsave (%[a])\n\t"
            "jmp 3f\n\t"
            "2: xsaveopt (%[a])\n\t"
            "3:\n\t"
            "vzeroall\n\t"
            "mov $7, %%eax\n\t"
            "xor %%edx, %%edx\n\t"
            "xrstor (%[a])\n\t"
            "vmovdqu %%ymm0,  0x000(%[d])\n\t"
            "vmovdqu %%ymm1,  0x020(%[d])\n\t"
            "vmovdqu %%ymm2,  0x040(%[d])\n\t"
            "vmovdqu %%ymm3,  0x060(%[d])\n\t"
            "vmovdqu %%ymm4,  0x080(%[d])\n\t"
            "vmovdqu %%ymm5,  0x0a0(%[d])\n\t"
            "vmovdqu %%ymm6,  0x0c0(%[d])\n\t"
            "vmovdqu %%ymm7,  0x0e0(%[d])\n\t"
            "vmovdqu %%ymm8,  0x100(%[d])\n\t"
            "vmovdqu %%ymm9,  0x120(%[d])\n\t"
            "vmovdqu %%ymm10, 0x140(%[d])\n\t"
            "vmovdqu %%ymm11, 0x160(%[d])\n\t"
            "vmovdqu %%ymm12, 0x180(%[d])\n\t"
            "vmovdqu %%ymm13, 0x1a0(%[d])\n\t"
            "vmovdqu %%ymm14, 0x1c0(%[d])\n\t"
            "vmovdqu %%ymm15, 0x1e0(%[d])\n\t"
            "vzeroupper\n\t"
            :
            : [s]"r"(sptr), [d]"r"(dptr), [a]"r"(aptr), [m]"r"(mode)
            : "rax", "rdx", "memory",
              "ymm0","ymm1","ymm2","ymm3","ymm4","ymm5","ymm6","ymm7",
              "ymm8","ymm9","ymm10","ymm11","ymm12","ymm13","ymm14","ymm15"
        );

        for (int r = 0; r < 16; r++) {
            for (int k = 0; k < 4; k++) {
                if (dst[r][k] != src[r][k]) {
                    fail("xsave/xrstor mismatch", dst[r][k], src[r][k]);
                }
            }
        }
        uint64_t xcomp_bv = 0;
        memcpy(&xcomp_bv, area + 0x208, 8);
        if (mode == 2 && (xcomp_bv & (1ull << 63)) == 0) {
            fail("xsavec compacted bit missing", xcomp_bv, 1ull << 63);
        }
    }

    // Verify XRSTOR with XSTATE_BV bit 2 clear zeroes ymm_hi while restoring xmm0..15.
    memset(area, 0, sizeof(area));
    uint64_t xbv = 2; // SSE only
    memcpy(area + 0x200, &xbv, 8);
    uint32_t mx = 0x1f80;
    memcpy(area + 0x18, &mx, 4);
    for (int r = 0; r < 16; r++) {
        memcpy(area + 0xa0 + r * 16, &src[r][0], 16);
    }
    memset(dst, 0xff, sizeof(dst));
    __asm__ __volatile__(
        "vmovdqu 0x000(%[s]), %%ymm0\n\t"
        "vmovdqu 0x0e0(%[s]), %%ymm7\n\t"
        "mov $7, %%eax\n\t"
        "xor %%edx, %%edx\n\t"
        "xrstor (%[a])\n\t"
        "vmovdqu %%ymm0, 0x000(%[d])\n\t"
        "vmovdqu %%ymm7, 0x0e0(%[d])\n\t"
        "vzeroupper\n\t"
        :
        : [s]"r"(&src[0][0]), [d]"r"(&dst[0][0]), [a]"r"(area)
        : "rax", "rdx", "memory",
          "ymm0","ymm1","ymm2","ymm3","ymm4","ymm5","ymm6","ymm7",
          "ymm8","ymm9","ymm10","ymm11","ymm12","ymm13","ymm14","ymm15"
    );
    if (dst[0][0] != src[0][0] || dst[0][1] != src[0][1] || dst[0][2] != 0 || dst[0][3] != 0)
        fail("xrstor init-ymm0", dst[0][2], 0);
    if (dst[7][0] != src[7][0] || dst[7][1] != src[7][1] || dst[7][2] != 0 || dst[7][3] != 0)
        fail("xrstor init-ymm7", dst[7][2], 0);
}

static void test_fault_suppressed_maskmov_gather(void) {
    // Masked load/store on NULL with zero mask must NEVER fault.
    __m256i zmask = _mm256_setzero_si256();
    __m256i v = _mm256_maskload_epi32((const int *)0, zmask);
    if (_mm256_movemask_epi8(v) != 0) fail("maskload NULL nonzero", 1, 0);
    _mm256_maskstore_epi32((int *)0, zmask, _mm256_set1_epi32(0x12345678));

    __m256 fz = _mm256_maskload_ps((const float *)0, zmask);
    if (_mm256_movemask_ps(fz) != 0) fail("maskload_ps NULL nonzero", 1, 0);
    _mm256_maskstore_ps((float *)0, zmask, _mm256_set1_ps(1.0f));

    // Gather on NULL with zero mask must NEVER fault and preserve src!
    __m256i src = _mm256_setr_epi32(10, 20, 30, 40, 50, 60, 70, 80);
    __m256i idx = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
    __m256i g0 = _mm256_mask_i32gather_epi32(src, (const int *)0, idx, zmask, 4);
    int out[8];
    _mm256_storeu_si256((__m256i *)out, g0);
    for (int i = 0; i < 8; i++) {
        if (out[i] != (i + 1) * 10) fail("gather zero-mask preserve", out[i], (i + 1) * 10);
    }

    // Mixed mask gather: inactive lanes have wild huge indices; active lanes hit valid table!
    int table[16];
    for (int i = 0; i < 16; i++) table[i] = 1000 + i * 7;
    __m256i midx = _mm256_setr_epi32(0x3fffffff, 3, -0x3fffffff, 11, 0x2fffffff, 7, -0x2fffffff, 15);
    __m256i mmask = _mm256_setr_epi32(0, -1, 0, -1, 0, -1, 0, -1);
    __m256i g1 = _mm256_mask_i32gather_epi32(src, table, midx, mmask, 4);
    _mm256_storeu_si256((__m256i *)out, g1);
    int want[8] = {10, table[3], 30, table[11], 50, table[7], 70, table[15]};
    for (int i = 0; i < 8; i++) {
        if (out[i] != want[i]) fail("gather mixed-mask", out[i], want[i]);
    }
}

static void test_avx2_fma3_kernel(void) {
    // Variable shifts + vpermd + vpmovsx + vfmaddsub + vrcpps/vrsqrtps relative accuracy.
    __m256i a = _mm256_setr_epi32(1, -2, 0x12345678, -100, 7, 8, 9, 10);
    __m256i s = _mm256_setr_epi32(1, 2, 4, 3, 0, 31, 32, 5);
    __m256i l = _mm256_sllv_epi32(a, s);
    __m256i r = _mm256_srav_epi32(a, s);
    __m256i p = _mm256_permutevar8x32_epi32(_mm256_xor_si256(l, r),
                                            _mm256_setr_epi32(7, 6, 5, 4, 3, 2, 1, 0));
    int got[8];
    _mm256_storeu_si256((__m256i *)got, p);
    int av[8] = {1, -2, 0x12345678, -100, 7, 8, 9, 10};
    int sv[8] = {1, 2, 4, 3, 0, 31, 32, 5};
    for (int i = 0; i < 8; i++) {
        int j = 7 - i;
        uint32_t lv = sv[j] >= 32 ? 0u : ((uint32_t)av[j] << sv[j]);
        int32_t rv = sv[j] >= 32 ? (av[j] < 0 ? -1 : 0) : (av[j] >> sv[j]);
        int32_t exp = (int32_t)(lv ^ (uint32_t)rv);
        if (got[i] != exp) fail("avx2 var-shift+vpermd", (uint32_t)got[i], (uint32_t)exp);
    }

    // VFMADDSUB231PS + VRCPPS + VRSQRTPS within Intel 1.5*2^-12 bound.
    __m256 fa = _mm256_setr_ps(1.5f, 2.5f, 3.5f, 4.5f, 5.5f, 6.5f, 7.5f, 8.5f);
    __m256 fb = _mm256_setr_ps(2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f);
    __m256 fc = _mm256_setr_ps(0.5f, 0.25f, 0.75f, 1.25f, 1.5f, 1.75f, 2.0f, 2.25f);
    __m256 fm = _mm256_fmaddsub_ps(fa, fb, fc);
    float fgot[8];
    _mm256_storeu_ps(fgot, fm);
    float avf[8] = {1.5f, 2.5f, 3.5f, 4.5f, 5.5f, 6.5f, 7.5f, 8.5f};
    float bvf[8] = {2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f};
    float cvf[8] = {0.5f, 0.25f, 0.75f, 1.25f, 1.5f, 1.75f, 2.0f, 2.25f};
    for (int i = 0; i < 8; i++) {
        float exp = (i & 1) ? fmaf(avf[i], bvf[i], cvf[i]) : fmaf(avf[i], bvf[i], -cvf[i]);
        if (fgot[i] != exp) fail("vfmaddsub_ps", i, 0);
    }

    __m256 rcp = _mm256_rcp_ps(fa);
    __m256 rsq = _mm256_rsqrt_ps(fa);
    float rg[8], sg[8];
    _mm256_storeu_ps(rg, rcp);
    _mm256_storeu_ps(sg, rsq);
    for (int i = 0; i < 8; i++) {
        float er = fabsf(rg[i] - 1.0f / avf[i]) * avf[i];
        float es = fabsf(sg[i] - 1.0f / sqrtf(avf[i])) * sqrtf(avf[i]);
        if (er > 0.0004f) fail("vrcpps accuracy", i, 0);
        if (es > 0.0004f) fail("vrsqrtps accuracy", i, 0);
    }
}

// SEH / VEH 256-bit YMM preservation & modification test.
typedef BOOL (WINAPI *PFN_GetXStateFeaturesMask)(PCONTEXT, PDWORD64);
typedef PVOID (WINAPI *PFN_LocateXStateFeature)(PCONTEXT, DWORD, PDWORD);

static volatile int g_veh_hits = 0;
static volatile int g_veh_xstate_ok = 0;
static uint64_t g_want_ymm_hi[16][2];
static uint64_t g_xor_patch[2] = { 0x5555aaaa12345678ull, 0xdeadbeefcafebabeull };

extern char avx_fault_insn[];
extern char avx_resume_insn[];

static LONG CALLBACK veh_ymm_handler(EXCEPTION_POINTERS *ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if ((uintptr_t)ep->ContextRecord->Rip != (uintptr_t)avx_fault_insn) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    g_veh_hits++;

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_GetXStateFeaturesMask pGetMask =
        (PFN_GetXStateFeaturesMask)GetProcAddress(k32, "GetXStateFeaturesMask");
    PFN_LocateXStateFeature pLocate =
        (PFN_LocateXStateFeature)GetProcAddress(k32, "LocateXStateFeature");

    if (pGetMask && pLocate) {
        DWORD64 mask = 0;
        DWORD len = 0;
        if (pGetMask(ep->ContextRecord, &mask) && (mask & 4ull)) {
            uint64_t (*ymm_hi)[2] = (uint64_t (*)[2])pLocate(ep->ContextRecord, 2, &len);
            if (ymm_hi && len >= 256) {
                int ok = 1;
                for (int r = 6; r < 16; r++) {
                    if (ymm_hi[r][0] != g_want_ymm_hi[r][0] ||
                        ymm_hi[r][1] != g_want_ymm_hi[r][1]) {
                        fprintf(stderr, "VEH YMM_HI[%d] mismatch: got=(%llx,%llx) want=(%llx,%llx)\n",
                                r,
                                (unsigned long long)ymm_hi[r][0],
                                (unsigned long long)ymm_hi[r][1],
                                (unsigned long long)g_want_ymm_hi[r][0],
                                (unsigned long long)g_want_ymm_hi[r][1]);
                        ok = 0;
                    }
                }
                if (ok) {
                    // Mutate YMM7 high 128 bits inside the handler to prove full round-trip back to guest!
                    ymm_hi[7][0] ^= g_xor_patch[0];
                    ymm_hi[7][1] ^= g_xor_patch[1];
                    g_veh_xstate_ok = 1;
                }
            }
        }
    }

    ep->ContextRecord->Rip = (DWORD64)(uintptr_t)avx_resume_insn;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_seh_ymm_preservation(void) {
    __attribute__((aligned(32))) uint64_t init[16][4];
    __attribute__((aligned(32))) uint64_t after[16][4];
    memset(after, 0, sizeof(after));
    for (int r = 0; r < 16; r++) {
        for (int k = 0; k < 4; k++) {
            init[r][k] = 0xa500000000000001ull * (uint64_t)(r + 3)
                       + 0x0001000200030004ull * (uint64_t)(k + 1);
        }
        g_want_ymm_hi[r][0] = init[r][2];
        g_want_ymm_hi[r][1] = init[r][3];
    }

    PVOID h = AddVectoredExceptionHandler(1, veh_ymm_handler);
    if (!h) fail("AddVectoredExceptionHandler", 0, 1);

    __asm__ __volatile__(
        "vmovdqu 0x0c0(%[in]), %%ymm6\n\t"
        "vmovdqu 0x0e0(%[in]), %%ymm7\n\t"
        "vmovdqu 0x100(%[in]), %%ymm8\n\t"
        "vmovdqu 0x120(%[in]), %%ymm9\n\t"
        "vmovdqu 0x140(%[in]), %%ymm10\n\t"
        "vmovdqu 0x160(%[in]), %%ymm11\n\t"
        "vmovdqu 0x180(%[in]), %%ymm12\n\t"
        "vmovdqu 0x1a0(%[in]), %%ymm13\n\t"
        "vmovdqu 0x1c0(%[in]), %%ymm14\n\t"
        "vmovdqu 0x1e0(%[in]), %%ymm15\n\t"
        "xor %%eax, %%eax\n\t"
        ".global avx_fault_insn\n\t"
        "avx_fault_insn:\n\t"
        "mov (%%rax), %%eax\n\t"
        ".global avx_resume_insn\n\t"
        "avx_resume_insn:\n\t"
        "vmovdqu %%ymm6,  0x0c0(%[out])\n\t"
        "vmovdqu %%ymm7,  0x0e0(%[out])\n\t"
        "vmovdqu %%ymm8,  0x100(%[out])\n\t"
        "vmovdqu %%ymm9,  0x120(%[out])\n\t"
        "vmovdqu %%ymm10, 0x140(%[out])\n\t"
        "vmovdqu %%ymm11, 0x160(%[out])\n\t"
        "vmovdqu %%ymm12, 0x180(%[out])\n\t"
        "vmovdqu %%ymm13, 0x1a0(%[out])\n\t"
        "vmovdqu %%ymm14, 0x1c0(%[out])\n\t"
        "vmovdqu %%ymm15, 0x1e0(%[out])\n\t"
        "vzeroupper\n\t"
        :
        : [in]"r"(&init[0][0]), [out]"r"(&after[0][0])
        : "rax", "memory",
          "ymm6","ymm7","ymm8","ymm9","ymm10","ymm11","ymm12","ymm13","ymm14","ymm15"
    );

    RemoveVectoredExceptionHandler(h);

    if (g_veh_hits != 1) fail("veh_hits", g_veh_hits, 1);
    if (g_veh_xstate_ok != 1) fail("veh_xstate_ok", g_veh_xstate_ok, 1);

    for (int r = 6; r < 16; r++) {
        for (int k = 0; k < 4; k++) {
            uint64_t exp = init[r][k];
            if (r == 7 && k >= 2) exp ^= g_xor_patch[k - 2];
            if (after[r][k] != exp) {
                fprintf(stderr, "Post-VEH YMM%d[%d] mismatch!\n", r, k);
                fail("post-veh ymm", after[r][k], exp);
            }
        }
    }
}

// Page-crossing 256-bit #PF SEH precision + dead-flags VPTEST #PF + XRSTOR RFBM=4 tests.
static volatile uintptr_t g_expect_fault_rip = 0;
static volatile uintptr_t g_resume_fault_rip = 0;
static volatile int g_precise_hits = 0;
static volatile int g_precise_ok = 0;
static uint64_t g_pre_xmm[16][2];
static uint64_t g_pre_ymm_hi[16][2];

static LONG CALLBACK veh_precise_handler(EXCEPTION_POINTERS *ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if ((uintptr_t)ep->ContextRecord->Rip != g_expect_fault_rip) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    g_precise_hits++;

    // Verify YMM6 (dst), XMM12, and XMM13 are 100% unmodified in SEH context on page-crossing #PF!
    int ok = 1;
    uint64_t (*xmms)[2] = (uint64_t (*)[2])&ep->ContextRecord->Xmm0;
    for (int idx = 0; idx < 3; idx++) {
        int r = (idx == 0) ? 6 : (idx == 1 ? 12 : 13);
        if (xmms[r][0] != g_pre_xmm[r][0] || xmms[r][1] != g_pre_xmm[r][1]) {
            fprintf(stderr, "Precise #PF XMM%d corrupted: got=(%llx,%llx) want=(%llx,%llx)\n",
                    r, (unsigned long long)xmms[r][0], (unsigned long long)xmms[r][1],
                    (unsigned long long)g_pre_xmm[r][0], (unsigned long long)g_pre_xmm[r][1]);
            ok = 0;
        }
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_GetXStateFeaturesMask pGetMask =
        (PFN_GetXStateFeaturesMask)GetProcAddress(k32, "GetXStateFeaturesMask");
    PFN_LocateXStateFeature pLocate =
        (PFN_LocateXStateFeature)GetProcAddress(k32, "LocateXStateFeature");
    if (pGetMask && pLocate) {
        DWORD64 mask = 0;
        DWORD len = 0;
        if (pGetMask(ep->ContextRecord, &mask) && (mask & 4ull)) {
            uint64_t (*ymm_hi)[2] = (uint64_t (*)[2])pLocate(ep->ContextRecord, 2, &len);
            if (ymm_hi && len >= 256) {
                for (int idx = 0; idx < 3; idx++) {
                    int r = (idx == 0) ? 6 : (idx == 1 ? 12 : 13);
                    if (ymm_hi[r][0] != g_pre_ymm_hi[r][0] || ymm_hi[r][1] != g_pre_ymm_hi[r][1]) {
                        fprintf(stderr, "Precise #PF YMM_HI%d corrupted!\n", r);
                        ok = 0;
                    }
                }
            }
        }
    }
    if (ok) g_precise_ok++;
    ep->ContextRecord->Rip = (DWORD64)g_resume_fault_rip;
    return EXCEPTION_CONTINUE_EXECUTION;
}

extern char pf_vaddsub_insn[];
extern char pf_vaddsub_done[];
extern char pf_vround_insn[];
extern char pf_vround_done[];
extern char pf_vcvtpd_insn[];
extern char pf_vcvtpd_done[];
extern char pf_vmaskmov_insn[];
extern char pf_vmaskmov_done[];
extern char pf_vptest_dead_insn[];
extern char pf_vptest_dead_done[];

static void test_page_crossing_seh_and_xrstor_rfbm4(void) {
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pages) fail("VirtualAlloc 2 pages", 0, 1);
    DWORD oldp = 0;
    if (!VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp)) fail("VirtualProtect NOACCESS", 0, 1);
    uint8_t *cross = pages + 4096 - 16; // [cross+0..16] valid, [cross+16..32] NOACCESS!
    memset(cross, 0x3f, 16);

    __attribute__((aligned(32))) uint64_t init[16][4];
    for (int r = 0; r < 16; r++) {
        for (int k = 0; k < 4; k++) {
            init[r][k] = 0xc300000000000001ull * (uint64_t)(r + 1)
                       ^ (0x0f0e0d0c0b0a0908ull * (uint64_t)(k + 1));
        }
        g_pre_xmm[r][0] = init[r][0];
        g_pre_xmm[r][1] = init[r][1];
        g_pre_ymm_hi[r][0] = init[r][2];
        g_pre_ymm_hi[r][1] = init[r][3];
    }
    // Set sign bits in ymm13 so vpmaskmovd accesses both low and high halves!
    init[13][0] = 0x8000000080000000ull;
    init[13][1] = 0x8000000080000000ull;
    init[13][2] = 0x8000000080000000ull;
    init[13][3] = 0x8000000080000000ull;
    g_pre_xmm[13][0] = init[13][0];
    g_pre_xmm[13][1] = init[13][1];
    g_pre_ymm_hi[13][0] = init[13][2];
    g_pre_ymm_hi[13][1] = init[13][3];

    PVOID h = AddVectoredExceptionHandler(1, veh_precise_handler);
    if (!h) fail("AddVectoredExceptionHandler precise", 0, 1);

    // 1. 256-bit vaddsubps ymm6, ymm1, [cross]
    g_expect_fault_rip = (uintptr_t)pf_vaddsub_insn;
    g_resume_fault_rip = (uintptr_t)pf_vaddsub_done;
    __asm__ __volatile__(
        "vmovdqu 0x0c0(%[in]), %%ymm6\n\t"
        "vmovdqu 0x180(%[in]), %%ymm12\n\t"
        "vmovdqu 0x1a0(%[in]), %%ymm13\n\t"
        ".global pf_vaddsub_insn\n\t"
        "pf_vaddsub_insn:\n\t"
        "vaddsubps (%[p]), %%ymm1, %%ymm6\n\t"
        ".global pf_vaddsub_done\n\t"
        "pf_vaddsub_done:\n\t"
        "vzeroupper\n\t"
        : : [in]"r"(&init[0][0]), [p]"r"(cross)
        : "memory", "ymm1", "ymm6", "ymm12", "ymm13"
    );

    // 2. 256-bit vroundps ymm6, [cross], 1 (report_pe=1)
    g_expect_fault_rip = (uintptr_t)pf_vround_insn;
    g_resume_fault_rip = (uintptr_t)pf_vround_done;
    __asm__ __volatile__(
        "vmovdqu 0x0c0(%[in]), %%ymm6\n\t"
        "vmovdqu 0x180(%[in]), %%ymm12\n\t"
        "vmovdqu 0x1a0(%[in]), %%ymm13\n\t"
        ".global pf_vround_insn\n\t"
        "pf_vround_insn:\n\t"
        "vroundps $1, (%[p]), %%ymm6\n\t"
        ".global pf_vround_done\n\t"
        "pf_vround_done:\n\t"
        "vzeroupper\n\t"
        : : [in]"r"(&init[0][0]), [p]"r"(cross)
        : "memory", "ymm6", "ymm12", "ymm13"
    );

    // 3. 256-bit vcvttpd2dq xmm6, ymmword ptr [cross]
    g_expect_fault_rip = (uintptr_t)pf_vcvtpd_insn;
    g_resume_fault_rip = (uintptr_t)pf_vcvtpd_done;
    __asm__ __volatile__(
        "vmovdqu 0x0c0(%[in]), %%ymm6\n\t"
        "vmovdqu 0x180(%[in]), %%ymm12\n\t"
        "vmovdqu 0x1a0(%[in]), %%ymm13\n\t"
        ".global pf_vcvtpd_insn\n\t"
        "pf_vcvtpd_insn:\n\t"
        "vcvttpd2dqy (%[p]), %%xmm6\n\t"
        ".global pf_vcvtpd_done\n\t"
        "pf_vcvtpd_done:\n\t"
        "vzeroupper\n\t"
        : : [in]"r"(&init[0][0]), [p]"r"(cross)
        : "memory", "ymm6", "ymm12", "ymm13"
    );

    // 4. 256-bit vpmaskmovd ymm6, ymm13, [cross] (active lanes in both halves!)
    g_expect_fault_rip = (uintptr_t)pf_vmaskmov_insn;
    g_resume_fault_rip = (uintptr_t)pf_vmaskmov_done;
    __asm__ __volatile__(
        "vmovdqu 0x0c0(%[in]), %%ymm6\n\t"
        "vmovdqu 0x180(%[in]), %%ymm12\n\t"
        "vmovdqu 0x1a0(%[in]), %%ymm13\n\t"
        ".global pf_vmaskmov_insn\n\t"
        "pf_vmaskmov_insn:\n\t"
        "vpmaskmovd (%[p]), %%ymm13, %%ymm6\n\t"
        ".global pf_vmaskmov_done\n\t"
        "pf_vmaskmov_done:\n\t"
        "vzeroupper\n\t"
        : : [in]"r"(&init[0][0]), [p]"r"(cross)
        : "memory", "ymm6", "ymm12", "ymm13"
    );

    // 5. Dead-flags VPTEST ymm6, [cross] followed immediately by `xor eax, eax` (must STILL #PF!)
    g_expect_fault_rip = (uintptr_t)pf_vptest_dead_insn;
    g_resume_fault_rip = (uintptr_t)pf_vptest_dead_done;
    __asm__ __volatile__(
        "vmovdqu 0x0c0(%[in]), %%ymm6\n\t"
        "vmovdqu 0x180(%[in]), %%ymm12\n\t"
        "vmovdqu 0x1a0(%[in]), %%ymm13\n\t"
        ".global pf_vptest_dead_insn\n\t"
        "pf_vptest_dead_insn:\n\t"
        "vptest (%[p]), %%ymm6\n\t"
        "xor %%eax, %%eax\n\t"
        ".global pf_vptest_dead_done\n\t"
        "pf_vptest_dead_done:\n\t"
        "vzeroupper\n\t"
        : : [in]"r"(&init[0][0]), [p]"r"(cross)
        : "rax", "cc", "memory", "ymm6", "ymm12", "ymm13"
    );

    RemoveVectoredExceptionHandler(h);
    VirtualFree(pages, 0, MEM_RELEASE);

    if (g_precise_hits != 5) fail("precise_pf_hits", g_precise_hits, 5);
    if (g_precise_ok != 5) fail("precise_pf_ok", g_precise_ok, 5);

    // 6. Verify XRSTOR with RFBM=4 restores MXCSR even when RFBM[1]==0!
    __attribute__((aligned(64))) uint8_t area[1024];
    memset(area, 0, sizeof(area));
    uint32_t saved_mx = 0x3f80; // round-down
    uint32_t clobber_mx = 0x5f80; // round-up
    uint32_t got_mx = 0;
    uint64_t xbv = 4; // AVX component present
    memcpy(area + 0x18, &saved_mx, 4);
    memcpy(area + 0x200, &xbv, 8);
    __asm__ __volatile__(
        "vldmxcsr %[clob]\n\t"
        "mov $4, %%eax\n\t"
        "xor %%edx, %%edx\n\t"
        "xrstor (%[a])\n\t"
        "vstmxcsr %[out]\n\t"
        "vldmxcsr %[def]\n\t"
        "vzeroupper\n\t"
        : [out]"=m"(got_mx)
        : [clob]"m"(clobber_mx), [a]"r"(area), [def]"m"((uint32_t){0x1f80})
        : "rax", "rdx", "memory"
    );
    if (got_mx != saved_mx) fail("xrstor RFBM=4 MXCSR", got_mx, saved_mx);
}

static void test_f16c_and_adx(void) {
    // F16C 256-bit roundtrip: 8 half-floats -> 8 f32 -> 8 half-floats (RN)
    __attribute__((aligned(32))) uint16_t h_in[8] = {
        0x0000, 0x8000, 0x3c00, 0xc000, 0x3e00, 0x0001, 0x7c00, 0xfc00
    };
    __attribute__((aligned(32))) float f_mid[8] = {0};
    __attribute__((aligned(32))) uint16_t h_out[8] = {0};
    __asm__ __volatile__(
        "vcvtph2ps (%[hi]), %%ymm0\n\t"
        "vmovups %%ymm0, (%[fm])\n\t"
        "vcvtps2ph $0, %%ymm0, (%[ho])\n\t"
        "vzeroupper\n\t"
        : : [hi]"r"(h_in), [fm]"r"(f_mid), [ho]"r"(h_out)
        : "memory", "ymm0"
    );
    if (f_mid[2] != 1.0f || f_mid[3] != -2.0f || f_mid[4] != 1.5f) {
        fail("vcvtph2ps f32 values", (uint64_t)f_mid[4], 1);
    }
    for (int i = 0; i < 8; i++) {
        if (h_out[i] != h_in[i]) fail("f16c roundtrip", h_out[i], h_in[i]);
    }
    // ADX dual carry-chain: interleaved ADCX + ADOX preserving orthogonal carry & ZF
    uint64_t a0 = 0xffffffffffffffffull, a1 = 10;
    uint64_t b0 = 0xffffffffffffffffull, b1 = 20;
    uint64_t rflags_out = 0;
    __asm__ __volatile__(
        "xor %%eax, %%eax\n\t" // clears CF=0, OF=0, sets ZF=1
        "adcx %[add0], %[a0]\n\t" // a0 = 0, CF = 1, OF = 0, ZF = 1
        "adox %[add1], %[b0]\n\t" // b0 = 1, OF = 1, CF = 1, ZF = 1
        "adcx %[zero], %[a1]\n\t" // a1 = 11, CF = 0, OF = 1, ZF = 1
        "adox %[zero], %[b1]\n\t" // b1 = 21, OF = 0, CF = 0, ZF = 1
        "pushfq\n\t"
        "popq %[rf]\n\t"
        : [a0]"+r"(a0), [a1]"+r"(a1), [b0]"+r"(b0), [b1]"+r"(b1), [rf]"=r"(rflags_out)
        : [add0]"r"(1ull), [add1]"r"(2ull), [zero]"r"(0ull)
        : "rax", "cc"
    );
    if (a0 != 0 || a1 != 11) fail("adcx chain", a1, 11);
    if (b0 != 1 || b1 != 21) fail("adox chain", b1, 21);
    if ((rflags_out & 0x841ull) != 0x40ull) fail("adx preserved ZF/CF/OF", rflags_out & 0x841ull, 0x40ull);
}

int main(void) {
    test_cpuid_and_xgetbv();
    test_xsave_roundtrip();
    test_fault_suppressed_maskmov_gather();
    test_avx2_fma3_kernel();
    test_seh_ymm_preservation();
    test_page_crossing_seh_and_xrstor_rfbm4();
    test_f16c_and_adx();
    printf("PASS_AVX2_XSAVE_SEH\n");
    return 0;
}
