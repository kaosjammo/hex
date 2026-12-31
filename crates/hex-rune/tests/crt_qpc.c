#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef BOOLEAN (NTAPI *RtlQpcFn)(LARGE_INTEGER *);
typedef int64_t (*QpcWrapFn)(void);
typedef int (*MemcmpFn)(const void *, const void *, size_t);
typedef size_t (*StrlenFn)(const char *);
typedef int (*StrcmpFn)(const char *, const char *);

static void fail(const char *msg, uint64_t a, uint64_t b) {
    printf("FAIL: %s (a=0x%llx b=0x%llx)\n", msg,
           (unsigned long long)a, (unsigned long long)b);
    fflush(stdout);
    ExitProcess(1);
}

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static volatile ULONG_PTR g_veh_rw = 0;
static volatile ULONG_PTR g_veh_addr = 0;
static volatile DWORD64 g_veh_resume_rip = 0;
static volatile DWORD64 g_veh_resume_rsp = 0;
static volatile DWORD64 g_veh_resume_rbp = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep) {
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    g_veh_rw = ep->ExceptionRecord->ExceptionInformation[0];
    g_veh_addr = ep->ExceptionRecord->ExceptionInformation[1];
    ep->ContextRecord->Rip = g_veh_resume_rip;
    ep->ContextRecord->Rsp = g_veh_resume_rsp;
    ep->ContextRecord->Rbp = g_veh_resume_rbp;
    return EXCEPTION_CONTINUE_EXECUTION;
}

__attribute__((noinline))
static int call_expect_av(void *fn, void *arg) {
    int caught = 0;
    g_veh_code = 0;
    g_veh_rw = 99;
    g_veh_addr = 0;
    __asm__ volatile (
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[rip_out]\n\t"
        "movq %%rsp, %[rsp_out]\n\t"
        "movq %%rbp, %[rbp_out]\n\t"
        "movl $1, %[armed]\n\t"
        "subq $0x28, %%rsp\n\t"
        "movq %[arg], %%rcx\n\t"
        "call *%[fn]\n\t"
        "addq $0x28, %%rsp\n\t"
        "movl $0, %[armed]\n\t"
        "jmp 2f\n\t"
        "1:\n\t"
        "movl $1, %[caught]\n\t"
        "2:\n\t"
        : [caught] "+r"(caught),
          [rip_out] "=m"(g_veh_resume_rip),
          [rsp_out] "=m"(g_veh_resume_rsp),
          [rbp_out] "=m"(g_veh_resume_rbp),
          [armed] "=m"(g_veh_armed)
        : [fn] "r"(fn), [arg] "r"(arg)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    return caught;
}

// Call a 0-arg or 1-arg Win64 function while verifying XMM6..XMM15 and RBX/R12..R15 survive.
__attribute__((noinline))
static int64_t call_check_abi_1(void *fn, void *arg) {
    uint64_t before_xmm[20], after_xmm[20];
    for (int i = 0; i < 20; i++) {
        before_xmm[i] = 0x1122334455667700ULL + (uint64_t)i * 0x0101010101010101ULL;
    }
    int64_t ret = 0;
    uint64_t ok_gpr = 0;
    __asm__ volatile (
        "movq %[fn], %%r10\n\t"
        "movq %[arg], %%r11\n\t"
        "movdqu 0x00(%[pre]), %%xmm6\n\t"
        "movdqu 0x10(%[pre]), %%xmm7\n\t"
        "movdqu 0x20(%[pre]), %%xmm8\n\t"
        "movdqu 0x30(%[pre]), %%xmm9\n\t"
        "movdqu 0x40(%[pre]), %%xmm10\n\t"
        "movdqu 0x50(%[pre]), %%xmm11\n\t"
        "movdqu 0x60(%[pre]), %%xmm12\n\t"
        "movdqu 0x70(%[pre]), %%xmm13\n\t"
        "movdqu 0x80(%[pre]), %%xmm14\n\t"
        "movdqu 0x90(%[pre]), %%xmm15\n\t"
        "pushq %%r12\n\t"
        "pushq %%r13\n\t"
        "pushq %%r14\n\t"
        "pushq %%r15\n\t"
        "movabsq $0x123456789abcdef0, %%r12\n\t"
        "movabsq $0xfedcba9876543210, %%r13\n\t"
        "movabsq $0xa5a5a5a55a5a5a5a, %%r14\n\t"
        "movabsq $0x0f0f0f0ff0f0f0f0, %%r15\n\t"
        "subq $0x28, %%rsp\n\t"
        "movq %%r11, %%rcx\n\t"
        "call *%%r10\n\t"
        "addq $0x28, %%rsp\n\t"
        "movq %%rax, %%r8\n\t"
        "movabsq $0x123456789abcdef0, %%rcx\n\t"
        "xorq %%r12, %%rcx\n\t"
        "movabsq $0xfedcba9876543210, %%rdx\n\t"
        "xorq %%r13, %%rdx\n\t"
        "orq %%rdx, %%rcx\n\t"
        "movabsq $0xa5a5a5a55a5a5a5a, %%rdx\n\t"
        "xorq %%r14, %%rdx\n\t"
        "orq %%rdx, %%rcx\n\t"
        "movabsq $0x0f0f0f0ff0f0f0f0, %%rdx\n\t"
        "xorq %%r15, %%rdx\n\t"
        "orq %%rdx, %%rcx\n\t"
        "movq %%rcx, %%r9\n\t"
        "popq %%r15\n\t"
        "popq %%r14\n\t"
        "popq %%r13\n\t"
        "popq %%r12\n\t"
        "movq %%r8, %[ret]\n\t"
        "movq %%r9, %[ok]\n\t"
        "movdqu %%xmm6,  0x00(%[post])\n\t"
        "movdqu %%xmm7,  0x10(%[post])\n\t"
        "movdqu %%xmm8,  0x20(%[post])\n\t"
        "movdqu %%xmm9,  0x30(%[post])\n\t"
        "movdqu %%xmm10, 0x40(%[post])\n\t"
        "movdqu %%xmm11, 0x50(%[post])\n\t"
        "movdqu %%xmm12, 0x60(%[post])\n\t"
        "movdqu %%xmm13, 0x70(%[post])\n\t"
        "movdqu %%xmm14, 0x80(%[post])\n\t"
        "movdqu %%xmm15, 0x90(%[post])\n\t"
        : [ret] "=m"(ret), [ok] "=m"(ok_gpr)
        : [fn] "r"(fn), [arg] "r"(arg), [pre] "r"(before_xmm), [post] "r"(after_xmm)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
    );
    if (ok_gpr != 0) fail("callee-saved GPR clobbered", ok_gpr, 0);
    for (int i = 0; i < 20; i++) {
        if (before_xmm[i] != after_xmm[i]) fail("callee-saved XMM clobbered", (uint64_t)i, after_xmm[i]);
    }
    return ret;
}

static BOOL WINAPI fake_qpc_hook(LARGE_INTEGER *out) {
    out->QuadPart = 0x1122334455667788LL;
    return TRUE;
}

static DWORD WINAPI mt_qpc_worker(LPVOID unused) {
    (void)unused;
    LARGE_INTEGER prev = {0}, cur = {0};
    if (!QueryPerformanceCounter(&prev) || prev.QuadPart <= 0) return 1;
    for (int i = 0; i < 10000; i++) {
        if (!QueryPerformanceCounter(&cur)) return 2;
        if (cur.QuadPart < prev.QuadPart) return 3;
        prev = cur;
    }
    return 0;
}

static const uint8_t MSVC_MEMCMP_BYTES[199] = {
    0x48, 0x2b, 0xd1, 0x49, 0x83, 0xf8, 0x08, 0x72, 0x22, 0xf6, 0xc1, 0x07, 0x74, 0x14, 0x66, 0x90,
    0x8a, 0x01, 0x3a, 0x04, 0x11, 0x75, 0x2c, 0x48, 0xff, 0xc1, 0x49, 0xff, 0xc8, 0xf6, 0xc1, 0x07,
    0x75, 0xee, 0x4d, 0x8b, 0xc8, 0x49, 0xc1, 0xe9, 0x03, 0x75, 0x1f, 0x4d, 0x85, 0xc0, 0x74, 0x0f,
    0x8a, 0x01, 0x3a, 0x04, 0x11, 0x75, 0x0c, 0x48, 0xff, 0xc1, 0x49, 0xff, 0xc8, 0x75, 0xf1, 0x48,
    0x33, 0xc0, 0xc3, 0x1b, 0xc0, 0x83, 0xd8, 0xff, 0xc3, 0x90, 0x49, 0xc1, 0xe9, 0x02, 0x74, 0x37,
    0x48, 0x8b, 0x01, 0x48, 0x3b, 0x04, 0x11, 0x75, 0x5b, 0x48, 0x8b, 0x41, 0x08, 0x48, 0x3b, 0x44,
    0x11, 0x08, 0x75, 0x4c, 0x48, 0x8b, 0x41, 0x10, 0x48, 0x3b, 0x44, 0x11, 0x10, 0x75, 0x3d, 0x48,
    0x8b, 0x41, 0x18, 0x48, 0x3b, 0x44, 0x11, 0x18, 0x75, 0x2e, 0x48, 0x83, 0xc1, 0x20, 0x49, 0xff,
    0xc9, 0x75, 0xcd, 0x49, 0x83, 0xe0, 0x1f, 0x4d, 0x8b, 0xc8, 0x49, 0xc1, 0xe9, 0x03, 0x74, 0x9b,
    0x48, 0x8b, 0x01, 0x48, 0x3b, 0x04, 0x11, 0x75, 0x1b, 0x48, 0x83, 0xc1, 0x08, 0x49, 0xff, 0xc9,
    0x75, 0xee, 0x49, 0x83, 0xe0, 0x07, 0xeb, 0x83, 0x48, 0x83, 0xc1, 0x08, 0x48, 0x83, 0xc1, 0x08,
    0x48, 0x83, 0xc1, 0x08, 0x48, 0x8b, 0x0c, 0x0a, 0x48, 0x0f, 0xc8, 0x48, 0x0f, 0xc9, 0x48, 0x3b,
    0xc1, 0x1b, 0xc0, 0x83, 0xd8, 0xff, 0xc3,
};

static const uint8_t MSVC_STRLEN_BYTES[168] = {
    0x48, 0x8b, 0xc1, 0x48, 0xf7, 0xd9, 0x48, 0xa9, 0x07, 0x00, 0x00, 0x00, 0x74, 0x0f, 0x66, 0x90,
    0x8a, 0x10, 0x48, 0xff, 0xc0, 0x84, 0xd2, 0x74, 0x5f, 0xa8, 0x07, 0x75, 0xf3, 0x49, 0xb8, 0xff,
    0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x7e, 0x49, 0xbb, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x81, 0x48, 0x8b, 0x10, 0x4d, 0x8b, 0xc8, 0x48, 0x83, 0xc0, 0x08, 0x4c, 0x03, 0xca, 0x48, 0xf7,
    0xd2, 0x49, 0x33, 0xd1, 0x49, 0x23, 0xd3, 0x74, 0xe8, 0x48, 0x8b, 0x50, 0xf8, 0x84, 0xd2, 0x74,
    0x51, 0x84, 0xf6, 0x74, 0x47, 0x48, 0xc1, 0xea, 0x10, 0x84, 0xd2, 0x74, 0x39, 0x84, 0xf6, 0x74,
    0x2f, 0x48, 0xc1, 0xea, 0x10, 0x84, 0xd2, 0x74, 0x21, 0x84, 0xf6, 0x74, 0x17, 0xc1, 0xea, 0x10,
    0x84, 0xd2, 0x74, 0x0a, 0x84, 0xf6, 0x75, 0xb9, 0x48, 0x8d, 0x44, 0x08, 0xff, 0xc3, 0x48, 0x8d,
    0x44, 0x08, 0xfe, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xfd, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xfc, 0xc3,
    0x48, 0x8d, 0x44, 0x08, 0xfb, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xfa, 0xc3, 0x48, 0x8d, 0x44, 0x08,
    0xf9, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xf8, 0xc3,
};

static const uint8_t MSVC_STRCMP_BYTES[103] = {
    0x48, 0x2b, 0xd1, 0xf6, 0xc1, 0x07, 0x74, 0x14, 0x0f, 0xb6, 0x01, 0x3a, 0x04, 0x0a, 0x75, 0x4f,
    0x48, 0xff, 0xc1, 0x84, 0xc0, 0x74, 0x45, 0xf6, 0xc1, 0x07, 0x75, 0xec, 0x49, 0xbb, 0x80, 0x80,
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x49, 0xba, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe,
    0x67, 0x8d, 0x04, 0x0a, 0x25, 0xff, 0x0f, 0x00, 0x00, 0x3d, 0xf8, 0x0f, 0x00, 0x00, 0x77, 0xc8,
    0x48, 0x8b, 0x01, 0x48, 0x3b, 0x04, 0x0a, 0x75, 0xbf, 0x4e, 0x8d, 0x0c, 0x10, 0x48, 0xf7, 0xd0,
    0x48, 0x83, 0xc1, 0x08, 0x49, 0x23, 0xc1, 0x49, 0x85, 0xc3, 0x74, 0xd4, 0x33, 0xc0, 0xc3, 0x48,
    0x1b, 0xc0, 0x48, 0x83, 0xc8, 0x01, 0xc3,
};

static int ref_memcmp(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

int main(void) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    RtlQpcFn rtl_qpc = (RtlQpcFn)GetProcAddress(ntdll, "RtlQueryPerformanceCounter");
    RtlQpcFn rtl_qpf = (RtlQpcFn)GetProcAddress(ntdll, "RtlQueryPerformanceFrequency");
    void *k32_qpc = (void *)GetProcAddress(k32, "QueryPerformanceCounter");
    void *k32_qpf = (void *)GetProcAddress(k32, "QueryPerformanceFrequency");
    if (!rtl_qpc || !rtl_qpf || !k32_qpc || !k32_qpf)
        fail("missing QPC/QPF exports", 0, 0);

    // 1. Frequency equivalence: QueryPerformanceFrequency == RtlQueryPerformanceFrequency
    LARGE_INTEGER f_k32 = {0}, f_rtl = {0}, t_init = {0};
    if (!QueryPerformanceFrequency(&f_k32) || f_k32.QuadPart <= 0)
        fail("QueryPerformanceFrequency failed", (uint64_t)f_k32.QuadPart, 0);
    if (!rtl_qpf(&f_rtl) || f_rtl.QuadPart != f_k32.QuadPart)
        fail("RtlQueryPerformanceFrequency mismatch", (uint64_t)f_rtl.QuadPart, (uint64_t)f_k32.QuadPart);
    if (!QueryPerformanceCounter(&t_init) || t_init.QuadPart <= 0)
        fail("initial QPC failed", (uint64_t)t_init.QuadPart, 0);

    // 2. Interleaved monotonicity across QPC & RtlQPC + ABI preservation
    LARGE_INTEGER prev = t_init;
    for (int i = 0; i < 5000; i++) {
        LARGE_INTEGER a = {0}, b = {0};
        if (!QueryPerformanceCounter(&a)) fail("QPC returned FALSE", (uint64_t)i, 0);
        if (a.QuadPart < prev.QuadPart) fail("QPC went backwards", (uint64_t)a.QuadPart, (uint64_t)prev.QuadPart);
        if (!rtl_qpc(&b)) fail("RtlQPC returned FALSE", (uint64_t)i, 0);
        if (b.QuadPart < a.QuadPart) fail("RtlQPC went backwards vs QPC", (uint64_t)b.QuadPart, (uint64_t)a.QuadPart);
        prev = b;
    }
    LARGE_INTEGER abi_t = {0};
    if (call_check_abi_1(k32_qpc, &abi_t) != 1 || abi_t.QuadPart < prev.QuadPart)
        fail("QPC ABI check failed", (uint64_t)abi_t.QuadPart, (uint64_t)prev.QuadPart);
    prev = abi_t;

    // 3. Static MSVC _Query_perf_counter and _Query_perf_frequency wrappers + IAT hook revocation
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pages) fail("VirtualAlloc failed", 0, 0);
    uint8_t *code_page = pages;
    uint8_t *iat_page = pages + 0x1000;
    uint64_t *iat_qpc = (uint64_t *)(iat_page + 0x00);
    uint64_t *iat_qpf = (uint64_t *)(iat_page + 0x08);
    *iat_qpc = (uint64_t)(uintptr_t)k32_qpc;
    *iat_qpf = (uint64_t)(uintptr_t)k32_qpf;

    static const uint8_t wrap_prefix[11] = {
        0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x4c, 0x24, 0x30, 0xff, 0x15
    };
    static const uint8_t wrap_suffix[10] = {
        0x48, 0x8b, 0x44, 0x24, 0x30, 0x48, 0x83, 0xc4, 0x28, 0xc3
    };
    uint8_t *qpc_wrap_mem = code_page + 0x00;
    uint8_t *qpf_wrap_mem = code_page + 0x40;
    int32_t disp_qpc = (int32_t)((intptr_t)iat_qpc - (intptr_t)(qpc_wrap_mem + 15));
    int32_t disp_qpf = (int32_t)((intptr_t)iat_qpf - (intptr_t)(qpf_wrap_mem + 15));
    memcpy(qpc_wrap_mem, wrap_prefix, 11);
    memcpy(qpc_wrap_mem + 11, &disp_qpc, 4);
    memcpy(qpc_wrap_mem + 15, wrap_suffix, 10);
    memcpy(qpf_wrap_mem, wrap_prefix, 11);
    memcpy(qpf_wrap_mem + 11, &disp_qpf, 4);
    memcpy(qpf_wrap_mem + 15, wrap_suffix, 10);

    DWORD oldp = 0;
    if (!VirtualProtect(code_page, 0x1000, PAGE_EXECUTE_READ, &oldp)) fail("VP code RX", 0, 0);
    if (!VirtualProtect(iat_page, 0x1000, PAGE_READONLY, &oldp)) fail("VP iat RO", 0, 0);
    FlushInstructionCache(GetCurrentProcess(), code_page, 0x1000);

    QpcWrapFn qpc_wrap = (QpcWrapFn)(void *)qpc_wrap_mem;
    QpcWrapFn qpf_wrap = (QpcWrapFn)(void *)qpf_wrap_mem;
    int64_t wf = qpf_wrap();
    if (wf != f_k32.QuadPart) fail("qpf_wrap mismatch", (uint64_t)wf, (uint64_t)f_k32.QuadPart);
    for (int i = 0; i < 2000; i++) {
        int64_t wt = qpc_wrap();
        LARGE_INTEGER cur = {0};
        if (!rtl_qpc(&cur)) fail("rtl_qpc in wrap loop failed", (uint64_t)i, 0);
        if (wt < prev.QuadPart || cur.QuadPart < wt)
            fail("qpc_wrap monotonicity mismatch", (uint64_t)wt, (uint64_t)cur.QuadPart);
        prev = cur;
    }
    int64_t wrap_abi = call_check_abi_1((void *)qpc_wrap, NULL);
    if (wrap_abi < prev.QuadPart) fail("qpc_wrap ABI check failed", (uint64_t)wrap_abi, (uint64_t)prev.QuadPart);

    // Detour IAT slot and confirm invalidation revokes the static QPC wrapper stub!
    if (!VirtualProtect(iat_page, 0x1000, PAGE_READWRITE, &oldp)) fail("VP iat RW", 0, 0);
    *iat_qpc = (uint64_t)(uintptr_t)&fake_qpc_hook;
    if (!VirtualProtect(iat_page, 0x1000, PAGE_READONLY, &oldp)) fail("VP iat RO 2", 0, 0);
    FlushInstructionCache(GetCurrentProcess(), iat_page, 0x1000);
    int64_t hooked = qpc_wrap();
    if (hooked != 0x1122334455667788LL)
        fail("IAT hook did not revoke static QPC wrapper stub", (uint64_t)hooked, 0x1122334455667788ULL);

    // 4. NULL fallback + SEH #AV precision on non-NULL bad pointers
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    if (!veh) fail("AddVectoredExceptionHandler failed", 0, 0);
    // QPC(NULL) falls back to real Wine export cleanly without crashing
    (void)call_expect_av(k32_qpc, NULL);
    // QPC(0x1238) raises #AV on inline/Windows path or returns cleanly under Wine unixcall
    if (call_expect_av(k32_qpc, (void *)0x1238)) {
        if (g_veh_rw != 1 || g_veh_addr != 0x1238)
            fail("QPC(0x1238) bad SEH details", g_veh_rw, g_veh_addr);
    }
    if (!call_expect_av(k32_qpf, NULL) || g_veh_code != EXCEPTION_ACCESS_VIOLATION)
        fail("QPF(NULL) did not raise #AV", g_veh_code, 0);
    if (!call_expect_av(k32_qpf, (void *)0x2348) || g_veh_addr != 0x2348)
        fail("QPF(0x2348) bad SEH details", g_veh_rw, g_veh_addr);
    RemoveVectoredExceptionHandler(veh);

    // 5. Static MSVC memcmp / strlen / strcmp on RO page + SMC revocation test
    uint8_t *crt_page = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!crt_page) fail("VirtualAlloc crt_page failed", 0, 0);
    memcpy(crt_page + 0x000, MSVC_MEMCMP_BYTES, sizeof(MSVC_MEMCMP_BYTES));
    memcpy(crt_page + 0x100, MSVC_STRLEN_BYTES, sizeof(MSVC_STRLEN_BYTES));
    memcpy(crt_page + 0x200, MSVC_STRCMP_BYTES, sizeof(MSVC_STRCMP_BYTES));
    if (!VirtualProtect(crt_page, 0x1000, PAGE_EXECUTE_READ, &oldp)) fail("VP crt RX", 0, 0);
    FlushInstructionCache(GetCurrentProcess(), crt_page, 0x1000);

    MemcmpFn s_memcmp = (MemcmpFn)(void *)(crt_page + 0x000);
    StrlenFn s_strlen = (StrlenFn)(void *)(crt_page + 0x100);
    StrcmpFn s_strcmp = (StrcmpFn)(void *)(crt_page + 0x200);

    uint8_t ba[160], bb[160];
    for (int i = 0; i < 160; i++) ba[i] = bb[i] = (uint8_t)(i * 37 + 13);
    for (size_t len = 0; len <= 128; len++) {
        int r = s_memcmp(ba + (len & 7), bb + (len & 7), len);
        if (r != 0) fail("static memcmp eq", len, (uint64_t)r);
    }
    for (size_t pos = 0; pos < 96; pos++) {
        bb[pos] = (uint8_t)(ba[pos] ^ 0x80);
        int got = s_memcmp(ba, bb, 96);
        int exp = ref_memcmp(ba, bb, 96);
        if ((got < 0) != (exp < 0) || (got > 0) != (exp > 0))
            fail("static memcmp diff", pos, (uint64_t)(int64_t)got);
        bb[pos] = ba[pos];
    }
    char sa[140], sb[140];
    for (size_t len = 0; len <= 128; len++) {
        memset(sa, 'A' + (int)(len % 23), len);
        sa[len] = 0;
        if (s_strlen(sa) != len) fail("static strlen", len, s_strlen(sa));
        memcpy(sb, sa, len + 1);
        if (s_strcmp(sa, sb) != 0) fail("static strcmp eq", len, 0);
        if (len > 0) {
            sb[len - 1] = (char)0xfe;
            if (s_strcmp(sa, sb) >= 0) fail("static strcmp unsigned lt", len, 0);
            if (s_strcmp(sb, sa) <= 0) fail("static strcmp unsigned gt", len, 0);
        }
    }

    // SMC revocation on static memcmp
    if (!VirtualProtect(crt_page, 0x1000, PAGE_EXECUTE_READWRITE, &oldp)) fail("VP crt RWX", 0, 0);
    static const uint8_t ret42[6] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 };
    memcpy(crt_page + 0x000, ret42, sizeof(ret42));
    FlushInstructionCache(GetCurrentProcess(), crt_page, 0x1000);
    if (s_memcmp(ba, bb, 16) != 42) fail("static memcmp SMC not revoked", (uint64_t)s_memcmp(ba, bb, 16), 42);

    // 6. Multi-threaded QPC monotonicity stress
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_qpc_worker, NULL, 0, NULL);
        if (!th[i]) fail("CreateThread failed", (uint64_t)i, 0);
    }
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 0;
        GetExitCodeThread(th[i], &ec);
        CloseHandle(th[i]);
        if (ec != 0) fail("mt_qpc_worker failed", (uint64_t)i, ec);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    VirtualFree(crt_page, 0, MEM_RELEASE);
    printf("PASS_CRT_QPC\n");
    fflush(stdout);
    return 0;
}
