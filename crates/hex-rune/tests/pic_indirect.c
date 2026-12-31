#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void fail(const char *msg, uint64_t got, uint64_t want) {
    fprintf(stderr, "FAIL: %s (got=0x%llx want=0x%llx)\n",
            msg, (unsigned long long)got, (unsigned long long)want);
    ExitProcess(1);
}

typedef uint64_t (*fn1_t)(uint64_t);

__attribute__((noinline)) static uint64_t f0(uint64_t x) { return x * 3 + 1; }
__attribute__((noinline)) static uint64_t f1(uint64_t x) { return x * 5 + 2; }
__attribute__((noinline)) static uint64_t f2(uint64_t x) { return x * 7 + 3; }
__attribute__((noinline)) static uint64_t f3(uint64_t x) { return x * 11 + 4; }
__attribute__((noinline)) static uint64_t f4(uint64_t x) { return x * 13 + 5; }
__attribute__((noinline)) static uint64_t f5(uint64_t x) { return x * 17 + 6; }
__attribute__((noinline)) static uint64_t f6(uint64_t x) { return x * 19 + 7; }
__attribute__((noinline)) static uint64_t f7(uint64_t x) { return x * 23 + 8; }

// Dedicated indirect CALL sites (register & memory) to exercise 1-way, 2-way, 3-way, and >3 freeze.
__attribute__((noinline)) static uint64_t call_mono_reg(fn1_t fn, uint64_t x) {
    uint64_t ret, rsp_before, rsp_after;
    __asm__ __volatile__(
        "movq %%rsp, %1\n\t"
        "movq %4, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "call *%3\n\t"
        "addq $32, %%rsp\n\t"
        "movq %%rsp, %2\n\t"
        : "=a"(ret), "=&r"(rsp_before), "=&r"(rsp_after)
        : "r"(fn), "r"(x)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    if (rsp_before != rsp_after) fail("call_mono_reg rsp drift", rsp_after, rsp_before);
    return ret;
}

__attribute__((noinline)) static uint64_t call_2way_mem(fn1_t *slot, uint64_t x) {
    uint64_t ret, rsp_before, rsp_after;
    __asm__ __volatile__(
        "movq %%rsp, %1\n\t"
        "movq %4, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "call *(%3)\n\t"
        "addq $32, %%rsp\n\t"
        "movq %%rsp, %2\n\t"
        : "=a"(ret), "=&r"(rsp_before), "=&r"(rsp_after)
        : "r"(slot), "r"(x)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    if (rsp_before != rsp_after) fail("call_2way_mem rsp drift", rsp_after, rsp_before);
    return ret;
}

__attribute__((noinline)) static uint64_t call_3way_reg(fn1_t fn, uint64_t x) {
    return fn(x);
}

__attribute__((noinline)) static uint64_t call_mega_reg(fn1_t fn, uint64_t x) {
    return fn(x);
}

// Tail-call indirect JMP sites (1-way, 3-way, megamorphic).
__attribute__((noinline)) static uint64_t jmp_mono(fn1_t fn, uint64_t x) {
    uint64_t ret;
    __asm__ __volatile__(
        "movq %2, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "leaq 1f(%%rip), %%r10\n\t"
        "pushq %%r10\n\t"
        "jmp *%1\n\t"
        "1:\n\t"
        "addq $32, %%rsp\n\t"
        : "=a"(ret)
        : "r"(fn), "r"(x)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    return ret;
}

__attribute__((noinline)) static uint64_t jmp_3way(fn1_t *table, uint64_t idx, uint64_t x) {
    uint64_t ret;
    __asm__ __volatile__(
        "movq %3, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "leaq 1f(%%rip), %%r10\n\t"
        "pushq %%r10\n\t"
        "jmp *(%1,%2,8)\n\t"
        "1:\n\t"
        "addq $32, %%rsp\n\t"
        : "=a"(ret)
        : "r"(table), "r"(idx), "r"(x)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    return ret;
}

__attribute__((noinline)) static uint64_t jmp_mega(fn1_t *table, uint64_t idx, uint64_t x) {
    uint64_t ret;
    __asm__ __volatile__(
        "movq %3, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "leaq 1f(%%rip), %%r10\n\t"
        "pushq %%r10\n\t"
        "jmp *(%1,%2,8)\n\t"
        "1:\n\t"
        "addq $32, %%rsp\n\t"
        : "=a"(ret)
        : "r"(table), "r"(idx), "r"(x)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    return ret;
}

static void test_1_2_3_and_mega(void) {
    fn1_t fns[8] = { f0, f1, f2, f3, f4, f5, f6, f7 };
    uint64_t s = 0, w = 0;

    for (uint64_t i = 0; i < 64; i++) {
        s += call_mono_reg(f0, i);
        w += f0(i);
        s += jmp_mono(f1, i);
        w += f1(i);
    }
    if (s != w) fail("1-way call/jmp sum", s, w);

    for (uint64_t i = 0; i < 64; i++) {
        fn1_t slot = fns[i & 1];
        s += call_2way_mem(&slot, i);
        w += fns[i & 1](i);
    }
    if (s != w) fail("2-way call sum", s, w);

    for (uint64_t i = 0; i < 96; i++) {
        uint64_t k = i % 3;
        s += call_3way_reg(fns[k], i);
        w += fns[k](i);
        s += jmp_3way(fns, k, i);
        w += fns[k](i);
    }
    if (s != w) fail("3-way call/jmp sum", s, w);

    for (uint64_t i = 0; i < 160; i++) {
        uint64_t k = i & 7;
        s += call_mega_reg(fns[k], i);
        w += fns[k](i);
        s += jmp_mega(fns, k, i);
        w += fns[k](i);
    }
    if (s != w) fail("megamorphic call/jmp sum", s, w);
}

// Deep recursion (> 64 Hardware RAS ring depth) through an active monomorphic indirect CALL PIC.
typedef uint64_t (*rec_fn_t)(uint64_t depth, void *self);
__attribute__((noinline)) static uint64_t rec_indirect(uint64_t depth, void *self) {
    if (depth == 0) return 1;
    rec_fn_t volatile f = (rec_fn_t)self;
    return 1 + f(depth - 1, self);
}

static void test_deep_ras_recursion(void) {
    uint64_t got = rec_indirect(128, (void *)rec_indirect);
    if (got != 129) fail("deep indirect recursion", got, 129);
}

// Flag preservation across active PIC guards (both indirect JMP and indirect CALL).
extern uint64_t flag_target_a(void);
extern uint64_t flag_target_b(void);
__asm__(
    ".text\n"
    ".globl flag_target_a\n"
    "flag_target_a:\n\t"
    "pushfq\n\t"
    "popq %rax\n\t"
    "andq $0x8c5, %rax\n\t" // CF(0)|PF(2)|ZF(6)|SF(7)|OF(11)
    "ret\n"
    ".globl flag_target_b\n"
    "flag_target_b:\n\t"
    "pushfq\n\t"
    "popq %rax\n\t"
    "andq $0x8c5, %rax\n\t"
    "xorq $0x10000, %rax\n\t"
    "ret\n"
);

__attribute__((noinline)) static uint64_t call_preserving_flags(void *fn, uint64_t a, uint64_t b) {
    uint64_t out;
    __asm__ __volatile__(
        "cmpq %2, %1\n\t"
        "call *%3\n\t"
        : "=a"(out)
        : "r"(a), "r"(b), "r"(fn)
        : "cc", "memory"
    );
    return out;
}

__attribute__((noinline)) static uint64_t jmp_preserving_flags(void *fn, uint64_t a, uint64_t b) {
    uint64_t out;
    __asm__ __volatile__(
        "leaq 1f(%%rip), %%r10\n\t"
        "pushq %%r10\n\t"
        "cmpq %2, %1\n\t"
        "jmp *%3\n\t"
        "1:\n\t"
        : "=a"(out)
        : "r"(a), "r"(b), "r"(fn)
        : "r10", "cc", "memory"
    );
    return out;
}

static void test_flag_preservation(void) {
    const struct { uint64_t a, b, want; } cases[4] = {
        { 5, 5, 0x044 },                       // 0x00: ZF=1, PF=1
        { 0, 1, 0x085 },                       // 0xff: CF=1, PF=1, SF=1
        { 0x8000000000000000ull, 1, 0x804 },   // 0xff: OF=1, PF=1
        { 10, 3, 0x000 },                      // 0x07: odd parity (PF=0)
    };
    for (int rep = 0; rep < 32; rep++) {
        for (int c = 0; c < 4; c++) {
            void *fn = (rep & 1) ? (void *)flag_target_a : (void *)flag_target_b;
            uint64_t tag = (rep & 1) ? 0x0 : 0x10000;
            uint64_t g1 = call_preserving_flags(fn, cases[c].a, cases[c].b);
            if (g1 != (cases[c].want ^ tag)) fail("call flag preservation", g1, cases[c].want ^ tag);
            uint64_t g2 = jmp_preserving_flags(fn, cases[c].a, cases[c].b);
            if (g2 != (cases[c].want ^ tag)) fail("jmp flag preservation", g2, cases[c].want ^ tag);
        }
    }
}

// SMC invalidation of an active PIC target via FlushInstructionCache.
static void emit_add_imm_ret(uint8_t *buf, uint8_t imm) {
    // mov rax, rcx; add rax, imm8; ret
    uint8_t code[8] = { 0x48, 0x89, 0xc8, 0x48, 0x83, 0xc0, imm, 0xc3 };
    memcpy(buf, code, sizeof(code));
    FlushInstructionCache(GetCurrentProcess(), buf, 64);
}

__attribute__((noinline)) static uint64_t call_smc_site(fn1_t fn, uint64_t x) {
    uint64_t ret, rsp0, rsp1;
    __asm__ __volatile__(
        "movq %%rsp, %1\n\t"
        "movq %4, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "call *%3\n\t"
        "addq $32, %%rsp\n\t"
        "movq %%rsp, %2\n\t"
        : "=a"(ret), "=&r"(rsp0), "=&r"(rsp1)
        : "r"(fn), "r"(x)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    if (rsp0 != rsp1) fail("call_smc_site rsp drift", rsp1, rsp0);
    return ret;
}

__attribute__((noinline)) static uint64_t jmp_smc_site(fn1_t fn, uint64_t x) {
    uint64_t ret;
    __asm__ __volatile__(
        "movq %2, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "leaq 1f(%%rip), %%r10\n\t"
        "pushq %%r10\n\t"
        "jmp *%1\n\t"
        "1:\n\t"
        "addq $32, %%rsp\n\t"
        : "=a"(ret)
        : "r"(fn), "r"(x)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    return ret;
}

static void test_smc_pic_invalidation(void) {
    uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!buf) fail("VirtualAlloc SMC", 0, 1);
    fn1_t fn = (fn1_t)buf;

    emit_add_imm_ret(buf, 11);
    for (uint64_t i = 0; i < 64; i++) {
        uint64_t r1 = call_smc_site(fn, i);
        if (r1 != i + 11) fail("smc call phase1", r1, i + 11);
        uint64_t r2 = jmp_smc_site(fn, i);
        if (r2 != i + 11) fail("smc jmp phase1", r2, i + 11);
    }

    // Overwrite exact same target address and flush: active PIC edges must unlink & relink cleanly.
    emit_add_imm_ret(buf, 77);
    for (uint64_t i = 0; i < 64; i++) {
        uint64_t r1 = call_smc_site(fn, i);
        if (r1 != i + 77) fail("smc call phase2", r1, i + 77);
        uint64_t r2 = jmp_smc_site(fn, i);
        if (r2 != i + 77) fail("smc jmp phase2", r2, i + 77);
    }
    VirtualFree(buf, 0, MEM_RELEASE);
}

// SEH tests: (1) #PF on indirect CALL [NULL] must NOT push to guest RSP; (2) #PF inside active PIC callee.
static volatile uint64_t g_veh_fault_rsp = 0;
static volatile uint64_t g_veh_fault_rip = 0;
static volatile uint64_t g_veh_resume_rip = 0;
static volatile uint32_t g_veh_hits = 0;

static LONG CALLBACK pic_veh(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && g_veh_resume_rip != 0) {
        g_veh_fault_rsp = ep->ContextRecord->Rsp;
        g_veh_fault_rip = ep->ContextRecord->Rip;
        ep->ContextRecord->Rip = g_veh_resume_rip;
        g_veh_resume_rip = 0;
        g_veh_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

__attribute__((noinline)) static uint64_t seh_callee_fault(uint64_t do_fault) {
    uint64_t res = 0x55;
    if (do_fault) {
        extern char seh_callee_resume[];
        g_veh_resume_rip = (uint64_t)(uintptr_t)seh_callee_resume;
        __asm__ __volatile__(
            "xorq %%r10, %%r10\n\t"
            "movq (%%r10), %%rax\n\t"
            "seh_callee_resume:\n\t"
            "movq $0x99, %0\n\t"
            : "=r"(res)
            :
            : "rax", "r10", "memory"
        );
    }
    return res;
}

__attribute__((noinline)) static uint64_t call_seh_site(fn1_t *slot, uint64_t arg, uint64_t *out_rsp) {
    extern char seh_call_load_resume[];
    uint64_t ret = 0xdead, rsp_before = 0, rsp_after = 0;
    if (slot == NULL) {
        g_veh_resume_rip = (uint64_t)(uintptr_t)seh_call_load_resume;
    }
    __asm__ __volatile__(
        "movq %%rsp, %1\n\t"
        "movq %4, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "call *(%3)\n\t"
        "seh_call_load_resume:\n\t"
        "addq $32, %%rsp\n\t"
        "movq %%rsp, %2\n\t"
        : "+a"(ret), "=&r"(rsp_before), "=&r"(rsp_after)
        : "r"(slot), "r"(arg)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    if (rsp_before != rsp_after) fail("seh call rsp mismatch", rsp_after, rsp_before);
    *out_rsp = rsp_before - 32; // RSP right at the faulting `call *(%3)` instruction
    return ret;
}

static void test_seh_priority_and_callee_fault(void) {
    PVOID h = AddVectoredExceptionHandler(1, pic_veh);
    if (!h) fail("AddVectoredExceptionHandler", 0, 1);

    // Warm up the indirect CALL site so a 1-way PIC is active!
    fn1_t slot = seh_callee_fault;
    uint64_t expected_rsp = 0;
    for (int i = 0; i < 16; i++) {
        uint64_t r = call_seh_site(&slot, 0, &expected_rsp);
        if (r != 0x55) fail("seh warmup", r, 0x55);
    }

    // (1) Fault on indirect target load (`call *[NULL]`): RSP must NOT be decremented!
    uint32_t before = g_veh_hits;
    call_seh_site(NULL, 0, &expected_rsp);
    if (g_veh_hits != before + 1) fail("seh load fault hit count", g_veh_hits, before + 1);
    if (g_veh_fault_rsp != expected_rsp) {
        fail("seh load fault pushed RSP prematurely", g_veh_fault_rsp, expected_rsp);
    }

    // (2) Fault INSIDE active PIC callee: must catch, resume, and return cleanly to caller!
    before = g_veh_hits;
    uint64_t r = call_seh_site(&slot, 1, &expected_rsp);
    if (g_veh_hits != before + 1) fail("seh callee fault hit count", g_veh_hits, before + 1);
    if (r != 0x99) fail("seh callee fault return", r, 0x99);

    RemoveVectoredExceptionHandler(h);
}

// Multi-thread race stress across shared 1-way, 3-way, and megamorphic sites.
static volatile LONG g_mt_go = 0;
static volatile LONG g_mt_fail = 0;

__attribute__((noinline)) static uint64_t mt_call_mono(fn1_t fn, uint64_t x) { return fn(x); }
__attribute__((noinline)) static uint64_t mt_call_3way(fn1_t fn, uint64_t x) { return fn(x); }
__attribute__((noinline)) static uint64_t mt_call_mega(fn1_t fn, uint64_t x) { return fn(x); }

static DWORD WINAPI mt_worker(LPVOID arg) {
    uint64_t tid = (uint64_t)(uintptr_t)arg;
    fn1_t fns[8] = { f0, f1, f2, f3, f4, f5, f6, f7 };
    while (InterlockedCompareExchange(&g_mt_go, 0, 0) == 0) {
        SwitchToThread();
    }
    for (uint64_t i = 0; i < 4000; i++) {
        uint64_t x = i + tid * 17;
        if (mt_call_mono(f0, x) != f0(x)) { InterlockedIncrement(&g_mt_fail); return 1; }
        uint64_t k3 = (i + tid) % 3;
        if (mt_call_3way(fns[k3], x) != fns[k3](x)) { InterlockedIncrement(&g_mt_fail); return 2; }
        uint64_t k8 = (i + tid) & 7;
        if (mt_call_mega(fns[k8], x) != fns[k8](x)) { InterlockedIncrement(&g_mt_fail); return 3; }
    }
    return 0;
}

static void test_mt_stress(void) {
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, (LPVOID)(uintptr_t)(i + 1), 0, NULL);
        if (!th[i]) fail("CreateThread", (uint64_t)i, 1);
    }
    InterlockedExchange(&g_mt_go, 1);
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) {
        DWORD code = 99;
        GetExitCodeThread(th[i], &code);
        CloseHandle(th[i]);
        if (code != 0) fail("mt_worker exit", code, 0);
    }
    if (g_mt_fail != 0) fail("mt_fail", (uint64_t)g_mt_fail, 0);
}

int main(void) {
    test_1_2_3_and_mega();
    test_deep_ras_recursion();
    test_flag_preservation();
    test_smc_pic_invalidation();
    test_seh_priority_and_callee_fault();
    test_mt_stress();
    puts("PASS_PIC_INDIRECT");
    return 0;
}
