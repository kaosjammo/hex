// Compare x87 state edited in a Linux signal frame and a Win64 VEH.
// The inner access violation gets its own context while the outer one is live.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define fail(n) ExitProcess(n)
#else
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#define fail(n) _exit(n)
#endif

typedef struct { unsigned char bytes[512]; } __attribute__((aligned(16))) Image;
static volatile unsigned band, index_in_band, depth, count;
static Image inner;
static const uint16_t unmask = 0x037b;

enum {
    ACCESS, PENDING, NESTED, RESTORE, COPY, NESTED_COPY,
    RESERVED, RESERVED_RETRY, COPY_RETRY, ZERO, MASKS, COPY_MASKS,
    NT_DIRECT, NT_ALERT, NT_COPY, NT_NESTED, NT_RETRY, NT_REJECT, NT_MASKS,
    APC_DIRECT, APC_COPY, APC_CHAIN, APC_DEFER, APC_NESTED, APC_INNER,
    APC_REJECT, APC_ALERT, APC_MASKS,
    RECORD, RECORD_COPY, RECORD_NESTED, RECORD_RETRY, RECORD_MASKS, BANDS
};

static int retry(void) {
    return band == PENDING || band == RESERVED_RETRY ||
           band == COPY_RETRY || band == NT_RETRY || band == RECORD_RETRY;
}

static int nested(void) {
    return band == NESTED || band == NESTED_COPY || band == NT_NESTED ||
           band == RECORD_NESTED ||
           (band >= APC_NESTED && band <= APC_ALERT);
}

static int sweep_masks(void) {
    return band == MASKS || band == COPY_MASKS || band == NT_MASKS ||
           band == APC_MASKS || band == RECORD_MASKS;
}

#ifdef _WIN32
static int queued(void) {
    return band >= APC_DIRECT && band <= APC_MASKS;
}
#endif

static void edit(unsigned char *fx, unsigned index) {
    unsigned top = index % 8, pc = index / 8 % 3, rc = index / 24 % 4;
    uint16_t cw = 0x7f | ((pc ? pc + 1 : 0) << 8) | (rc << 10);
    uint16_t sw = (top << 11) | ((index & 1) ? 0x4120 : 0x400);
    if (band == RESERVED || band == RESERVED_RETRY || band == COPY_RETRY) {
        cw &= ~0x40;
        if (index & 2) cw |= 0xe080;
        if (index & 4) sw |= 0x8080;
    }
    if (sweep_masks()) {
        // Deliberately invert ES and B for each of the 64 x 64 pairs.
        unsigned flags = index & 63, mask = index >> 6;
        cw = (cw & 0x1f00) | mask;
        sw = (sw & 0x7f00) | flags;
        if (!(flags & ~mask)) sw |= 0x8080;
    }
    if (band == ZERO) {
        memset(fx, 0, 24);
        memset(fx + 32, 0, 128);
        return;
    }
    memcpy(fx, &cw, 2);
    memcpy(fx + 2, &sw, 2);
    fx[4] = (1u << top) | (1u << ((top + 3) % 8));
    for (unsigned j = 0; j < 8; ++j) {
        uint64_t m = UINT64_C(0x8000000000000000) | ((uint64_t)index << 8) | j;
        uint16_t e = (j & 1 ? 0xc001 : 0x3ffe) + j;
        memcpy(fx + 32 + j*16, &m, 8);
        memcpy(fx + 40 + j*16, &e, 2);
    }
}

static intptr_t adjustment(void) {
#ifdef UNCHANGED_RSP
    return 0;
#else
    return ((int)(index_in_band % 3) - 1) * 16;
#endif
}

static __attribute__((noinline)) void access_fault(Image *after) {
    // The instruction following the fault must not touch the changed stack.
    // Measure the resumed RSP, then restore the original before any store.
    intptr_t delta;
    __asm__ volatile("fninit; fld1; mov %%rsp,%%r10; xor %%eax,%%eax; .byte 0x8b,0x00; "
                     "mov %%rsp,%1; mov %%r10,%%rsp; sub %%r10,%1; fxsave64 %0; fninit"
                     : "=m"(*after), "=&r"(delta) : : "rax", "r10", "memory", "cc", "st");
    if (delta != adjustment()) fail(56);
}

static void change(unsigned char *fx, int pending, uintptr_t *ip) {
    if (++count > 2 || depth > 1 || pending != retry()) fail(41);
    uint16_t sw;
    memcpy(&sw, fx + 2, 2);
    if (pending) {
        if ((sw & 0x84) != 0x84 || *(const unsigned char *)*ip != 0x9b) fail(42);
        // Retry the same FWAIT after masking the exception.
    } else {
        if (sw != 0x3800 || fx[4] != 0x80 || *(const unsigned char *)*ip != 0x8b) fail(43);
        *ip += 2;
    }
    edit(fx, index_in_band + depth * 96);
    if (nested() && !depth) {
#ifdef _WIN32
        // In these bands the inner access happens inside the queued APC.
        // Linux supplies the reference images using nested signal frames.
        if (queued()) {
            fx[32] ^= 0x40;
            return;
        }
#endif
        depth = 1;
        access_fault(&inner);
        depth = 0;
        // Confirm the outer image remains editable after nested dispatch.
        fx[32] ^= 0x40;
    }
}

#ifdef _WIN32
#ifdef EXTENDED_CONTINUE
#ifdef STATIC_CONTINUE
__declspec(dllimport) LONG WINAPI NtContinueEx(CONTEXT *, uintptr_t);
#define extended NtContinueEx
#else
typedef LONG (WINAPI *Continue)(CONTEXT *, uintptr_t);
static Continue extended;
#endif

static LONG resume(CONTEXT *ctx, BOOLEAN alert) {
#ifdef STRUCTURED_CONTINUE
    // KCONTINUE_RESUME with KCONTINUE_FLAG_TEST_ALERT when requested.
    struct {
        uint32_t type, flags;
        uint64_t reserved[2];
    } args = {1, alert, {0, 0}};
    return extended(ctx, (uintptr_t)&args);
#else
    return extended(ctx, alert);
#endif
}
#elif defined(STATIC_CONTINUE)
__declspec(dllimport) LONG WINAPI NtContinue(CONTEXT *, BOOLEAN);
#define resume NtContinue
#else
typedef LONG (WINAPI *Continue)(CONTEXT *, BOOLEAN);
static Continue resume;
#endif

static volatile unsigned delivered;
#ifdef REMOTE_APC
static DWORD owner;
#endif

static void CALLBACK callback(ULONG_PTR token) {
#ifdef REMOTE_APC
    if (GetCurrentThreadId() != owner) fail(66);
#endif
    if (token != 4 * index_in_band + ++delivered) fail(50);
    if (nested() && !depth) {
        depth = 1;
        access_fault(&inner);
        if (delivered != (band == APC_ALERT ? 2u : 1u)) fail(51);
        depth = 0;
    }
    // Leave a different live x87 image in the APC's guest frame.
    __asm__ volatile("fninit; fldpi" : : : "memory", "st");
}

#ifdef REMOTE_APC
// The target stays in its exception handler during the hand-off. Only the
// subsequent NtContinue or alertable wait may consume a queued callback.
static HANDLE target, requested, ready, sender;
static volatile ULONG_PTR request;
static volatile unsigned sent;

static DWORD WINAPI send_apc(void *unused) {
    (void)unused;
    if (GetCurrentThreadId() == owner) return 58;
    for (;;) {
        if (WaitForSingleObject(requested, 60000) != WAIT_OBJECT_0) return 59;
        ULONG_PTR token = request;
        if (!token) return 0;
        if (!QueueUserAPC(callback, target, token)) return 60;
        ++sent;
        if (!SetEvent(ready)) return 61;
    }
}

static void start_sender(void) {
    owner = GetCurrentThreadId();
    HANDLE process = GetCurrentProcess();
    if (!DuplicateHandle(process, GetCurrentThread(), process, &target,
                         THREAD_SET_CONTEXT, FALSE, 0)) fail(62);
    requested = CreateEventW(NULL, FALSE, FALSE, NULL);
    ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!requested || !ready) fail(63);
    sender = CreateThread(NULL, 0, send_apc, NULL, 0, NULL);
    if (!sender) fail(64);
}

static void stop_sender(void) {
    DWORD code;
    // Eight small bands, two extra chain entries and one nested alert,
    // followed by a callback for every status and exception mask pair.
    request = 0;
    if (!SetEvent(requested) || WaitForSingleObject(sender, 10000) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(sender, &code) || code || sent != 4096 + 11 * 96) fail(65);
    CloseHandle(sender);
    CloseHandle(requested);
    CloseHandle(ready);
    CloseHandle(target);
}
#endif

static void enqueue(ULONG_PTR token) {
#ifdef REMOTE_APC
    request = token;
    HANDLE events[] = {ready, sender};
    if (!SetEvent(requested) ||
        WaitForMultipleObjects(2, events, FALSE, 10000) != WAIT_OBJECT_0) fail(52);
#else
    if (!QueueUserAPC(callback, GetCurrentThread(), token)) fail(52);
#endif
}

static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    DWORD code = p->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_FLT_DIVIDE_BY_ZERO)
        return EXCEPTION_CONTINUE_SEARCH;
    uintptr_t ip = p->ContextRecord->Rip;
    change((unsigned char *)&p->ContextRecord->FltSave, code == EXCEPTION_FLT_DIVIDE_BY_ZERO, &ip);
    p->ContextRecord->Rip = ip;
    p->ContextRecord->Rsp += adjustment();
    if (queued() && (!depth || band == APC_ALERT)) {
        unsigned requests = band == APC_CHAIN ? 3 : 1;
        for (unsigned j = 1; j <= requests; ++j)
            enqueue(4 * index_in_band + depth + j);
        if (band == APC_COPY) {
            CONTEXT copy = *p->ContextRecord;
            copy.ContextFlags &= ~(CONTEXT_XSTATE & ~CONTEXT_AMD64);
            p->ContextRecord->FltSave.FloatRegisters[0].Low ^= 0x80;
            resume(&copy, TRUE);
        } else {
            resume(p->ContextRecord, band != APC_DEFER);
        }
        fail(53);
    }
    EXCEPTION_RECORD *record = band >= RECORD ? p->ExceptionRecord : NULL;
    if (band == RESTORE || band == RECORD) RtlRestoreContext(p->ContextRecord, record);
    if (band == NT_DIRECT || band == NT_ALERT) {
        resume(p->ContextRecord, band == NT_ALERT);
        fail(46);
    }
    if (band == NT_REJECT || band == APC_REJECT) {
        // A rejected request must not supply the next handler's image.
        struct { CONTEXT ctx; unsigned char extra[128]; } incomplete = {0};
        incomplete.ctx = *p->ContextRecord;
        incomplete.ctx.ContextFlags |= CONTEXT_XSTATE;
        incomplete.ctx.FltSave.ControlWord = 0x37f;
        incomplete.ctx.FltSave.FloatRegisters[0].Low ^= 0x80;
        if ((DWORD)resume(&incomplete.ctx, FALSE) != 0xc000000d) fail(47);
    }
    int nt_copy = band == NT_COPY || band == NT_RETRY || band == NT_MASKS ||
                  (band == NT_NESTED && depth) || band == APC_INNER;
    if (nt_copy || band == COPY || band == COPY_RETRY || band == COPY_MASKS ||
        band == RECORD_COPY || band == RECORD_RETRY || band == RECORD_MASKS ||
        ((band == NESTED_COPY || band == RECORD_NESTED) && depth)) {
        CONTEXT copy = *p->ContextRecord;
        // The original must no longer be the source of the x87 image.
        p->ContextRecord->FltSave.ControlWord = 0x37f;
        p->ContextRecord->FltSave.FloatRegisters[0].Low ^= 0x80;
        // The local copy does not include the variable-length CONTEXT_EX.
        copy.ContextFlags &= ~(CONTEXT_XSTATE & ~CONTEXT_AMD64);
        if (nt_copy) {
            resume(&copy, FALSE);
            fail(48);
        }
        RtlRestoreContext(&copy, record);
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *arg) {
    ucontext_t *c = arg;
    if (sig == SIGFPE && info->si_code != FPE_FLTDIV) fail(44);
    uintptr_t ip = c->uc_mcontext.gregs[REG_RIP];
    change((unsigned char *)c->uc_mcontext.fpregs, sig == SIGFPE, &ip);
    c->uc_mcontext.gregs[REG_RIP] = ip;
    c->uc_mcontext.gregs[REG_RSP] += adjustment();
}
#endif

static void record(const Image *img, unsigned number) {
    char buf[171];
    const char *digits = "0123456789abcdef";
    for (unsigned j = 0; j < 85; ++j) {
        unsigned v = img->bytes[j < 5 ? j : 32 + (j-5)/10*16 + (j-5)%10];
        buf[j*2] = digits[v>>4];
        buf[j*2+1] = digits[v&15];
    }
    buf[170] = 0;
    printf("EDIT %u %s\n", number, buf);
}

int main(void) {
#ifdef _WIN32
#ifndef STATIC_CONTINUE
#ifdef EXTENDED_CONTINUE
    extended = (Continue)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtContinueEx");
    if (!extended) return 49;
#else
    resume = (Continue)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtContinue");
    if (!resume) return 49;
#endif
#endif
    if (!AddVectoredExceptionHandler(1, handler)) return 40;
#ifdef REMOTE_APC
    start_sender();
#endif
#else
    struct sigaction sa = {.sa_flags = SA_SIGINFO | SA_NODEFER, .sa_sigaction = handler};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) || sigaction(SIGFPE, &sa, NULL)) return 40;
#endif
    unsigned number = 0;
    for (band = ACCESS; band < BANDS; ++band) {
        unsigned cases = sweep_masks() ? 4096 : 96;
        for (index_in_band = 0; index_in_band < cases; ++index_in_band) {
            Image after;
            count = 0;
#ifdef _WIN32
            delivered = 0;
#endif
            if (retry()) {
                intptr_t delta;
                __asm__ volatile("fninit; fldcw %2; fld1; fldz; .byte 0xde,0xf9; "
                                 "mov %%rsp,%%r10; fwait; mov %%rsp,%1; mov %%r10,%%rsp; "
                                 "sub %%r10,%1; fxsave64 %0; fninit"
                                 : "=m"(after), "=&r"(delta) : "m"(unmask)
                                 : "r10", "st", "st(1)", "memory", "cc");
                if (delta != adjustment()) return 57;
            } else {
                access_fault(&after);
            }
            if (count != (nested() ? 2u : 1u)) return 45;
#ifdef _WIN32
            if (band == APC_DEFER && (delivered || SleepEx(0, TRUE) != WAIT_IO_COMPLETION)) return 54;
            unsigned expected = !queued() ? 0 : band == APC_CHAIN ? 3 : band == APC_ALERT ? 2 : 1;
            if (delivered != expected) return 55;
#endif
            record(&after, number++);
            if (nested()) record(&inner, number++);
        }
    }
#if defined(_WIN32) && defined(REMOTE_APC)
    stop_sender();
#endif
    return ferror(stdout);
}
