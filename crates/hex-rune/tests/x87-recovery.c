// A fault on the second input must expose the completed FLD and retry
// only the multiply. Change both memory operands inside the handler.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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
static double left[8];
static volatile unsigned count, which, index_at_fault;
static volatile uintptr_t first, second;
static unsigned char snapshot[25];

static void protect_page(int block) {
#ifdef _WIN32
    DWORD old;
    if (!VirtualProtect(pages, 4096, block ? PAGE_NOACCESS : PAGE_READWRITE, &old)) fail(51);
#else
    if (mprotect(pages,4096,block ? PROT_NONE : PROT_READ|PROT_WRITE)) fail(51);
#endif
}

static void repair(const unsigned char *fx, uintptr_t pc, uintptr_t address, unsigned n, unsigned cf) {
    if (++count != 1 || pc != (which ? second : first)) fail(52);
    if (n != index_at_fault || address != (uintptr_t)(pages+4088) || !cf) fail(53);
    unsigned top = (fx[3] >> 3) & 7;
    if (top != (which ? 6 : 7) || fx[4] != (which ? 0xc0 : 0x80)) fail(54);
    memcpy(snapshot,fx,5);
    for (unsigned j=6; j<8; j++)
        memcpy(snapshot+5+(j-6)*10,fx+32+16*((j-top)&7),10);
    protect_page(0);
    left[n-1] = 16.0;
    *(double *)(pages+4088) = 3.0;
}
#ifdef _WIN32
static LONG CALLBACK handle(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c=p->ContextRecord;
    repair((const unsigned char *)&c->FltSave,c->Rip,p->ExceptionRecord->ExceptionInformation[1],
           (unsigned)c->Rdx,c->EFlags & 1);
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handle(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c=ptr;
    if (sig!=SIGSEGV) fail(55);
    repair((const unsigned char *)c->uc_mcontext.fpregs,c->uc_mcontext.gregs[REG_RIP],
           (uintptr_t)info->si_addr,c->uc_mcontext.gregs[REG_RDX],c->uc_mcontext.gregs[REG_EFL] & 1);
}
#endif

int main(void) {
#ifdef _WIN32
    pages=VirtualAlloc(NULL,8192,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if (!pages || !AddVectoredExceptionHandler(1,handle)) return 50;
#else
    struct sigaction sa={.sa_sigaction=handle,.sa_flags=SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    pages=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
    if (pages==MAP_FAILED || sigaction(SIGSEGV,&sa,NULL)) return 50;
#endif
    for (unsigned k=0; k<40; k++) {
        count=0;
        which=k&1;
        index_at_fault=1+k/2%5;
        uint16_t cw=(k/10 & 1 ? 0x037f : 0x027f) | (k/20 ? 0x400 : 0);
        double *cross=(double *)(pages+4096)-index_at_fault;
        for (unsigned j=0; j<8; ++j) {
            left[j]=0.5+j*0.125;
            cross[j]=0.25+j*0.125;
        }
        const double *x=which ? left : cross;
        const double *y=which ? cross : left;
        protect_page(1);
        double result;
        unsigned long long n=8;
        __asm__ volatile("leaq 1f(%%rip), %%rax; movq %%rax,%[first]; "
                         "leaq 2f(%%rip), %%rax; movq %%rax,%[second]; "
                         "fninit; fldcw %[cw]; fldz; stc; "
                         "1: fldl -8(%[x],%%rdx,8); 2: fmull -8(%[y],%%rdx,8); "
                         "faddp; decq %%rdx; jnz 1b; fstpl %[out]; fninit"
                         : [out] "=m"(result), [first] "=m"(first), [second] "=m"(second), "+&d"(n)
                         : [cw] "m"(cw), [x] "r"(x), [y] "r"(y)
                         : "rax","memory","st","st(1)","cc");
        if (count!=1 || n!=0) fail(56);
        uint64_t bits;
        memcpy(&bits,&result,8);
        printf("RECOVERY %u %016llx ",k,(unsigned long long)bits);
        for (unsigned j=0; j<sizeof(snapshot); ++j) printf("%02x",snapshot[j]);
        putchar('\n');
    }
    return ferror(stdout)!=0;
}
