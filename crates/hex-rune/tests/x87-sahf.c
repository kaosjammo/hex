// Use a live OF before SAHF and access the same indexed base on both sides.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
static HANDLE stop, ready;
static DWORD WINAPI wait_for_main(void *unused) {
    (void)unused;
    SetEvent(ready);
    WaitForSingleObject(stop, 120000);
    return 0;
}
#endif
static _Alignas(16) unsigned char buf[128];
int main(void) {
#ifdef _WIN32
    // Keep a second thread alive so HEX uses ordered memory accesses.
    stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE thread = CreateThread(NULL, 0, wait_for_main, NULL, 0, NULL);
    if (!thread || WaitForSingleObject(ready, 15000) != WAIT_OBJECT_0)
        return 2;
#endif
    for (unsigned j = 0; j < sizeof buf; j++)
        buf[j] = j * 13;
    for (unsigned i = 0; i < 32; i++) {
        uint64_t x, y, expect1, expect2, index = 7;
        unsigned char *p = buf + i;
        uint32_t d = (i & 1) ? 0x7fffffff : 1;
        __asm__ volatile("addl $1,%%edx; movq 8(%%rsi,%%rcx,2),%%r8; sahf; "
                         "movq 16(%%rsi,%%rcx,2),%%r9; seto %%dl; movq %%r8,%0; movq %%r9,%1"
                         : "=r"(x), "=r"(y), "+d"(d)
                         : "S"(p), "c"(index), "a"(i << 8)
                         : "cc", "memory", "r8", "r9");
        memcpy(&expect1, p + 22, 8);
        memcpy(&expect2, p + 30, 8);
        if (x != expect1 || y != expect2 || (d & 255) != (i & 1))
            return 1;
        printf("SAHF %u %016llx %016llx %x\n", i, (unsigned long long)x, (unsigned long long)y, d);
    }
#ifdef _WIN32
    SetEvent(stop);
    if (WaitForSingleObject(thread, 10000) != WAIT_OBJECT_0)
        return 3;
    CloseHandle(thread);
    CloseHandle(ready);
    CloseHandle(stop);
#endif
    return ferror(stdout);
}
