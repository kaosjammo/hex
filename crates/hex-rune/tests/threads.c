// Exercise concurrent guest callbacks through real kernel32 entry/exit thunks.
#include <windows.h>

static volatile LONG count;
static HANDLE gate;

static DWORD WINAPI worker(void *arg)
{
    volatile unsigned char stack[65536];
    for (unsigned i = 0; i < sizeof(stack); i += 4096) stack[i] = (unsigned char)i;
    if (WaitForSingleObject(gate, 10000) != WAIT_OBJECT_0) return 1;
    for (unsigned i = 0; i < 5000; ++i) InterlockedIncrement(&count);
    return (DWORD)(ULONG_PTR)arg;
}

DWORD WINAPI start(void)
{
    HANDLE threads[4];
    gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!gate) return 2;
    for (unsigned i = 0; i < ARRAYSIZE(threads); ++i) {
        threads[i] = CreateThread(NULL, 0, worker, (void *)(ULONG_PTR)(10+i), 0, NULL);
        if (!threads[i]) return 3;
    }
    if (!SetEvent(gate)) return 4;
    if (WaitForMultipleObjects(ARRAYSIZE(threads), threads, TRUE, 30000) != WAIT_OBJECT_0) return 5;
    for (unsigned i = 0; i < ARRAYSIZE(threads); ++i) {
        DWORD code;
        if (!GetExitCodeThread(threads[i], &code) || code != 10+i) return 6;
        CloseHandle(threads[i]);
    }
    CloseHandle(gate);
    return count == 20000 ? 0 : 7;
}
