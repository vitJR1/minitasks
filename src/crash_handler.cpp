// Debug builds only: log access violations to %TEMP%\minitasks-crash.txt.
// Heap-free on purpose (the heap may be what is broken): the file is opened at
// startup and frames are written as module+offset; resolve them with the
// linker map (build\Debug\minitasks.map).
#ifndef NDEBUG
#include <windows.h>

#include <csignal>
#include <cstdio>

namespace {

HANDLE g_file = INVALID_HANDLE_VALUE;
LONG g_count = 0;

void Put(const char* s) {
    DWORD n;
    WriteFile(g_file, s, (DWORD)strlen(s), &n, nullptr);
}

void WriteStack(const char* title) {
    char line[512];
    Put(title);
    void* frames[62];
    const USHORT n = RtlCaptureStackBackTrace(0, 62, frames, nullptr);
    for (USHORT i = 0; i < n; ++i) {
        HMODULE mod = nullptr;
        char name[MAX_PATH] = "?";
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)frames[i], &mod))
            GetModuleFileNameA(mod, name, MAX_PATH);
        const char* base = strrchr(name, '\\');
        snprintf(line, sizeof(line), "  #%02u %s+0x%llx\r\n", i, base ? base + 1 : name,
                 (unsigned long long)((char*)frames[i] - (char*)mod));
        Put(line);
    }
    Put("\r\n");
    FlushFileBuffers(g_file);
}

// abort(): failed assert, std::terminate (joinable std::thread, exception escaping a thread).
void OnAbort(int) {
    if (g_file != INVALID_HANDLE_VALUE) WriteStack("abort()\r\n");
}

LONG WINAPI OnException(EXCEPTION_POINTERS* ep) {
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_STACK_OVERFLOW && code != 0xC0000374)
        return EXCEPTION_CONTINUE_SEARCH;
    if (g_file == INVALID_HANDLE_VALUE || InterlockedIncrement(&g_count) > 5) return EXCEPTION_CONTINUE_SEARCH;
    char line[512];
    snprintf(line, sizeof(line), "exception 0x%08lX at %p thread %lu (access %llu at %p)\r\n", code,
             ep->ExceptionRecord->ExceptionAddress, GetCurrentThreadId(),
             ep->ExceptionRecord->NumberParameters > 0 ? (unsigned long long)ep->ExceptionRecord->ExceptionInformation[0] : 0ull,
             ep->ExceptionRecord->NumberParameters > 1 ? (void*)ep->ExceptionRecord->ExceptionInformation[1] : nullptr);
    Put(line);
    void* frames[62];
    const USHORT n = RtlCaptureStackBackTrace(0, 62, frames, nullptr);
    for (USHORT i = 0; i < n; ++i) {
        HMODULE mod = nullptr;
        char name[MAX_PATH] = "?";
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)frames[i], &mod))
            GetModuleFileNameA(mod, name, MAX_PATH);
        const char* base = strrchr(name, '\\');
        snprintf(line, sizeof(line), "  #%02u %s+0x%llx\r\n", i, base ? base + 1 : name,
                 (unsigned long long)((char*)frames[i] - (char*)mod));
        Put(line);
    }
    Put("\r\n");
    FlushFileBuffers(g_file);
    return EXCEPTION_CONTINUE_SEARCH;
}

struct Install {
    Install() {
        char path[MAX_PATH];
        GetTempPathA(MAX_PATH, path);
        strcat_s(path, "minitasks-crash.txt");
        g_file = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        AddVectoredExceptionHandler(1, OnException);
        signal(SIGABRT, OnAbort);
    }
} g_install;

}  // namespace
#endif
