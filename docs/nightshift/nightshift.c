// Nightshift: a small original Windows x64 reversing exercise.
// Only standard input and standard output are used. No C runtime required.
typedef unsigned long DWORD;
typedef void *HANDLE;
__declspec(dllimport) HANDLE GetStdHandle(DWORD);
__declspec(dllimport) int ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
__declspec(dllimport) int WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(DWORD);

static __declspec(noinline) void say(const char *text, DWORD length) {
    DWORD written;
    WriteFile(GetStdHandle((DWORD)-11), text, length, &written, 0);
}

static __declspec(noinline) int follows_route(const char *input, DWORD length) {
    static const char route[] = "NEENWS";
    if (length != sizeof(route) - 1) return 0;
    for (DWORD i = 0; i < length; ++i)
        if (input[i] != route[i]) return 0;
    return 1;
}

#define SAY(text) say(text, sizeof(text) - 1)
void start(void) {
    char input[32];
    DWORD length = 0;
    SAY("Nightshift | Enter the six compass moves: ");
    if (!ReadFile(GetStdHandle((DWORD)-10), input, sizeof(input), &length, 0))
        ExitProcess(2);
    while (length && (input[length - 1] == '\r' || input[length - 1] == '\n'))
        --length;
    if (follows_route(input, length)) {
        SAY("Gate open.\r\n");
        ExitProcess(0);
    }
    SAY("Wrong route.\r\n");
    ExitProcess(1);
}
