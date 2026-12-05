#include "overlay.h"
#include "scanner.h"
#include <cstdio>
#include <io.h>
#include <fcntl.h>

static void init_console() {
    if (!AttachConsole(ATTACH_PARENT_PROCESS))
        AllocConsole();
    FILE* fp = nullptr;
    freopen_s(&fp, "CONOUT$", "w", stdout);
    freopen_s(&fp, "CONOUT$", "w", stderr);
    SetConsoleTitleW(L"overlay [debug]");
}

static bool has_arg(const wchar_t* arg) {
    int argc; auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; i < argc; ++i)
        if (_wcsicmp(argv[i], arg) == 0) { LocalFree(argv); return true; }
    LocalFree(argv);
    return false;
}

// --- configure these for your target ---
constexpr auto TARGET_PROC    = L"game.exe";
constexpr auto TARGET_MODULE  = L"game.exe";
constexpr auto SIG            = "48 8B 05 ?? ?? ?? ?? 48 8B 48 08";
constexpr ptrdiff_t SIG_RIP_OFFSET  = 3;
constexpr ptrdiff_t SIG_INSTR_LEN   = 7;
constexpr ptrdiff_t COUNT_OFFSET    = 0x10;
constexpr ptrdiff_t ARRAY_OFFSET    = 0x08;
constexpr ptrdiff_t POS_OFFSET      = 0x80;
constexpr ptrdiff_t VIEW_OFFSET     = 0x1A0;
constexpr ptrdiff_t PROJ_OFFSET     = 0x1E0;

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, LPWSTR, int) {
    bool debug = has_arg(L"--debug");
    if (debug) init_console();
    HANDLE proc = attach(TARGET_PROC);
    auto mod = module_from_peb(proc, TARGET_MODULE);

    auto [text_base, text_size] = text_section(proc, mod.base);
    Pattern pat(SIG);
    uintptr_t sig_addr = scan(proc, text_base, text_size, pat);

    // resolve RIP-relative lea/mov to get the list pointer
    int32_t rel = rpm<int32_t>(proc, sig_addr + SIG_RIP_OFFSET);
    uintptr_t list_ptr = rpm<uintptr_t>(proc, sig_addr + SIG_INSTR_LEN + rel);

    struct Find { DWORD pid; HWND result; };
    Find f{ GetProcessId(proc), nullptr };
    EnumWindows([](HWND h, LPARAM lp) -> BOOL {
        auto& ff = *reinterpret_cast<Find*>(lp);
        DWORD pid; GetWindowThreadProcessId(h, &pid);
        if (pid == ff.pid && !GetWindow(h, GW_OWNER) && IsWindowVisible(h))
            { ff.result = h; return FALSE; }
        return TRUE;
    }, (LPARAM)&f);
    HWND target_wnd = f.result;
    if (!target_wnd) { MessageBoxW(nullptr, L"Target window not found", L"Error", MB_OK); return 1; }

    Overlay ov;
    ov.init(target_wnd, hinst);

    RECT rc; GetClientRect(target_wnd, &rc);
    float sw = (float)rc.right, sh = (float)rc.bottom;

    while (!(GetAsyncKeyState(VK_END) & 0x8000)) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto done;
            DispatchMessageW(&msg);
        }

        ov.sync_position();
        GetClientRect(target_wnd, &rc);
        sw = (float)rc.right; sh = (float)rc.bottom;

        auto vp = read_view_proj(proc, mod.base + VIEW_OFFSET, mod.base + PROJ_OFFSET);
        auto positions = read_entity_positions(proc, list_ptr, COUNT_OFFSET, ARRAY_OFFSET, POS_OFFSET);

        ov.begin_frame();
        for (size_t i = 0; i < positions.size(); ++i) {
            if (auto s = world_to_screen(positions[i], vp, sw, sh)) {
                wchar_t buf[32];
                swprintf_s(buf, L"[%zu]", i);
                ov.draw_label(s->x, s->y, buf);
            }
        }
        ov.end_frame();
        Sleep(1);
    }
done:
    CloseHandle(proc);
    return 0;
}
