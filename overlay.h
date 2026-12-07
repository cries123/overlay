#pragma once
#include "projection.h"
#include "crypt.h"
#include <d3d11.h>
#include <dxgi1_2.h>
#include <dcomp.h>
#include <dwmapi.h>
#include <wrl/client.h>

#include <imgui.h>
#include <imgui_impl_win32.h>
#include <imgui_impl_dx11.h>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "dcomp.lib")
#pragma comment(lib, "dwmapi.lib")

using Microsoft::WRL::ComPtr;

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

struct Overlay {
    HWND hwnd{}, target{};
    ComPtr<ID3D11Device>            dev;
    ComPtr<ID3D11DeviceContext>     ctx;
    ComPtr<IDXGISwapChain1>         swap;
    ComPtr<ID3D11RenderTargetView>  rtv;
    ComPtr<ID3D11BlendState>        blend;
    ComPtr<IDCompositionDevice>     dcomp;
    ComPtr<IDCompositionTarget>     dcomp_target;
    ComPtr<IDCompositionVisual>     dcomp_visual;
    int last_w{}, last_h{};
    int frame_count{};
    bool menu_open = false;

    static inline bool* s_menu_open = nullptr;

    static LRESULT CALLBACK wnd_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
        if (s_menu_open && *s_menu_open) {
            if (ImGui_ImplWin32_WndProcHandler(h, msg, wp, lp)) return true;
        }
        switch (msg) {
        case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
        }
        return DefWindowProcW(h, msg, wp, lp);
    }

    void toggle_menu() {
        menu_open = !menu_open;
        LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        if (menu_open)
            ex &= ~WS_EX_TRANSPARENT;
        else
            ex |= WS_EX_TRANSPARENT;
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex);
        SetWindowPos(hwnd, nullptr, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        LONG_PTR actual = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        printf("[*] menu=%s  exstyle=0x%llX  (0x20=%s 0x80000=%s)\n",
            menu_open ? "open" : "closed",
            (unsigned long long)actual,
            (actual & 0x20) ? "SET" : "clear",
            (actual & 0x80000) ? "SET" : "clear");
        fflush(stdout);
    }

    void init(HWND target_hwnd, HINSTANCE hinst) {
        target = target_hwnd;
        s_menu_open = &menu_open;
        RECT rc; GetClientRect(target, &rc);
        POINT pt{}; ClientToScreen(target, &pt);
        last_w = rc.right; last_h = rc.bottom;

        wchar_t wc_name[16];
        { auto* s = WENC(L"Win32Host"); for (int i = 0; i < 16; ++i) { wc_name[i] = s[i]; if (!s[i]) break; } }
        WNDCLASSEXW wc{ .cbSize = sizeof(wc), .lpfnWndProc = wnd_proc,
            .hInstance = hinst, .lpszClassName = wc_name };
        RegisterClassExW(&wc);
        hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
            wc_name, nullptr, WS_POPUP,
            pt.x, pt.y, last_w, last_h, nullptr, nullptr, hinst, nullptr);
        printf("[i] hwnd=%p  %dx%d\n", (void*)hwnd, last_w, last_h); fflush(stdout);

        SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
        MARGINS margins = {-1, -1, -1, -1};
        DwmExtendFrameIntoClientArea(hwnd, &margins);

        LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        printf("[i] exstyle=0x%llX (TRANSPARENT=0x20, LAYERED=0x80000)\n",
            (unsigned long long)ex); fflush(stdout);

        ShowWindow(hwnd, SW_SHOWNOACTIVATE);

        D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
        HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION,
            &dev, nullptr, &ctx);
        printf("[i] D3D11 hr=0x%lX\n", hr); fflush(stdout);

        ComPtr<IDXGIDevice> dxgi;
        dev.As(&dxgi);
        ComPtr<IDXGIAdapter> adapter;
        dxgi->GetAdapter(&adapter);
        ComPtr<IDXGIFactory2> factory;
        adapter->GetParent(IID_PPV_ARGS(&factory));

        DXGI_SWAP_CHAIN_DESC1 sd{
            .Width  = (UINT)last_w, .Height = (UINT)last_h,
            .Format = DXGI_FORMAT_B8G8R8A8_UNORM,
            .SampleDesc = {1, 0},
            .BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT,
            .BufferCount = 2,
            .Scaling     = DXGI_SCALING_STRETCH,
            .SwapEffect  = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL,
            .AlphaMode   = DXGI_ALPHA_MODE_PREMULTIPLIED
        };
        hr = factory->CreateSwapChainForComposition(dev.Get(), &sd, nullptr, &swap);
        printf("[i] swap hr=0x%lX  AlphaMode=PREMULTIPLIED(%d)\n", hr,
            (int)DXGI_ALPHA_MODE_PREMULTIPLIED); fflush(stdout);

        hr = DCompositionCreateDevice(dxgi.Get(), IID_PPV_ARGS(&dcomp));
        printf("[i] DComp hr=0x%lX\n", hr); fflush(stdout);
        hr = dcomp->CreateTargetForHwnd(hwnd, TRUE, &dcomp_target);
        printf("[i] DComp target hr=0x%lX\n", hr); fflush(stdout);
        dcomp->CreateVisual(&dcomp_visual);
        dcomp_visual->SetContent(swap.Get());
        dcomp_target->SetRoot(dcomp_visual.Get());
        hr = dcomp->Commit();
        printf("[i] DComp commit hr=0x%lX\n", hr); fflush(stdout);

        create_rtv();
        create_blend();

        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        auto& io = ImGui::GetIO();
        io.IniFilename = nullptr;
        io.ConfigFlags |= ImGuiConfigFlags_NoMouseCursorChange;
        io.Fonts->AddFontFromFileTTF(ENC("C:\\Windows\\Fonts\\consola.ttf"), 14.0f);
        ImGui::StyleColorsDark();
        ImGui_ImplWin32_Init(hwnd);
        ImGui_ImplDX11_Init(dev.Get(), ctx.Get());

        io.WantCaptureMouse = false;
        io.WantCaptureKeyboard = false;

        printf("[i] init done  clear={0,0,0,0}\n"); fflush(stdout);
    }

    void create_rtv() {
        ComPtr<ID3D11Texture2D> back;
        swap->GetBuffer(0, IID_PPV_ARGS(&back));
        dev->CreateRenderTargetView(back.Get(), nullptr, &rtv);
    }

    void create_blend() {
        D3D11_BLEND_DESC bd{};
        bd.RenderTarget[0].BlendEnable = TRUE;
        bd.RenderTarget[0].SrcBlend  = D3D11_BLEND_ONE;
        bd.RenderTarget[0].DestBlend = D3D11_BLEND_INV_SRC_ALPHA;
        bd.RenderTarget[0].BlendOp   = D3D11_BLEND_OP_ADD;
        bd.RenderTarget[0].SrcBlendAlpha  = D3D11_BLEND_ONE;
        bd.RenderTarget[0].DestBlendAlpha = D3D11_BLEND_INV_SRC_ALPHA;
        bd.RenderTarget[0].BlendOpAlpha   = D3D11_BLEND_OP_ADD;
        bd.RenderTarget[0].RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_ALL;
        dev->CreateBlendState(&bd, &blend);
    }

    void sync_position() {
        RECT rc; GetClientRect(target, &rc);
        POINT pt{}; ClientToScreen(target, &pt);
        SetWindowPos(hwnd, HWND_TOPMOST, pt.x, pt.y, rc.right, rc.bottom, SWP_NOACTIVATE);
        if (rc.right != last_w || rc.bottom != last_h) {
            last_w = rc.right; last_h = rc.bottom;
            rtv.Reset();
            ctx->OMSetRenderTargets(0, nullptr, nullptr);
            swap->ResizeBuffers(0, last_w, last_h, DXGI_FORMAT_UNKNOWN, 0);
            create_rtv();
        }
    }

    void begin_frame() {
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        auto& io = ImGui::GetIO();
        io.WantCaptureMouse = menu_open;
        io.WantCaptureKeyboard = menu_open;

        ImGui::SetNextWindowPos({0, 0});
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::Begin("##draw", nullptr,
            ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoBackground |
            ImGuiWindowFlags_NoInputs | ImGuiWindowFlags_NoNav |
            ImGuiWindowFlags_NoBringToFrontOnFocus);
    }

    void end_frame() {
        ImGui::End();
        ImGui::Render();

        const float clear[4] = {0, 0, 0, 0};
        ctx->OMSetRenderTargets(1, rtv.GetAddressOf(), nullptr);
        ctx->ClearRenderTargetView(rtv.Get(), clear);
        float blend_factor[4] = {0, 0, 0, 0};
        ctx->OMSetBlendState(blend.Get(), blend_factor, 0xFFFFFFFF);
        auto* dd = ImGui::GetDrawData();
        if (frame_count < 3) {
            printf("[i] frame %d  CmdListsCount=%d  DisplaySize=%.0fx%.0f\n",
                frame_count, dd->CmdListsCount, dd->DisplaySize.x, dd->DisplaySize.y);
            fflush(stdout);
        }
        frame_count++;
        ImGui_ImplDX11_RenderDrawData(dd);

        DXGI_PRESENT_PARAMETERS pp{};
        swap->Present1(1, 0, &pp);
    }

    void shutdown() {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
        if (hwnd) DestroyWindow(hwnd);
    }
};
