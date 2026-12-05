#pragma once
#include "projection.h"
#include <d3d11.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <dxgi1_2.h>
#include <dcomp.h>
#include <wrl/client.h>
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")
#pragma comment(lib, "dcomp.lib")

using Microsoft::WRL::ComPtr;

struct Overlay {
    HWND hwnd{}, target{};
    ComPtr<ID3D11Device> dev;
    ComPtr<ID3D11DeviceContext> ctx;
    ComPtr<IDXGISwapChain1> swap;
    ComPtr<ID2D1DeviceContext> d2d;
    ComPtr<ID2D1SolidColorBrush> brush;
    ComPtr<IDWriteTextFormat> fmt;
    ComPtr<IDCompositionDevice> dcomp;
    ComPtr<IDCompositionTarget> dcomp_target;
    ComPtr<IDCompositionVisual> dcomp_visual;

    void init(HWND target_hwnd, HINSTANCE hinst) {
        target = target_hwnd;
        RECT rc; GetClientRect(target, &rc);
        POINT pt{}; ClientToScreen(target, &pt);
        int w = rc.right, h = rc.bottom;

        WNDCLASSEXW wc{ .cbSize = sizeof(wc), .lpfnWndProc = DefWindowProcW,
            .hInstance = hinst, .lpszClassName = L"Overlay" };
        RegisterClassExW(&wc);
        hwnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_NOREDIRECTIONBITMAP | WS_EX_NOACTIVATE,
            L"Overlay", nullptr, WS_POPUP, pt.x, pt.y, w, h, nullptr, nullptr, hinst, nullptr);
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);

        D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
        D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev, nullptr, &ctx);

        ComPtr<IDXGIDevice> dxgi_dev;
        dev.As(&dxgi_dev);
        ComPtr<IDXGIAdapter> adapter;
        dxgi_dev->GetAdapter(&adapter);
        ComPtr<IDXGIFactory2> factory;
        adapter->GetParent(IID_PPV_ARGS(&factory));

        DXGI_SWAP_CHAIN_DESC1 sd{ .Width = (UINT)w, .Height = (UINT)h,
            .Format = DXGI_FORMAT_B8G8R8A8_UNORM, .SampleDesc = {1, 0},
            .BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT, .BufferCount = 2,
            .SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD, .AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED };
        factory->CreateSwapChainForComposition(dev.Get(), &sd, nullptr, &swap);

        DCompositionCreateDevice(dxgi_dev.Get(), IID_PPV_ARGS(&dcomp));
        dcomp->CreateTargetForHwnd(hwnd, TRUE, &dcomp_target);
        dcomp->CreateVisual(&dcomp_visual);
        dcomp_visual->SetContent(swap.Get());
        dcomp_target->SetRoot(dcomp_visual.Get());
        dcomp->Commit();

        ComPtr<ID2D1Factory1> d2d_factory;
        D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, d2d_factory.GetAddressOf());
        ComPtr<ID2D1Device> d2d_dev;
        d2d_factory->CreateDevice(dxgi_dev.Get(), &d2d_dev);
        d2d_dev->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &d2d);

        ComPtr<IDXGISurface> surface;
        swap->GetBuffer(0, IID_PPV_ARGS(&surface));
        auto bp = D2D1::BitmapProperties1(D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED));
        ComPtr<ID2D1Bitmap1> bmp;
        d2d->CreateBitmapFromDxgiSurface(surface.Get(), bp, &bmp);
        d2d->SetTarget(bmp.Get());

        d2d->CreateSolidColorBrush(D2D1::ColorF(1, 0, 0, 1), &brush);
        ComPtr<IDWriteFactory> dw;
        DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)dw.GetAddressOf());
        dw->CreateTextFormat(L"Consolas", nullptr, DWRITE_FONT_WEIGHT_BOLD,
            DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 14.f, L"en-us", &fmt);
    }

    void sync_position() {
        RECT rc; GetClientRect(target, &rc);
        POINT pt{}; ClientToScreen(target, &pt);
        SetWindowPos(hwnd, HWND_TOPMOST, pt.x, pt.y, rc.right, rc.bottom, SWP_NOACTIVATE);
    }

    void begin_frame() {
        d2d->BeginDraw();
        d2d->Clear(D2D1::ColorF(0, 0, 0, 0));
    }

    void draw_label(float x, float y, const wchar_t* text) {
        d2d->DrawText(text, (UINT32)wcslen(text), fmt.Get(),
            D2D1::RectF(x - 30, y - 10, x + 70, y + 10), brush.Get());
    }

    void end_frame() {
        d2d->EndDraw();
        DXGI_PRESENT_PARAMETERS pp{};
        swap->Present1(1, 0, &pp);
    }
};
