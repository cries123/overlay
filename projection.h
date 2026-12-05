#pragma once
#include "memory.h"
#include <optional>

struct Matrix4x4 { float m[4][4]; };
struct Vector2 { float x, y; };

inline Matrix4x4 read_view_proj(HANDLE proc, uintptr_t view_addr, uintptr_t proj_addr) {
    auto v = rpm<Matrix4x4>(proc, view_addr);
    auto p = rpm<Matrix4x4>(proc, proj_addr);
    Matrix4x4 vp{};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j)
            for (int k = 0; k < 4; ++k)
                vp.m[i][j] += v.m[i][k] * p.m[k][j];
    return vp;
}

inline std::optional<Vector2> world_to_screen(const Vector3& pos, const Matrix4x4& vp,
    float screen_w, float screen_h) {
    float x = pos.x * vp.m[0][0] + pos.y * vp.m[1][0] + pos.z * vp.m[2][0] + vp.m[3][0];
    float y = pos.x * vp.m[0][1] + pos.y * vp.m[1][1] + pos.z * vp.m[2][1] + vp.m[3][1];
    float w = pos.x * vp.m[0][3] + pos.y * vp.m[1][3] + pos.z * vp.m[2][3] + vp.m[3][3];
    if (w < 0.001f) return std::nullopt;
    float ndc_x = x / w, ndc_y = y / w;
    return Vector2{
        (1.f + ndc_x) * 0.5f * screen_w,
        (1.f - ndc_y) * 0.5f * screen_h
    };
}
