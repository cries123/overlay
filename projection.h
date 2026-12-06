#pragma once
#include "memory.h"
#include <optional>
#include <cmath>

struct Matrix4x4 { float v[16]; };
struct Vector2   { float x, y; };

inline Matrix4x4 read_view_proj(HANDLE, uintptr_t view_addr, uintptr_t proj_addr) {
    auto v = rpm<Matrix4x4>(view_addr);
    auto p = rpm<Matrix4x4>(proj_addr);
    Matrix4x4 vp{};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j)
            for (int k = 0; k < 4; ++k)
                vp.v[i + j * 4] += v.v[i + k * 4] * p.v[k + j * 4];
    return vp;
}

// Column-major MVP (Unity): clip = M * [x y z 1]^T
// NDC y is flipped for screen coords
inline std::optional<Vector2> world_to_screen(const Vector3& pos,
    const Matrix4x4& m, float sw, float sh)
{
    float w = m.v[3]*pos.x + m.v[7]*pos.y + m.v[11]*pos.z + m.v[15];
    if (w < 0.001f) return std::nullopt;
    float x = m.v[0]*pos.x + m.v[4]*pos.y + m.v[8]*pos.z  + m.v[12];
    float y = m.v[1]*pos.x + m.v[5]*pos.y + m.v[9]*pos.z  + m.v[13];
    return Vector2{
        (1.f + x / w) * 0.5f * sw,
        (1.f - y / w) * 0.5f * sh
    };
}

inline float distance(const Vector3& a, const Vector3& b) {
    float dx = a.x - b.x, dy = a.y - b.y, dz = a.z - b.z;
    return std::sqrt(dx*dx + dy*dy + dz*dz);
}
