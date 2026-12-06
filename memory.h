#pragma once
#include "process.h"
#include <vector>

struct Vector3 { float x, y, z; };

inline uintptr_t follow_chain(HANDLE, uintptr_t base, const ptrdiff_t* offsets, size_t count) {
    uintptr_t addr = base;
    for (size_t i = 0; i < count; ++i) {
        if (i < count - 1) addr = rpm<uintptr_t>(addr + offsets[i]);
        else addr += offsets[i];
    }
    return addr;
}

struct EntityEntry {
    Vector3 pos;
    uintptr_t ptr;
};

// <verify> all offsets — these are placeholders
inline std::vector<EntityEntry> read_entity_list(HANDLE, uintptr_t list_ptr,
    ptrdiff_t count_offset, ptrdiff_t array_offset, ptrdiff_t pos_offset)
{
    auto count = rpm<int32_t>(list_ptr + count_offset);
    auto array = rpm<uintptr_t>(list_ptr + array_offset);
    std::vector<EntityEntry> out;
    if (count <= 0 || count > 1024 || !array) return out;
    out.reserve(count);
    for (int32_t i = 0; i < count; ++i) {
        auto ent = rpm<uintptr_t>(array + i * sizeof(uintptr_t));
        if (ent) out.push_back({ rpm<Vector3>(ent + pos_offset), ent });
    }
    return out;
}
