#pragma once
#include "process.h"
#include <vector>
#include <span>

struct Vector3 { float x, y, z; };

template<typename T>
inline T rpm(HANDLE proc, uintptr_t addr) {
    T val{};
    ReadProcessMemory(proc, (void*)addr, &val, sizeof(T), nullptr);
    return val;
}

inline uintptr_t follow_chain(HANDLE proc, uintptr_t base, std::span<const ptrdiff_t> offsets) {
    uintptr_t addr = base;
    for (size_t i = 0; i < offsets.size(); ++i) {
        if (i < offsets.size() - 1) addr = rpm<uintptr_t>(proc, addr + offsets[i]);
        else addr += offsets[i];
    }
    return addr;
}

inline std::vector<Vector3> read_entity_positions(HANDLE proc, uintptr_t list_ptr,
    ptrdiff_t count_offset, ptrdiff_t array_offset, ptrdiff_t pos_offset) {
    auto count = rpm<int32_t>(proc, list_ptr + count_offset);
    auto array = rpm<uintptr_t>(proc, list_ptr + array_offset);
    std::vector<Vector3> out;
    out.reserve(count);
    for (int32_t i = 0; i < count; ++i) {
        auto ent = rpm<uintptr_t>(proc, array + i * sizeof(uintptr_t));
        if (ent) out.push_back(rpm<Vector3>(proc, ent + pos_offset));
    }
    return out;
}
