#pragma once
#include "process.h"
#include <vector>
#include <string>
#include <optional>
#include <sstream>

struct Pattern {
    std::vector<std::optional<uint8_t>> bytes;
    explicit Pattern(const char* ida) {
        std::istringstream ss(ida);
        for (std::string tok; ss >> tok; )
            bytes.push_back(tok == "?" || tok == "??" ? std::nullopt
                : std::optional<uint8_t>((uint8_t)strtoul(tok.c_str(), nullptr, 16)));
    }
};

inline std::pair<uintptr_t, size_t> text_section(HANDLE proc, uintptr_t base) {
    IMAGE_DOS_HEADER dos{};
    ReadProcessMemory(proc, (void*)base, &dos, sizeof(dos), nullptr);
    IMAGE_NT_HEADERS64 nt{};
    ReadProcessMemory(proc, (void*)(base + dos.e_lfanew), &nt, sizeof(nt), nullptr);
    auto sec_off = base + dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        ReadProcessMemory(proc, (void*)(sec_off + i * sizeof(sh)), &sh, sizeof(sh), nullptr);
        if (memcmp(sh.Name, ".text", 5) == 0)
            return { base + sh.VirtualAddress, sh.Misc.VirtualSize };
    }
    throw std::runtime_error(".text not found");
}

inline uintptr_t scan(HANDLE proc, uintptr_t base, size_t size, const Pattern& pat) {
    std::vector<uint8_t> buf(size);
    ReadProcessMemory(proc, (void*)base, buf.data(), size, nullptr);
    for (size_t i = 0; i + pat.bytes.size() <= size; ++i) {
        bool match = true;
        for (size_t j = 0; j < pat.bytes.size() && match; ++j)
            if (pat.bytes[j] && *pat.bytes[j] != buf[i + j]) match = false;
        if (match) return base + i;
    }
    throw std::runtime_error("pattern not found");
}
