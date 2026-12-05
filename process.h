#pragma once
#include <Windows.h>
#include <TlHelp32.h>
#include <winternl.h>
#include <string>
#include <stdexcept>
#include <cstdint>

struct Module { uintptr_t base; size_t size; };

struct LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
};

inline DWORD pid_by_name(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{ .dwSize = sizeof(pe) };
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (_wcsicmp(pe.szExeFile, name) == 0) { CloseHandle(snap); return pe.th32ProcessID; }
    CloseHandle(snap);
    throw std::runtime_error("process not found");
}

inline Module module_from_peb(HANDLE proc, const wchar_t* name) {
    PROCESS_BASIC_INFORMATION pbi{};
    NtQueryInformationProcess(proc, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr);
    PEB peb{};
    ReadProcessMemory(proc, pbi.PebBaseAddress, &peb, sizeof(peb), nullptr);
    PEB_LDR_DATA ldr{};
    ReadProcessMemory(proc, peb.Ldr, &ldr, sizeof(ldr), nullptr);
    auto head = &reinterpret_cast<PEB_LDR_DATA*>(peb.Ldr)->InMemoryOrderModuleList;
    LIST_ENTRY entry{};
    ReadProcessMemory(proc, &head->Flink, &entry, sizeof(entry), nullptr);
    for (auto cur = entry.Flink; cur != head; ) {
        LDR_ENTRY mod{};
        auto base_ptr = CONTAINING_RECORD(cur, LDR_ENTRY, InMemoryOrderLinks);
        ReadProcessMemory(proc, base_ptr, &mod, sizeof(mod), nullptr);
        wchar_t buf[260]{};
        ReadProcessMemory(proc, mod.FullDllName.Buffer, buf, min(mod.FullDllName.Length, (USHORT)sizeof(buf)), nullptr);
        if (wcsstr(buf, name))
            return { reinterpret_cast<uintptr_t>(mod.DllBase), mod.SizeOfImage };
        ReadProcessMemory(proc, &cur->Flink, &cur, sizeof(cur), nullptr);
    }
    throw std::runtime_error("module not found");
}

inline HANDLE attach(const wchar_t* proc_name) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid_by_name(proc_name));
    if (!h) throw std::runtime_error("OpenProcess failed");
    return h;
}
