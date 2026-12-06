#pragma once
#include "reader.h"
#include <TlHelp32.h>
#include <winternl.h>
#include <stdexcept>
#include <cstdio>

#pragma comment(lib, "ntdll.lib")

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

inline DWORD query_handle_access(HANDLE h) {
    BYTE buf[64]{};
    ULONG len = 0;
    auto status = NtQueryObject(h, (OBJECT_INFORMATION_CLASS)0, buf, sizeof(buf), &len);
    DWORD access = 0;
    if (status == 0)
        memcpy(&access, buf, sizeof(access));
    printf("[*] NtQueryObject status=0x%lX  returnedLen=%lu  GrantedAccess=0x%lX\n",
        status, len, access);
    printf("    VM_READ(0x%X)=%s  VM_OP(0x%X)=%s  QUERY_INFO(0x%X)=%s\n",
        PROCESS_VM_READ,       (access & PROCESS_VM_READ)              ? "yes" : "NO",
        PROCESS_VM_OPERATION,  (access & PROCESS_VM_OPERATION)         ? "yes" : "NO",
        PROCESS_QUERY_INFORMATION, (access & PROCESS_QUERY_INFORMATION) ? "yes" : "NO");
    return access;
}

inline bool test_rpm(HANDLE proc) {
    PROCESS_BASIC_INFORMATION pbi{};
    NtQueryInformationProcess(proc, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr);
    uint8_t byte = 0;
    SetLastError(0);
    BOOL ok = ReadProcessMemory(proc, pbi.PebBaseAddress, &byte, 1, nullptr);
    printf("[*] test RPM 1 byte at PEB(0x%p): ok=%d  err=%lu\n",
        (void*)pbi.PebBaseAddress, ok, GetLastError());
    return ok != 0;
}

inline Module module_from_peb(HANDLE proc, const wchar_t* name) {
    PROCESS_BASIC_INFORMATION pbi{};
    NtQueryInformationProcess(proc, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr);
    uintptr_t peb_addr = (uintptr_t)pbi.PebBaseAddress;
    PEB peb{};
    read_mem(peb_addr, &peb, sizeof(peb));
    PEB_LDR_DATA ldr{};
    read_mem((uintptr_t)peb.Ldr, &ldr, sizeof(ldr));
    auto head = &reinterpret_cast<PEB_LDR_DATA*>(peb.Ldr)->InMemoryOrderModuleList;
    LIST_ENTRY entry{};
    read_mem((uintptr_t)&head->Flink, &entry, sizeof(entry));
    for (auto cur = entry.Flink; cur != head; ) {
        LDR_ENTRY mod{};
        auto base_ptr = CONTAINING_RECORD(cur, LDR_ENTRY, InMemoryOrderLinks);
        read_mem((uintptr_t)base_ptr, &mod, sizeof(mod));
        wchar_t buf[260]{};
        read_mem((uintptr_t)mod.BaseDllName.Buffer, buf,
            min(mod.BaseDllName.Length, (USHORT)sizeof(buf)));
        if (_wcsicmp(buf, name) == 0)
            return { reinterpret_cast<uintptr_t>(mod.DllBase), mod.SizeOfImage };
        read_mem((uintptr_t)&cur->Flink, &cur, sizeof(cur));
    }
    throw std::runtime_error("module not found");
}

inline void enumerate_peb_modules(HANDLE proc) {
    PROCESS_BASIC_INFORMATION pbi{};
    auto status = NtQueryInformationProcess(proc, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr);
    printf("  NtQueryInformationProcess status=0x%lX  PEB=0x%p\n", status, (void*)pbi.PebBaseAddress);

    PEB peb{};
    bool ok = read_mem((uintptr_t)pbi.PebBaseAddress, &peb, sizeof(peb));
    printf("  ReadPEB ok=%d  Ldr=0x%p\n", ok, peb.Ldr);
    if (!ok || !peb.Ldr) return;

    PEB_LDR_DATA ldr{};
    ok = read_mem((uintptr_t)peb.Ldr, &ldr, sizeof(ldr));
    printf("  ReadLdr ok=%d\n", ok);
    if (!ok) return;

    auto head = &reinterpret_cast<PEB_LDR_DATA*>(peb.Ldr)->InMemoryOrderModuleList;
    LIST_ENTRY entry{};
    read_mem((uintptr_t)&head->Flink, &entry, sizeof(entry));
    int n = 0;
    for (auto cur = entry.Flink; cur != head && n < 200; ++n) {
        LDR_ENTRY mod{};
        auto base_ptr = CONTAINING_RECORD(cur, LDR_ENTRY, InMemoryOrderLinks);
        read_mem((uintptr_t)base_ptr, &mod, sizeof(mod));
        wchar_t buf[260]{};
        read_mem((uintptr_t)mod.BaseDllName.Buffer, buf,
            min(mod.BaseDllName.Length, (USHORT)sizeof(buf)));
        printf("  [%d] %ls  base=0x%llX  size=0x%X\n", n, buf,
            (unsigned long long)reinterpret_cast<uintptr_t>(mod.DllBase), mod.SizeOfImage);
        read_mem((uintptr_t)&cur->Flink, &cur, sizeof(cur));
    }
    printf("  total: %d modules\n", n);
}

inline DWORD find_parent_pid(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{ .dwSize = sizeof(pe) };
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (pe.th32ProcessID == pid) { CloseHandle(snap); return pe.th32ParentProcessID; }
    CloseHandle(snap);
    return 0;
}

inline HANDLE try_systemwide_scan(DWORD target_pid) {
    printf("\n=== system-wide handle scan ===\n");

    // Use extended handle info (class 64) for correct x64 handle values
    struct HANDLE_ENTRY_EX {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };
    struct HANDLE_INFO_EX {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        HANDLE_ENTRY_EX Handles[1];
    };

    // Phase 1: open a probe handle BEFORE snapshotting the table
    HANDLE probe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target_pid);
    if (!probe) {
        printf("[!] can't even open game with QUERY_LIMITED err=%lu\n", GetLastError());
        return nullptr;
    }
    DWORD my_pid = GetCurrentProcessId();

    ULONG sz = 1 << 24; // 16MB
    auto* info = (HANDLE_INFO_EX*)malloc(sz);
    NTSTATUS st;
    while ((st = NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)64, info, sz, nullptr))
            == (NTSTATUS)0xC0000004) {
        sz *= 2;
        info = (HANDLE_INFO_EX*)realloc(info, sz);
    }
    if (st != 0) {
        printf("[!] NtQuerySystemInformation(64) failed 0x%lX\n", st);
        free(info); CloseHandle(probe);
        return nullptr;
    }
    printf("[*] system has %llu handles\n", (unsigned long long)info->NumberOfHandles);
    PVOID game_object = nullptr;
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        auto& e = info->Handles[i];
        if (e.UniqueProcessId == my_pid && e.HandleValue == (ULONG_PTR)probe) {
            game_object = e.Object;
            break;
        }
    }
    CloseHandle(probe);
    if (!game_object) {
        printf("[!] couldn't find probe handle in table (race?)\n");
        free(info);
        return nullptr;
    }
    printf("[*] game kernel object = %p\n", game_object);

    // Phase 2: find ALL handles to the game, dump access summary
    printf("[*] handles to game across all processes:\n");
    int total_handles = 0;
    int vm_read_handles = 0;
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        auto& e = info->Handles[i];
        if (e.Object != game_object) continue;
        ++total_handles;
        bool has_vmr = (e.GrantedAccess & PROCESS_VM_READ) != 0;
        if (has_vmr) ++vm_read_handles;
        printf("    pid=%-6llu handle=0x%-6llX access=0x%-8lX VM_READ=%s\n",
            (unsigned long long)e.UniqueProcessId,
            (unsigned long long)e.HandleValue,
            e.GrantedAccess,
            has_vmr ? "YES" : "no");
    }
    printf("[*] total=%d  with VM_READ=%d  with DUP_HANDLE=%d\n",
        total_handles, vm_read_handles,
        [&]{ int c=0; for(ULONG_PTR i=0;i<info->NumberOfHandles;++i)
            if(info->Handles[i].Object==game_object && (info->Handles[i].GrantedAccess&0x40)) ++c;
        return c; }());

    if (vm_read_handles == 0) {
        printf("[!] no handle in the entire system has VM_READ to game\n");
        free(info);
        return nullptr;
    }

    // Phase 3: duplicate from processes that have VM_READ handles
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        auto& e = info->Handles[i];
        if (e.Object != game_object) continue;
        if (!(e.GrantedAccess & PROCESS_VM_READ)) continue;
        if (e.UniqueProcessId == my_pid) continue;

        DWORD donor_pid = (DWORD)e.UniqueProcessId;
        printf("[*] trying dup from pid=%lu handle=0x%llX (access=0x%lX)...\n",
            donor_pid, (unsigned long long)e.HandleValue, e.GrantedAccess);

        // Try multiple access masks — PPL restricts what it grants
        HANDLE donor = nullptr;
        struct { DWORD mask; const char* name; } attempts[] = {
            { PROCESS_DUP_HANDLE, "DUP_HANDLE(0x40)" },
            { PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, "DUP_HANDLE|QUERY_LIMITED(0x1040)" },
        };
        for (auto& a : attempts) {
            SetLastError(0);
            donor = OpenProcess(a.mask, FALSE, donor_pid);
            DWORD err = GetLastError();
            printf("    OpenProcess(%s) on pid=%lu: %s  err=%lu\n",
                a.name, donor_pid, donor ? "ok" : "FAILED", err);
            if (donor) break;
        }
        if (!donor) continue;
        HANDLE dup = nullptr;
        if (DuplicateHandle(donor, (HANDLE)e.HandleValue,
                GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup) {
            if (test_rpm(dup)) {
                printf("[+] WORKING handle from pid=%lu\n", donor_pid);
                CloseHandle(donor);
                free(info);
                return dup;
            }
            CloseHandle(dup);
        }
        CloseHandle(donor);
    }

    free(info);
    return nullptr;
}

inline HANDLE attach(const wchar_t* proc_name, DWORD& pid_out) {
    pid_out = pid_by_name(proc_name);

    // 1. Direct open with QUERY_INFORMATION | VM_READ
    printf("\n=== direct open: QUERY_INFO | VM_READ (0x%X) ===\n",
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ);
    SetLastError(0);
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid_out);
    if (h) {
        printf("[+] OpenProcess ok  handle=0x%p  err=%lu\n", (void*)h, GetLastError());
        query_handle_access(h);
        if (test_rpm(h)) return h;
        printf("[!] VM_READ stripped, closing\n");
        CloseHandle(h);
    } else {
        printf("[!] OpenProcess FAILED err=%lu\n", GetLastError());
    }

    // 2. Try ALL_ACCESS
    printf("\n=== direct open: ALL_ACCESS (0x%X) ===\n", PROCESS_ALL_ACCESS);
    SetLastError(0);
    h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid_out);
    if (h) {
        printf("[+] OpenProcess ok  handle=0x%p  err=%lu\n", (void*)h, GetLastError());
        query_handle_access(h);
        if (test_rpm(h)) return h;
        printf("[!] ALL_ACCESS also stripped, closing\n");
        CloseHandle(h);
    } else {
        printf("[!] OpenProcess(ALL_ACCESS) FAILED err=%lu\n", GetLastError());
    }

    // 3. DebugActiveProcess — kernel creates the handle, may bypass ObRegisterCallbacks
    printf("\n=== DebugActiveProcess ===\n");
    SetLastError(0);
    if (DebugActiveProcess(pid_out)) {
        printf("[+] DebugActiveProcess succeeded\n");
        SetLastError(0);
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid_out);
        if (h) {
            printf("[+] post-debug OpenProcess ok  handle=0x%p\n", (void*)h);
            if (test_rpm(h)) {
                DebugActiveProcessStop(pid_out);
                return h;
            }
            CloseHandle(h);
        } else {
            printf("[!] post-debug OpenProcess failed err=%lu\n", GetLastError());
        }
        DebugActiveProcessStop(pid_out);
        printf("[!] debug attach didn't help\n");
    } else {
        printf("[!] DebugActiveProcess failed err=%lu\n", GetLastError());
    }

    // 4. Pseudo-handle duplication — open game with DUP_HANDLE, dup its own -1
    printf("\n=== pseudo-handle duplication ===\n");
    {
        DWORD masks[] = { PROCESS_DUP_HANDLE,
                          PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                          PROCESS_ALL_ACCESS };
        const char* names[] = { "DUP_HANDLE(0x40)", "DUP_HANDLE|QUERY_LIMITED(0x1040)", "ALL_ACCESS" };
        for (int m = 0; m < 3; ++m) {
            SetLastError(0);
            HANDLE game_dup = OpenProcess(masks[m], FALSE, pid_out);
            printf("[*] OpenProcess(%s): %s  err=%lu\n", names[m],
                game_dup ? "ok" : "FAILED", GetLastError());
            if (!game_dup) continue;

            // Try duplicating the game's pseudo-handle (-1) into our process
            HANDLE real = nullptr;
            SetLastError(0);
            BOOL ok = DuplicateHandle(game_dup, (HANDLE)(LONG_PTR)-1,
                GetCurrentProcess(), &real,
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, 0);
            printf("    DuplicateHandle(pseudo -1): ok=%d  err=%lu  real=0x%p\n",
                ok, GetLastError(), (void*)real);
            if (ok && real) {
                printf("    testing RPM through duplicated pseudo-handle...\n");
                if (test_rpm(real)) {
                    printf("[+] PSEUDO-HANDLE TRICK WORKED\n");
                    CloseHandle(game_dup);
                    return real;
                }
                CloseHandle(real);
            }

            // Also try duplicating with DUPLICATE_SAME_ACCESS (don't request specific rights)
            real = nullptr;
            SetLastError(0);
            ok = DuplicateHandle(game_dup, (HANDLE)(LONG_PTR)-1,
                GetCurrentProcess(), &real, 0, FALSE, DUPLICATE_SAME_ACCESS);
            printf("    DuplicateHandle(pseudo -1, SAME_ACCESS): ok=%d  err=%lu  real=0x%p\n",
                ok, GetLastError(), (void*)real);
            if (ok && real) {
                printf("    testing RPM through same-access dup...\n");
                query_handle_access(real);
                if (test_rpm(real)) {
                    printf("[+] PSEUDO-HANDLE SAME_ACCESS WORKED\n");
                    CloseHandle(game_dup);
                    return real;
                }
                CloseHandle(real);
            }
            CloseHandle(game_dup);
        }
    }

    // 5. System-wide handle scan
    h = try_systemwide_scan(pid_out);
    if (h) return h;

    throw std::runtime_error("all attach methods failed — no VM_READ handle");
}
