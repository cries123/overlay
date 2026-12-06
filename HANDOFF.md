# HANDOFF

## 1. Current stub.h — full file

```cpp
#pragma once
#include <stdint.h>

struct stub_ctx {
    uint64_t ga_base;
    uint64_t fn_domain_get;
    uint64_t fn_thread_attach;
    uint64_t fn_thread_detach;
    uint64_t fn_domain_assembly_open;
    uint64_t fn_assembly_get_image;
    uint64_t fn_class_from_name;
    uint64_t fn_class_get_type;
    uint64_t fn_type_get_object;
    uint64_t fn_find_any;
    uint64_t out[8];
    uint32_t max_stage;
    uint32_t pad_;
};

// out[] layout (stage 4):
//  [0] UnityEntry instance
//  [1] Game
//  [2] BattleModel
//  [3] WorldEntitiesModel
//  [4] Dictionary<int,BattleCharacterModel>
//  [5] dict count (as uint32 in low bits)
//  [6] BattleCameraModel
//  [7] BattleCharacterModel (self)

// Bisect stages:
//  0 — write constant 0xDEAD, return (proves call mechanism)
//  1 — domain_get only
//  2 — domain_get + thread_attach/detach
//  3 — domain_assembly_open + assembly_get_image + class_from_name
//  4 — full chain: class_get_type + type_get_object + find_any + chain walk

#pragma section("STUB", read, execute)
#pragma comment(linker, "/INCLUDE:stub_entry")

__declspec(allocate("STUB")) const char k_asm[]  = "Assembly-CSharp.dll";
__declspec(allocate("STUB")) const char k_asm2[] = "Assembly-CSharp";
__declspec(allocate("STUB")) const char k_ns[]   = "Game";
__declspec(allocate("STUB")) const char k_name[] = "UnityEntry";

#pragma code_seg(push, "STUB")

typedef void*  (*fn_domain_get)(void);
typedef void*  (*fn_thread_attach)(void*);
typedef void   (*fn_thread_detach)(void*);
typedef void*  (*fn_domain_assembly_open)(void*, const char*);
typedef void*  (*fn_assembly_get_image)(void*);
typedef void*  (*fn_class_from_name)(void*, const char*, const char*);
typedef void*  (*fn_class_get_type)(void*);
typedef void*  (*fn_type_get_object)(void*);
typedef void*  (*fn_find_any)(void*);

extern "C" __declspec(noinline) int __stdcall stub_entry(stub_ctx* c)
{
    uint64_t* o = c->out;
    for (int i = 0; i < 8; i++) o[i] = 0;
    uint32_t stage = c->max_stage;

    if (stage == 0) {
        o[0] = 0xDEAD;
        return 0;
    }

    void* domain = ((fn_domain_get)c->fn_domain_get)();
    if (!domain) return 1;
    o[0] = (uint64_t)domain;
    if (stage == 1) return 0;

    void* thread = ((fn_thread_attach)c->fn_thread_attach)(domain);
    if (stage == 2) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 0;
    }

    /* stage 3: open assembly directly, get image, find class */
    void* asm_ = ((fn_domain_assembly_open)c->fn_domain_assembly_open)(domain, k_asm);
    if (!asm_) {
        asm_ = ((fn_domain_assembly_open)c->fn_domain_assembly_open)(domain, k_asm2);
        if (!asm_) {
            if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
            return 3;
        }
    }
    void* img = ((fn_assembly_get_image)c->fn_assembly_get_image)(asm_);
    if (!img) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 4;
    }
    void* klass = ((fn_class_from_name)c->fn_class_from_name)(img, k_ns, k_name);
    if (!klass) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 5;
    }
    o[0] = (uint64_t)klass;
    o[1] = (uint64_t)asm_;
    o[2] = (uint64_t)img;
    if (stage == 3) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 0;
    }

    /* stage 4: full chain */
    void* type = ((fn_class_get_type)c->fn_class_get_type)(klass);
    if (!type) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 6;
    }
    void* tobj = ((fn_type_get_object)c->fn_type_get_object)(type);
    if (!tobj) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 6;
    }

    void* obj = ((fn_find_any)c->fn_find_any)(tobj);
    if (!obj) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 7;
    }
    if (*(void**)obj != klass) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 8;
    }

    void* game = *(void**)((char*)obj + 0x28);
    if (!game) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 9;
    }
    void* gm = *(void**)((char*)game + 0xD8);
    if (!gm) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 9;
    }
    void* bm = *(void**)((char*)gm + 0x10);
    if (!bm) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 10;
    }
    void* wem = *(void**)((char*)bm + 0x518);
    if (!wem) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 11;
    }
    void* dict = *(void**)((char*)wem + 0x18);
    if (!dict) {
        if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
        return 11;
    }

    o[0] = (uint64_t)obj;
    o[1] = (uint64_t)game;
    o[2] = (uint64_t)bm;
    o[3] = (uint64_t)wem;
    o[4] = (uint64_t)dict;
    o[5] = *(uint32_t*)((char*)dict + 0x20);

    void* cam = *(void**)((char*)bm + 0x358);
    o[6] = (uint64_t)cam;

    void* bem = *(void**)((char*)bm + 0x90);
    if (bem) {
        void* pe = *(void**)((char*)bem + 0xD0);
        if (pe)
            o[7] = *(uint64_t*)((char*)pe + 0x20);
    }

    if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
    return 0;
}

#pragma code_seg(pop)

static bool find_stub_section(const void** out, size_t* out_size)
{
    const unsigned char* base = (const unsigned char*)GetModuleHandleW(nullptr);
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const IMAGE_SECTION_HEADER* s = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; i++, s++) {
        if (!memcmp(s->Name, "STUB", 4) && s->Name[4] == 0) {
            *out = base + s->VirtualAddress;
            *out_size = s->Misc.VirtualSize;
            return true;
        }
    }
    return false;
}
```

## 2. Current EXEC_STUB handler in read.c — full function

```c
typedef ULONGLONG (NTAPI *STUB_FN)(void* output, ULONG outputSize);

static NTSTATUS HandleExecStub(PIRP Irp, PIO_STACK_LOCATION Stack, PULONG_PTR Bytes)
{
    ULONG inLen  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;

    if (inLen < sizeof(EXEC_REQUEST))
        return STATUS_BUFFER_TOO_SMALL;

    EXEC_REQUEST* req = (EXEC_REQUEST*)Irp->AssociatedIrp.SystemBuffer;

    if (req->StubSize == 0 || req->StubSize > STUB_MAX)
        return STATUS_INVALID_PARAMETER;
    if (req->OutputSize == 0 || req->OutputSize > OUTPUT_MAX)
        return STATUS_INVALID_PARAMETER;
    if (req->EntryOffset >= req->StubSize)
        return STATUS_INVALID_PARAMETER;
    if (inLen < sizeof(EXEC_REQUEST) + req->StubSize)
        return STATUS_BUFFER_TOO_SMALL;
    if (outLen < req->OutputSize)
        return STATUS_BUFFER_TOO_SMALL;

    ULONG pid        = req->ProcessId;
    ULONG stubSize   = req->StubSize;
    ULONG outputSize = req->OutputSize;
    PUCHAR stubSrc   = (PUCHAR)(req + 1);

    /* copy stub to non-paged pool before we overwrite SystemBuffer */
    PUCHAR stubCopy = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, stubSize, 'butS');
    if (!stubCopy)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlCopyMemory(stubCopy, stubSrc, stubSize);

    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(stubCopy, 'butS');
        return status;
    }

    HANDLE hProcess = NULL;
    status = OpenProcessHandle(process, &hProcess);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        ExFreePoolWithTag(stubCopy, 'butS');
        return status;
    }

    /* ---- allocate stub VA in target (PASSIVE_LEVEL) ---- */
    PVOID stubVa = NULL;
    SIZE_T stubRegion = stubSize;
    status = ZwAllocateVirtualMemory(hProcess, &stubVa, 0, &stubRegion,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(status))
        goto cleanup_handle;

    /* write stub code into target VA */
    SIZE_T written = 0;
    status = MmCopyVirtualMemory(
        PsGetCurrentProcess(), stubCopy,
        process, stubVa,
        stubSize, KernelMode, &written);
    if (!NT_SUCCESS(status))
        goto cleanup_stub;

    /* make stub executable */
    PVOID protBase = stubVa;
    SIZE_T protSize = stubRegion;
    ULONG oldProt = 0;
    status = ZwProtectVirtualMemory(hProcess, &protBase, &protSize,
                                    PAGE_EXECUTE_READ, &oldProt);
    if (!NT_SUCCESS(status))
        goto cleanup_stub;

    /* allocate output VA in target */
    PVOID outVa = NULL;
    SIZE_T outRegion = outputSize;
    status = ZwAllocateVirtualMemory(hProcess, &outVa, 0, &outRegion,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(status))
        goto cleanup_stub;

    /* init output VA: copy caller's data if present, otherwise zero */
    {
        PUCHAR initBuf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, outputSize, 'tinI');
        if (!initBuf) { status = STATUS_INSUFFICIENT_RESOURCES; goto cleanup_out; }
        RtlZeroMemory(initBuf, outputSize);
        ULONG initAvail = inLen - sizeof(EXEC_REQUEST) - stubSize;
        if (initAvail > 0 && initAvail <= outputSize)
            RtlCopyMemory(initBuf, stubSrc + stubSize, initAvail);
        MmCopyVirtualMemory(PsGetCurrentProcess(), initBuf,
                            process, outVa, outputSize, KernelMode, &written);
        ExFreePoolWithTag(initBuf, 'tinI');
    }

    /* ---- attach and execute ---- */
    {
        KAPC_STATE apcState;
        KeStackAttachProcess(process, &apcState);

        ULONG_PTR cr4 = __readcr4();
        BOOLEAN smap = (cr4 >> 21) & 1;
        BOOLEAN smep = (cr4 >> 20) & 1;

        KIRQL oldIrql;
        KeRaiseIrql(APC_LEVEL, &oldIrql);
        if (smep || smap)
            __writecr4(cr4 & ~((1ULL << 20) | (1ULL << 21)));

        __try {
            ((STUB_FN)((ULONG_PTR)stubVa + req->EntryOffset))(outVa, outputSize);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }

        /* copy output while SMAP is still cleared — outVa is user VA */
        if (NT_SUCCESS(status)) {
            __try {
                RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, outVa, outputSize);
                *Bytes = outputSize;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
            }
        }

        if (smep || smap)
            __writecr4(cr4);
        KeLowerIrql(oldIrql);

        KeUnstackDetachProcess(&apcState);
    }

    /* ---- cleanup (back at PASSIVE_LEVEL) ---- */
cleanup_out:
    {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(hProcess, &outVa, &freeSize, MEM_RELEASE);
    }

cleanup_stub:
    {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(hProcess, &stubVa, &freeSize, MEM_RELEASE);
    }

cleanup_handle:
    ZwClose(hProcess);
    ObDereferenceObject(process);
    ExFreePoolWithTag(stubCopy, 'butS');
    return status;
}
```

## 3. Current resolve_live_pointers and call sites in main.cpp

### Function definition

```cpp
static bool resolve_live_pointers(uintptr_t ga_base, bool dbg, uint32_t stage = 4) {
    stub_ctx ctx{};
    ctx.ga_base                = ga_base;
    ctx.fn_domain_get            = ga_base + 0x006FDE20;
    ctx.fn_thread_attach         = ga_base + 0x006FEB20;
    ctx.fn_thread_detach         = ga_base + 0x006FEB40;
    ctx.fn_domain_assembly_open  = ga_base + 0x006FDE10;
    ctx.fn_assembly_get_image    = ga_base + 0x006FDA80;
    ctx.fn_class_from_name       = ga_base + 0x006FDAE0;
    ctx.fn_class_get_type        = ga_base + 0x00635880;
    ctx.fn_type_get_object       = ga_base + 0x006FED30;
    ctx.fn_find_any              = ga_base + 0x062FB080;
    ctx.max_stage              = stage;

    if (!verify_rvas(ga_base, dbg)) {
        if (dbg) printf("[!] RVA verification failed — aborting stub call\n");
        return false;
    }

    const void* blob = nullptr;
    size_t blob_size = 0;
    if (!find_stub_section(&blob, &blob_size) || blob_size < 0x200) {
        if (dbg) printf("[!] STUB section missing or too small (%zu)\n", blob_size);
        return false;
    }
    uint32_t entry_off = (uint32_t)((const char*)&stub_entry - (const char*)blob);
    if (entry_off >= blob_size) {
        if (dbg) printf("[!] stub_entry outside STUB section (off=%u, size=%zu)\n",
                        entry_off, blob_size);
        return false;
    }
    if (dbg) printf("[*] exec_stub stage=%u blob=%zu entry_off=%u\n",
                    stage, blob_size, entry_off);
    if (!exec_stub(blob, (ULONG)blob_size, entry_off, &ctx, sizeof(ctx))) {
        if (dbg) printf("[!] exec_stub IOCTL failed\n");
        return false;
    }
    if (!ctx.out[0]) {
        if (dbg) printf("[!] stub returned nothing in out[0]\n");
        return false;
    }
    if (dbg) {
        printf("[+] stage %u result:\n", stage);
        for (int i = 0; i < 8; i++)
            if (ctx.out[i]) printf("    out[%d] = %016llX\n", i, ctx.out[i]);
    }
    if (stage == 4) {
        g_live = ctx;
        g_live_valid = true;
    }
    return true;
}
```

### Call site 1 — initial resolve (line ~875)

```cpp
    uint32_t bisect_stage = get_stage_arg();
    if (use_drv) {
        if (debug) printf("\n=== STUB RESOLVE (stage %u) ===\n", bisect_stage);
        if (resolve_live_pointers(base, debug, bisect_stage)) {
            if (debug) printf("[+] stub resolve OK\n");
        } else {
            if (debug) printf("[!] stub resolve FAILED — using RVA fallback\n");
```

### Call site 2 — re-resolve on stale data (line ~973)

```cpp
            if (!chain_valid && g_live_valid) {
                if (++gate_fail_count >= 300) {
                    gate_fail_count = 0;
                    resolve_live_pointers(base, debug);
                }
            } else {
                gate_fail_count = 0;
```

## 4. Stage map

| Stage | Gate | Return codes |
|-------|------|-------------|
| 0 | Write `0xDEAD` to `out[0]`, return | 0 = success |
| 1 | `il2cpp_domain_get()` | 0 = success, 1 = domain null |
| 2 | `il2cpp_thread_attach(domain)` then `il2cpp_thread_detach(thread)` | 0 = success |
| 3 | `il2cpp_domain_assembly_open(domain, "Assembly-CSharp.dll")` (fallback `"Assembly-CSharp"`), then `assembly_get_image`, then `class_from_name(img, "Game", "UnityEntry")` | 0 = success, 3 = assembly not found, 4 = image null, 5 = class not found |
| 4 | Full chain: `class_get_type` -> `type_get_object` -> `find_any` -> klass check -> pointer chain walk | 0 = success, 6 = type/tobj null, 7 = find_any returned null, 8 = klass mismatch, 9 = game/gm null, 10 = bm null, 11 = wem/dict null |

## 5. stub_ctx layout — every field in order

```
Offset  Size  Field
0x00    8     ga_base
0x08    8     fn_domain_get
0x10    8     fn_thread_attach
0x18    8     fn_thread_detach
0x20    8     fn_domain_assembly_open
0x28    8     fn_assembly_get_image
0x30    8     fn_class_from_name
0x38    8     fn_class_get_type
0x40    8     fn_type_get_object
0x48    8     fn_find_any
0x50    64    out[8]  (8 x uint64_t)
0x90    4     max_stage
0x94    4     pad_
Total: 0x98 (152 bytes)
```

## 6. Build flags for the overlay target

CMakeLists.txt:

```cmake
cmake_minimum_required(VERSION 3.20)
project(overlay LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Default build type: RelWithDebInfo
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "" FORCE)
endif()

add_executable(overlay WIN32 main.cpp)
set_target_properties(overlay PROPERTIES OUTPUT_NAME "wndhost")
target_link_libraries(overlay PRIVATE imgui_lib ntdll dcomp user32 shell32)

if(MSVC)
    target_link_options(overlay PRIVATE "/PDBALTPATH:%_PDB%")
endif()
```

Linker directives from stub.h (embedded via `#pragma`):

```
#pragma section("STUB", read, execute)
#pragma comment(linker, "/INCLUDE:stub_entry")
```

MSVC generates the STUB section from `__declspec(allocate("STUB"))` and `#pragma code_seg("STUB")`. The `/INCLUDE:stub_entry` forces the linker to pull in the stub function even though nothing calls it by name from C++ code.

Build command: `cmake --build build --config Release`

Effective MSVC flags (Release config): `/O2 /DNDEBUG /MD /std:c++20 /W3`

## 7. Open questions

1. **STUB_FN signature mismatch.** The driver's `STUB_FN` typedef is `ULONGLONG (NTAPI *)(void* output, ULONG outputSize)` but `stub_entry` is `int __stdcall (stub_ctx* c)`. The stub receives `outVa` as its first arg (which is the `stub_ctx*` from the caller's perspective — the ctx is copied to `outVa`). This works because both are `__stdcall` and the driver passes `outVa` (which points at the ctx data) as the first param. But the return type mismatch (`ULONGLONG` vs `int`) and the second `outputSize` param being ignored could cause stack issues on some calling conventions. Worth auditing.

2. **`fn_find_any` RVA `0x062FB080` is not verified.** It's not an `il2cpp_*` export — it's likely `UnityEngine.Object::FindAnyObjectByType` or similar internal. We verify the 8 `il2cpp_*` exports but not this one. If this RVA shifts on a game update, the stub will call garbage at stage 4.

3. **Chain walk offsets are hardcoded.** The `+0x28`, `+0xD8`, `+0x10`, `+0x518`, `+0x18`, `+0x20`, `+0x358`, `+0x90`, `+0xD0`, `+0x20` offsets in the stage 4 chain walk are from Il2CppDumper for the current game version. These will rot on game updates just like the static RVAs did. No verification mechanism for these yet.

4. **No STUB section relocation check.** The buddy flagged this — we should confirm the STUB section has zero relocations and that `VirtualSize >= 0x200` before calling. `find_stub_section` checks `VirtualSize` but doesn't check relocations. If the compiler emits a reloc inside the STUB section, the copied blob will have dangling fixups in the target process.

5. **`thread_detach` behavior when `thread_attach` returns the calling thread.** If the calling thread was already registered with il2cpp (the kernel thread attached to the game process), `thread_attach` returns the existing thread object. Calling `thread_detach` on it would unregister a thread that was already registered before we arrived, potentially crashing il2cpp later. May need to check whether `thread` is a newly created registration or a pre-existing one.

6. **Re-resolve cadence.** The re-resolve at frame 300+ fires every 300 gate failures. This means the stub runs repeatedly in the game's VA space under kernel attach. Each call does attach/detach which touches il2cpp's thread list. If the game is under GC pressure this could cause issues.
