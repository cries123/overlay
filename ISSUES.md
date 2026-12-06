# EXEC_STUB BSOD Analysis

## What we have
The overlay uses a kernel driver (read.sys mapped via kdmapper) with an EXEC_STUB IOCTL
that copies a PIC stub into the target process, attaches via KeStackAttachProcess, clears
SMEP/SMAP in CR4, and calls the stub with interrupts disabled. The stub walks the il2cpp
runtime to resolve live pointers (domain_get -> thread_attach -> class_from_name ->
FindAnyObjectByType -> chain walk).

BSOD occurs when wndhost.exe calls the EXEC_STUB IOCTL (driver maps fine).

## Most likely causes (in order)

### 1. Page fault with interrupts disabled (IRQL_NOT_LESS_OR_EQUAL)
**This is almost certainly the cause.**
The stub calls il2cpp runtime functions while `_disable()` is active. With interrupts
disabled, the CPU is effectively at DISPATCH_LEVEL+. If ANY page touched by the il2cpp
functions is paged out (code or data), the page fault handler can't service it and the
system bugchecks with IRQL_NOT_LESS_OR_EQUAL.

The il2cpp functions (domain_get, thread_attach, class_from_name, etc.) are complex
user-mode code that may touch many pages — TLS, metadata tables, hash maps, string
pools. Any of those pages could be paged out.

**Fix:** Re-enable interrupts after clearing SMEP/SMAP but before calling the stub.
SMEP/SMAP state is in CR4, not affected by interrupt enable/disable. The `_disable()`
was only needed to prevent an interrupt handler from running user code while SMEP is
cleared, but that's a lesser risk than guaranteed BSODs on page faults.

Alternatively, pre-fault the relevant pages (touch them from user mode first), but
that's fragile.

### 2. il2cpp_thread_attach on a kernel thread
The stub calls `il2cpp_thread_attach(domain)` but we're executing on a kernel thread
(the IOCTL dispatch thread) that's attached to the target's address space. This function
expects a real user-mode thread with proper TLS. It may:
- Access `NtCurrentTeb()` which could be NULL or invalid in kernel context
- Try to register with the GC
- Allocate thread-local IL2CPP state

If this crashes, it would manifest as an access violation at an unexpected address.

**Fix:** Could skip thread_attach entirely if the stub only reads metadata (class lookups
don't strictly need GC registration). Or call it in a __try block within the stub.

### 3. Wrong function RVAs
The il2cpp export RVAs are hardcoded in main.cpp:
```
fn_domain_get          = ga_base + 0x006FDE20
fn_thread_attach       = ga_base + 0x006FEB20
fn_domain_get_assemblies = ga_base + 0x006FDE30
fn_assembly_get_image  = ga_base + 0x006FDA80
fn_class_from_name     = ga_base + 0x006FDAE0
fn_class_get_type      = ga_base + 0x00635880
fn_type_get_object     = ga_base + 0x006FED30
fn_find_any            = ga_base + 0x062FB080
```
If ANY of these are wrong (stale after a game update), the stub jumps to garbage
and crashes in kernel mode. The __try/__except around the call site may not catch
faults that occur at DISPATCH_LEVEL+ (with interrupts disabled).

**Fix:** Verify RVAs by reading the GameAssembly.dll export table at runtime before
calling the stub, or at minimum check them against the current binary's exports.

### 4. Entry offset wrong
stub_entry is at offset 0x20 within the STUB PE section (after string constants).
The offset is computed at runtime as `&stub_entry - blob_base`. If this calculation
is wrong, the CPU executes string bytes ("Game", "UnityEntry") or padding as code.

**Verification:** We confirmed via dumpbin that stub_entry is at section offset 0x20.
The runtime calculation should match, but worth logging entry_off in debug mode.

### 5. SMAP output copy (FIXED)
The outVa -> SystemBuffer copy was happening after SMAP was restored, causing the
kernel to fault on user VA access. This was fixed — the copy now happens before
CR4 restore.

## Recommended approach

The safest fix for issue #1 is to re-enable interrupts before calling the stub:

```c
_disable();
if (smep || smap)
    __writecr4(cr4 & ~((1ULL << 20) | (1ULL << 21)));
_enable();   // <-- re-enable here, SMEP/SMAP stay cleared in CR4

__try {
    ((STUB_FN)(...))(...);
} __except (...) { ... }

// copy output while SMAP still cleared
...

_disable();  // <-- disable again for CR4 restore
if (smep || smap)
    __writecr4(cr4);
_enable();
```

The risk: an interrupt handler could execute user-mode code while SMEP is cleared.
In practice this is unlikely during the brief stub execution window, and it's far
better than guaranteed BSODs from page faults.

## Files changed
- `driver/read.c` — EXEC_STUB handler, SMAP/SMEP/interrupt logic
- `reader.h` — exec_stub() sends init data + entry offset
- `stub.h` — PIC stub in STUB PE section, find_stub_section()
- `main.cpp` — resolve_live_pointers() builds stub_ctx, calls exec_stub

## Build
- Overlay: `cmake --build build --config Release` (output: build/Release/wndhost.exe)
- Driver: `driver/build.bat` (output: driver/read.sys)
- Both require VS18 (v145 toolset) + WDK 10.0.26100.0
