#include <ntifs.h>
#include <intrin.h>

NTKERNELAPI NTSTATUS MmCopyVirtualMemory(
    PEPROCESS SourceProcess,
    PVOID     SourceAddress,
    PEPROCESS TargetProcess,
    PVOID     TargetAddress,
    SIZE_T    BufferSize,
    KPROCESSOR_MODE PreviousMode,
    PSIZE_T   ReturnSize);

NTKERNELAPI NTSTATUS IoCreateDriver(
    PUNICODE_STRING      DriverName,
    PDRIVER_INITIALIZE   InitializationFunction);

NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
    HANDLE    ProcessHandle,
    PVOID     *BaseAddress,
    PSIZE_T   RegionSize,
    ULONG     NewProtect,
    PULONG    OldProtect);

/* device/symlink names built on the stack to avoid plaintext in .data */
#define DRV_XOR_KEY 0x4B

static void drv_decrypt_w(WCHAR* dst, const WCHAR* src, int len)
{
    int i;
    for (i = 0; i < len; i++)
        dst[i] = src[i] ^ DRV_XOR_KEY;
}

/* encrypted L"\\Device\\RdrSync" (15 chars + null) */
static const WCHAR enc_device_name[] = {
    L'\\'^DRV_XOR_KEY, L'D'^DRV_XOR_KEY, L'e'^DRV_XOR_KEY, L'v'^DRV_XOR_KEY,
    L'i'^DRV_XOR_KEY, L'c'^DRV_XOR_KEY, L'e'^DRV_XOR_KEY, L'\\'^DRV_XOR_KEY,
    L'R'^DRV_XOR_KEY, L'd'^DRV_XOR_KEY, L'r'^DRV_XOR_KEY, L'S'^DRV_XOR_KEY,
    L'y'^DRV_XOR_KEY, L'n'^DRV_XOR_KEY, L'c'^DRV_XOR_KEY, L'\0'^DRV_XOR_KEY
};
/* encrypted L"\\GLOBAL??\\RdrSync" (17 chars + null) */
static const WCHAR enc_symlink_name[] = {
    L'\\'^DRV_XOR_KEY, L'G'^DRV_XOR_KEY, L'L'^DRV_XOR_KEY, L'O'^DRV_XOR_KEY,
    L'B'^DRV_XOR_KEY, L'A'^DRV_XOR_KEY, L'L'^DRV_XOR_KEY, L'?'^DRV_XOR_KEY,
    L'?'^DRV_XOR_KEY, L'\\'^DRV_XOR_KEY, L'R'^DRV_XOR_KEY, L'd'^DRV_XOR_KEY,
    L'r'^DRV_XOR_KEY, L'S'^DRV_XOR_KEY, L'y'^DRV_XOR_KEY, L'n'^DRV_XOR_KEY,
    L'c'^DRV_XOR_KEY, L'\0'^DRV_XOR_KEY
};
/* encrypted L"\\Driver\\RdrSync" (15 chars + null) */
static const WCHAR enc_driver_name[] = {
    L'\\'^DRV_XOR_KEY, L'D'^DRV_XOR_KEY, L'r'^DRV_XOR_KEY, L'i'^DRV_XOR_KEY,
    L'v'^DRV_XOR_KEY, L'e'^DRV_XOR_KEY, L'r'^DRV_XOR_KEY, L'\\'^DRV_XOR_KEY,
    L'R'^DRV_XOR_KEY, L'd'^DRV_XOR_KEY, L'r'^DRV_XOR_KEY, L'S'^DRV_XOR_KEY,
    L'y'^DRV_XOR_KEY, L'n'^DRV_XOR_KEY, L'c'^DRV_XOR_KEY, L'\0'^DRV_XOR_KEY
};

#define IOCTL_READ_MEMORY  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_EXEC_STUB    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define RW_MAX_SIZE  4096
#define STUB_MAX     (64 * 1024)
#define OUTPUT_MAX   4096

typedef struct _READ_REQUEST {
    ULONG     ProcessId;
    ULONG     Size;
    ULONGLONG Address;
} READ_REQUEST;

typedef struct _WRITE_REQUEST {
    ULONG     ProcessId;
    ULONG     Size;
    ULONGLONG Address;
} WRITE_REQUEST;

typedef struct _EXEC_REQUEST {
    ULONG     ProcessId;
    ULONG     StubSize;
    ULONG     OutputSize;
    ULONG     EntryOffset;
} EXEC_REQUEST;

static PDEVICE_OBJECT g_DeviceObject = NULL;
static WCHAR g_SymBuf[18];
static UNICODE_STRING g_SymLink = { 0, 0, NULL };

/* ---- helpers ---- */

static NTSTATUS OpenProcessHandle(PEPROCESS Process, PHANDLE Handle)
{
    return ObOpenObjectByPointer(
        Process, OBJ_KERNEL_HANDLE, NULL,
        PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, Handle);
}

/* ---- read (attach + per-page copy, fault-tolerant) ---- */

static NTSTATUS HandleRead(PIRP Irp, PIO_STACK_LOCATION Stack, PULONG_PTR Bytes)
{
    if (Stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(READ_REQUEST))
        return STATUS_BUFFER_TOO_SMALL;

    READ_REQUEST* req = (READ_REQUEST*)Irp->AssociatedIrp.SystemBuffer;

    if (req->Size == 0 || req->Size > RW_MAX_SIZE)
        return STATUS_INVALID_PARAMETER;
    if (Stack->Parameters.DeviceIoControl.OutputBufferLength < req->Size)
        return STATUS_BUFFER_TOO_SMALL;
    if (req->Address == 0)
        return STATUS_INVALID_PARAMETER;

    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->ProcessId, &process);
    if (!NT_SUCCESS(status))
        return status;

    KAPC_STATE apcState;
    KeStackAttachProcess(process, &apcState);

    /* clear SMAP/SMEP so kernel can read user-mode pages */
    ULONG_PTR cr4 = __readcr4();
    BOOLEAN clearBits = ((cr4 >> 20) & 1) || ((cr4 >> 21) & 1);
    if (clearBits)
        __writecr4(cr4 & ~((1ULL << 20) | (1ULL << 21)));

    PUCHAR dst = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    ULONGLONG src = req->Address;
    ULONG remaining = req->Size;
    SIZE_T copied = 0;

    while (remaining > 0) {
        ULONG chunk = remaining;
        if (chunk > 4096) chunk = 4096;

        __try {
            RtlCopyMemory(dst + copied, (PVOID)src, chunk);
            copied += chunk;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            RtlZeroMemory(dst + copied, chunk);
            copied += chunk;
            if (remaining == req->Size) {
                status = GetExceptionCode();
                break;
            }
        }
        src += chunk;
        remaining -= chunk;
    }

    /* always restore cr4 */
    if (clearBits)
        __writecr4(cr4);

    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(process);

    *Bytes = copied;
    if (copied == req->Size) status = STATUS_SUCCESS;
    return status;
}

/* ---- write ---- */

static NTSTATUS HandleWrite(PIRP Irp, PIO_STACK_LOCATION Stack, PULONG_PTR Bytes)
{
    ULONG inLen = Stack->Parameters.DeviceIoControl.InputBufferLength;
    if (inLen < sizeof(WRITE_REQUEST))
        return STATUS_BUFFER_TOO_SMALL;

    WRITE_REQUEST* req = (WRITE_REQUEST*)Irp->AssociatedIrp.SystemBuffer;

    if (req->Size == 0 || req->Size > RW_MAX_SIZE)
        return STATUS_INVALID_PARAMETER;
    if (inLen < sizeof(WRITE_REQUEST) + req->Size)
        return STATUS_BUFFER_TOO_SMALL;
    if (req->Address == 0)
        return STATUS_INVALID_PARAMETER;

    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->ProcessId, &process);
    if (!NT_SUCCESS(status))
        return status;

    PUCHAR data = (PUCHAR)(req + 1);
    SIZE_T copied = 0;
    __try {
        status = MmCopyVirtualMemory(
            PsGetCurrentProcess(), data,
            process, (PVOID)req->Address,
            (SIZE_T)req->Size, KernelMode, &copied);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        copied = 0;
    }

    ObDereferenceObject(process);
    *Bytes = copied;
    return status;
}

/* ---- exec stub (single-arg fused-buffer ABI) ---- */

typedef NTSTATUS (NTAPI *STUB_FN)(void* param);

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
    if (inLen < sizeof(EXEC_REQUEST) + req->StubSize + req->OutputSize)
        return STATUS_BUFFER_TOO_SMALL;
    if (outLen < req->OutputSize)
        return STATUS_BUFFER_TOO_SMALL;

    ULONG pid        = req->ProcessId;
    ULONG stubSize   = req->StubSize;
    ULONG ctxSize    = req->OutputSize;
    ULONG entryOff   = req->EntryOffset;
    PUCHAR stubSrc   = (PUCHAR)(req + 1);
    PUCHAR ctxSrc    = stubSrc + stubSize;

    /* copy stub + ctx to non-paged pool before we overwrite SystemBuffer */
    PUCHAR stubCopy = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, stubSize, 'butS');
    PUCHAR ctxCopy  = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, ctxSize, 'xtcS');
    if (!stubCopy || !ctxCopy) {
        if (stubCopy) ExFreePoolWithTag(stubCopy, 'butS');
        if (ctxCopy)  ExFreePoolWithTag(ctxCopy, 'xtcS');
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(stubCopy, stubSrc, stubSize);
    RtlCopyMemory(ctxCopy, ctxSrc, ctxSize);

    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(stubCopy, 'butS');
        ExFreePoolWithTag(ctxCopy, 'xtcS');
        return status;
    }

    HANDLE hProcess = NULL;
    status = OpenProcessHandle(process, &hProcess);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        ExFreePoolWithTag(stubCopy, 'butS');
        ExFreePoolWithTag(ctxCopy, 'xtcS');
        return status;
    }

    /* allocate stub VA in target */
    PVOID stubVa = NULL;
    SIZE_T stubRegion = stubSize;
    status = ZwAllocateVirtualMemory(hProcess, &stubVa, 0, &stubRegion,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(status))
        goto cleanup_handle;

    /* write stub code */
    SIZE_T written = 0;
    __try {
        status = MmCopyVirtualMemory(
            PsGetCurrentProcess(), stubCopy,
            process, stubVa,
            stubSize, KernelMode, &written);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    if (!NT_SUCCESS(status))
        goto cleanup_stub;

    /* make stub executable */
    {
        PVOID protBase = stubVa;
        SIZE_T protSize = stubRegion;
        ULONG oldProt = 0;
        status = ZwProtectVirtualMemory(hProcess, &protBase, &protSize,
                                        PAGE_EXECUTE_READ, &oldProt);
    }
    if (!NT_SUCCESS(status))
        goto cleanup_stub;

    /* allocate ctx VA in target (this IS the fused buffer — ctx + out) */
    PVOID ctxVa = NULL;
    SIZE_T ctxRegion = ctxSize;
    status = ZwAllocateVirtualMemory(hProcess, &ctxVa, 0, &ctxRegion,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(status))
        goto cleanup_stub;

    /* write ctx data into target */
    __try {
        status = MmCopyVirtualMemory(
            PsGetCurrentProcess(), ctxCopy,
            process, ctxVa,
            ctxSize, KernelMode, &written);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    if (!NT_SUCCESS(status))
        goto cleanup_ctx;

    /* ---- attach and execute at PASSIVE_LEVEL ---- */
    {
        KAPC_STATE apcState;
        KeStackAttachProcess(process, &apcState);

        ULONG_PTR cr4 = __readcr4();
        BOOLEAN clearBits = ((cr4 >> 20) & 1) || ((cr4 >> 21) & 1);

        if (clearBits)
            __writecr4(cr4 & ~((1ULL << 20) | (1ULL << 21)));

        status = STATUS_SUCCESS;
        __try {
            ((STUB_FN)((ULONG_PTR)stubVa + entryOff))(ctxVa);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }

        /* always restore cr4 */
        if (clearBits)
            __writecr4(cr4);

        /* copy ctx back while still attached */
        if (NT_SUCCESS(status)) {
            __try {
                RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, ctxVa, ctxSize);
                *Bytes = ctxSize;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
            }
        }

        KeUnstackDetachProcess(&apcState);
    }

cleanup_ctx:
    {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(hProcess, &ctxVa, &freeSize, MEM_RELEASE);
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
    ExFreePoolWithTag(ctxCopy, 'xtcS');
    return status;
}

/* ---- dispatch ---- */

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchIoctl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR bytes = 0;

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_READ_MEMORY:
        status = HandleRead(Irp, stack, &bytes);
        break;
    case IOCTL_WRITE_MEMORY:
        status = HandleWrite(Irp, stack, &bytes);
        break;
    case IOCTL_EXEC_STUB:
        status = HandleExecStub(Irp, stack, &bytes);
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytes;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ---- init ---- */

static NTSTATUS DriverInitialize(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status;

    WCHAR devBuf[16];
    drv_decrypt_w(devBuf, enc_device_name, 16);
    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, devBuf);

    drv_decrypt_w(g_SymBuf, enc_symlink_name, 18);
    RtlInitUnicodeString(&g_SymLink, g_SymBuf);

    status = IoCreateDevice(DriverObject, 0, &devName,
                            FILE_DEVICE_UNKNOWN, 0, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(status))
        return status;

    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    status = IoCreateSymbolicLink(&g_SymLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
    DriverObject->DriverUnload = NULL;

    PFILE_OBJECT fileObj = NULL;
    PDEVICE_OBJECT devObj2 = NULL;
    status = IoGetDeviceObjectPointer(&g_SymLink, FILE_ALL_ACCESS, &fileObj, &devObj2);
    if (!NT_SUCCESS(status)) {
        IoDeleteSymbolicLink(&g_SymLink);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }
    ObDereferenceObject(fileObj);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    if (DriverObject == NULL) {
        WCHAR drvBuf[16];
        drv_decrypt_w(drvBuf, enc_driver_name, 16);
        UNICODE_STRING drvName;
        RtlInitUnicodeString(&drvName, drvBuf);
        return IoCreateDriver(&drvName, DriverInitialize);
    }
    return DriverInitialize(DriverObject, RegistryPath);
}
