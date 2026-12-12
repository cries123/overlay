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

#define DEVICE_NAME  L"\\Device\\RdrSync"
#define SYMLINK_NAME L"\\GLOBAL??\\RdrSync"
static UNICODE_STRING g_sym_name_str = RTL_CONSTANT_STRING(SYMLINK_NAME);

#define IOCTL_READ_MEMORY  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_EXEC_STUB    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_HANDSHAKE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define RW_MAX_SIZE  4096
#define STUB_MAX     (64 * 1024)
#define OUTPUT_MAX   4096

/* Generic pool tags that blend with Windows internals */
#define TAG_A 'FMfn'
#define TAG_B 'ObNm'

/* 16-byte handshake secret — must match the usermode client */
#define HANDSHAKE_KEY_SIZE 16
static const UCHAR g_HandshakeKey[HANDSHAKE_KEY_SIZE] = {
    0xA7, 0x3B, 0xF2, 0x91, 0x0D, 0xE8, 0x54, 0xC6,
    0x7F, 0x1A, 0xB3, 0x48, 0xD5, 0x62, 0x9E, 0x03
};

typedef struct _HANDSHAKE_REQUEST {
    UCHAR Key[HANDSHAKE_KEY_SIZE];
} HANDSHAKE_REQUEST;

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

/* Session state: single-client lock + handshake auth */
static volatile LONG  g_Authenticated = 0;
static volatile LONG  g_ClientPid = 0;
static volatile LONG  g_SymLinkAlive = 1;

/* ---- helpers ---- */

static NTSTATUS OpenProcessHandle(PEPROCESS Process, PHANDLE Handle)
{
    return ObOpenObjectByPointer(
        Process, OBJ_KERNEL_HANDLE, NULL,
        PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, Handle);
}

static HANDLE GetCallerPid(void)
{
    return PsGetCurrentProcessId();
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

    PUCHAR dst = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    ULONGLONG src = req->Address;
    ULONG remaining = req->Size;
    SIZE_T total_copied = 0;
    status = STATUS_SUCCESS;

    while (remaining > 0) {
        ULONG chunk = remaining;
        if (chunk > 4096) chunk = 4096;

        SIZE_T copied = 0;
        NTSTATUS st;
        __try {
            st = MmCopyVirtualMemory(
                process, (PVOID)src,
                PsGetCurrentProcess(), dst + total_copied,
                (SIZE_T)chunk, KernelMode, &copied);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            st = GetExceptionCode();
            copied = 0;
        }

        if (NT_SUCCESS(st) && copied == chunk) {
            total_copied += chunk;
        } else {
            RtlZeroMemory(dst + total_copied, chunk);
            total_copied += chunk;
            if (remaining == req->Size) {
                status = st;
                break;
            }
        }
        src += chunk;
        remaining -= chunk;
    }

    ObDereferenceObject(process);

    *Bytes = total_copied;
    if (total_copied == req->Size) status = STATUS_SUCCESS;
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

    PUCHAR stubCopy = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, stubSize, TAG_A);
    PUCHAR ctxCopy  = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, ctxSize, TAG_B);
    if (!stubCopy || !ctxCopy) {
        if (stubCopy) ExFreePoolWithTag(stubCopy, TAG_A);
        if (ctxCopy)  ExFreePoolWithTag(ctxCopy, TAG_B);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(stubCopy, stubSrc, stubSize);
    RtlCopyMemory(ctxCopy, ctxSrc, ctxSize);

    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(stubCopy, TAG_A);
        ExFreePoolWithTag(ctxCopy, TAG_B);
        return status;
    }

    HANDLE hProcess = NULL;
    status = OpenProcessHandle(process, &hProcess);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        ExFreePoolWithTag(stubCopy, TAG_A);
        ExFreePoolWithTag(ctxCopy, TAG_B);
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
    ExFreePoolWithTag(stubCopy, TAG_A);
    ExFreePoolWithTag(ctxCopy, TAG_B);
    return status;
}

/* ---- handshake ---- */

static NTSTATUS HandleHandshake(PIRP Irp, PIO_STACK_LOCATION Stack, PULONG_PTR Bytes)
{
    if (Stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(HANDSHAKE_REQUEST))
        return STATUS_BUFFER_TOO_SMALL;

    HANDSHAKE_REQUEST* req = (HANDSHAKE_REQUEST*)Irp->AssociatedIrp.SystemBuffer;

    if (RtlCompareMemory(req->Key, g_HandshakeKey, HANDSHAKE_KEY_SIZE) != HANDSHAKE_KEY_SIZE)
        return STATUS_ACCESS_DENIED;

    InterlockedExchange(&g_Authenticated, 1);
    InterlockedExchange(&g_ClientPid, (LONG)(ULONG_PTR)GetCallerPid());

    /* Remove the symlink so device enumeration finds nothing while we're connected */
    if (InterlockedCompareExchange(&g_SymLinkAlive, 0, 1) == 1)
        IoDeleteSymbolicLink(&g_sym_name_str);

    *Bytes = 0;
    return STATUS_SUCCESS;
}

/* ---- dispatch ---- */

static NTSTATUS DispatchCreate(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    NTSTATUS status = STATUS_SUCCESS;

    /* Single-client lock: reject if another process already holds the device */
    LONG current = InterlockedCompareExchange(&g_ClientPid, 0, 0);
    if (current != 0) {
        HANDLE pid = (HANDLE)(ULONG_PTR)current;
        PEPROCESS proc = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(pid, &proc))) {
            ObDereferenceObject(proc);
            /* Process is still alive — reject new client */
            if ((ULONG_PTR)GetCallerPid() != (ULONG_PTR)current) {
                status = STATUS_DEVICE_BUSY;
            }
        }
        /* If the old process is dead, let the new one through */
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS DispatchClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    /* Release session when our client disconnects */
    LONG caller = (LONG)(ULONG_PTR)GetCallerPid();
    LONG owner  = InterlockedCompareExchange(&g_ClientPid, 0, 0);
    if (caller == owner) {
        InterlockedExchange(&g_Authenticated, 0);
        InterlockedExchange(&g_ClientPid, 0);

        /* Restore the symlink so the client can reconnect after a restart */
        if (g_DeviceObject && InterlockedCompareExchange(&g_SymLinkAlive, 1, 0) == 0) {
            UNICODE_STRING devName = RTL_CONSTANT_STRING(DEVICE_NAME);
            IoCreateSymbolicLink(&g_sym_name_str, &devName);
        }
    }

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

    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;

    /* Handshake is always allowed — it's how the client authenticates */
    if (code == IOCTL_HANDSHAKE) {
        status = HandleHandshake(Irp, stack, &bytes);
        goto done;
    }

    /* All other IOCTLs require a valid handshake from the owning PID */
    if (!InterlockedCompareExchange(&g_Authenticated, 0, 0)) {
        status = STATUS_ACCESS_DENIED;
        goto done;
    }
    if ((LONG)(ULONG_PTR)GetCallerPid() != InterlockedCompareExchange(&g_ClientPid, 0, 0)) {
        status = STATUS_ACCESS_DENIED;
        goto done;
    }

    switch (code) {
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

done:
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
    UNICODE_STRING devName = RTL_CONSTANT_STRING(DEVICE_NAME);

    status = IoCreateDevice(DriverObject, 0, &devName,
                            FILE_DEVICE_UNKNOWN, 0, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(status))
        return status;

    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    status = IoCreateSymbolicLink(&g_sym_name_str, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DispatchClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
    DriverObject->DriverUnload = NULL;

    PFILE_OBJECT fileObj = NULL;
    PDEVICE_OBJECT devObj2 = NULL;
    status = IoGetDeviceObjectPointer(&g_sym_name_str, FILE_ALL_ACCESS, &fileObj, &devObj2);
    if (!NT_SUCCESS(status)) {
        IoDeleteSymbolicLink(&g_sym_name_str);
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
        UNICODE_STRING drvName;
        RtlInitUnicodeString(&drvName, L"\\Driver\\RdrSync");
        return IoCreateDriver(&drvName, DriverInitialize);
    }
    return DriverInitialize(DriverObject, RegistryPath);
}
