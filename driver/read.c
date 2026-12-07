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
static UNICODE_STRING g_SymLink = RTL_CONSTANT_STRING(SYMLINK_NAME);

/* ---- helpers ---- */

static NTSTATUS OpenProcessHandle(PEPROCESS Process, PHANDLE Handle)
{
    return ObOpenObjectByPointer(
        Process, OBJ_KERNEL_HANDLE, NULL,
        PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, Handle);
}

/* ---- read ---- */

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

    SIZE_T copied = 0;
    __try {
        status = MmCopyVirtualMemory(
            process, (PVOID)req->Address,
            PsGetCurrentProcess(), Irp->AssociatedIrp.SystemBuffer,
            (SIZE_T)req->Size, KernelMode, &copied);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        copied = 0;
    }

    ObDereferenceObject(process);
    *Bytes = copied;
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

/* ---- exec stub ---- */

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
        __try {
            MmCopyVirtualMemory(PsGetCurrentProcess(), initBuf,
                                process, outVa, outputSize, KernelMode, &written);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            /* init-write failed; stub runs on zeroed output — non-fatal */
        }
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

        status = STATUS_SUCCESS;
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
    UNICODE_STRING devName = RTL_CONSTANT_STRING(DEVICE_NAME);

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
        UNICODE_STRING drvName;
        RtlInitUnicodeString(&drvName, L"\\Driver\\RdrSync");
        return IoCreateDriver(&drvName, DriverInitialize);
    }
    return DriverInitialize(DriverObject, RegistryPath);
}
