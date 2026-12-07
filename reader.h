#pragma once
#include <Windows.h>
#include <winioctl.h>
#include <cstdint>
#include <vector>

#include "crypt.h"
#define DRIVER_PATH WENC(L"\\\\.\\RdrSync")

#define IOCTL_READ_MEMORY  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_EXEC_STUB    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define RW_MAX_SIZE 4096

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

inline HANDLE g_proc   = nullptr;
inline HANDLE g_device = nullptr;
inline DWORD  g_pid    = 0;

inline bool read_mem(uintptr_t addr, void* buf, size_t size) {
    if (g_device) {
        auto* dst = (uint8_t*)buf;
        while (size > 0) {
            ULONG chunk = (ULONG)(size > RW_MAX_SIZE ? RW_MAX_SIZE : size);
            READ_REQUEST req{ g_pid, chunk, (ULONGLONG)addr };
            DWORD out = 0;
            if (!DeviceIoControl(g_device, IOCTL_READ_MEMORY,
                    &req, sizeof(req), dst, chunk, &out, nullptr) || out != chunk)
                return false;
            dst  += chunk;
            addr += chunk;
            size -= chunk;
        }
        return true;
    }
    return ReadProcessMemory(g_proc, (void*)addr, buf, size, nullptr) != 0;
}

inline bool write_mem(uintptr_t addr, const void* buf, size_t size) {
    if (!g_device) return false;
    auto* src = (const uint8_t*)buf;
    while (size > 0) {
        ULONG chunk = (ULONG)(size > RW_MAX_SIZE ? RW_MAX_SIZE : size);
        std::vector<uint8_t> pkt(sizeof(WRITE_REQUEST) + chunk);
        auto* req = (WRITE_REQUEST*)pkt.data();
        req->ProcessId = g_pid;
        req->Size      = chunk;
        req->Address   = (ULONGLONG)addr;
        memcpy(pkt.data() + sizeof(WRITE_REQUEST), src, chunk);
        DWORD out = 0;
        if (!DeviceIoControl(g_device, IOCTL_WRITE_MEMORY,
                pkt.data(), (DWORD)pkt.size(), nullptr, 0, &out, nullptr))
            return false;
        src  += chunk;
        addr += chunk;
        size -= chunk;
    }
    return true;
}

inline bool exec_stub(const void* stub, ULONG stubSize,
                      ULONG entryOffset,
                      void* output, ULONG outputSize) {
    if (!g_device) return false;
    std::vector<uint8_t> pkt(sizeof(EXEC_REQUEST) + stubSize + outputSize);
    auto* req = (EXEC_REQUEST*)pkt.data();
    req->ProcessId   = g_pid;
    req->StubSize    = stubSize;
    req->OutputSize  = outputSize;
    req->EntryOffset = entryOffset;
    memcpy(pkt.data() + sizeof(EXEC_REQUEST), stub, stubSize);
    memcpy(pkt.data() + sizeof(EXEC_REQUEST) + stubSize, output, outputSize);
    DWORD out = 0;
    return DeviceIoControl(g_device, IOCTL_EXEC_STUB,
               pkt.data(), (DWORD)pkt.size(),
               output, outputSize, &out, nullptr) && out == outputSize;
}

template<typename T>
inline T rpm(uintptr_t addr) {
    T val{};
    read_mem(addr, &val, sizeof(T));
    return val;
}

template<typename T>
inline T rpm(HANDLE, uintptr_t addr) { return rpm<T>(addr); }
