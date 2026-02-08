#pragma once

#include <Windows.h>
#include <cstring>
#include "Common.hpp"
#include "IntelLoader.hpp"
#include "CraniumStatus.hpp"
#include "Win.hpp"

class StealthKit
{
public:
    explicit StealthKit(IntelLoader& loader, const KernelOffsets& offsets)
        : m_loader(loader), m_offsets(offsets)
    {
        std::memset(m_NtTraceEventOriginalBytes, 0, sizeof(m_NtTraceEventOriginalBytes));
    }

    BOOLEAN DeleteDriverFile(const std::wstring& serviceName);
    BOOLEAN DeleteRegistryKeys(const std::wstring& serviceName);

    CraniumStatus PatchETW();
    BOOLEAN PatchNtTraceEvent();

    BOOLEAN ClearMmUnloadedDrivers();
CraniumStatus CleanPiDDBCache(const std::wstring& driverName, ULONG timestamp);
CraniumStatus ClearCIHashTable();

    BOOLEAN RewriteKernelCode(uint64_t base, uint32_t size);

    VOID EnumeratePiDDBCache();
    VOID DebugEtwHooks();

    VOID KernelPanic();

private:

    IntelLoader& m_loader;
    const KernelOffsets& m_offsets;
    uint8_t m_NtTraceEventOriginalBytes[16];

};
