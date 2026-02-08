#include "Resolver.hpp"

using namespace SigTable::Signatures;

CraniumStatus Resolver::ResolveAll()
{
    return CraniumStatus();
}

CraniumStatus Resolver::ResolveExported()
{
    if (!m_loader.IsValid())
    {
        system("cls");
        LOG_ERROR("Critical failure, invalid loader object. Aborting");
        return CraniumStatus::ERR_RESOLVE_FAILED;
    }

    uint64_t kernelBase = m_loader.GetNtoskrnlBaseAddress();
    uint32_t kernelSize = 0;
    if (!PEUtils::GetModuleInfo("ntoskrnl.exe", kernelBase, kernelSize))
    {
        kernelSize = 0;
    }

    LOG_INFO("Resolving exported functions addresses...");

    auto inKernelRange = [&](uint64_t addr) -> bool
        {
            if (!kernelSize) return true;
            const uint64_t end = kernelBase + kernelSize;
            return addr >= kernelBase && addr < end;
        };

    auto resolve = [&](const char* name, UINT64& out) -> CraniumStatus
        {
            out = m_loader.GetKernelModuleExport(kernelBase, name);
            if (!out)
            {
                LOG_ERROR("Failed to resolve " << name);
                return CraniumStatus::ERR_RESOLVE_FAILED;
            }

            if (!m_loader.IsCanonicalAddress(out) || !inKernelRange(out))
            {
                LOG_ERROR("Resolved address for " << name << " is out of kernel range");
                return CraniumStatus::ERR_RESOLVE_FAILED;
            }

            LOG_SUCCESS_HEX(name, out);
            return CraniumStatus::OK;
        };

    if (auto st = resolve("ExFreePool", m_offsets.ExFreePool); !CraniumSucceeded(st)) return st;
    if (auto st = resolve("ExAcquireResourceExclusiveLite", m_offsets.ExAcquireResourceExclusiveLite); !CraniumSucceeded(st)) return st;
    if (auto st = resolve("ExReleaseResourceLite", m_offsets.ExReleaseResourceLite); !CraniumSucceeded(st)) return st;
    if (auto st = resolve("RtlDeleteElementGenericTableAvl", m_offsets.RtlDeleteElementGenericTableAvl); !CraniumSucceeded(st)) return st;
    if (auto st = resolve("RtlLookupElementGenericTableAvl", m_offsets.RtlLookupElementGenericTableAvl); !CraniumSucceeded(st)) return st;
    if (auto st = resolve("RtlEnumerateGenericTableWithoutSplayingAvl", m_offsets.RtlEnumerateGenericTableWithoutSplayingAvl); !CraniumSucceeded(st)) return st;
    m_offsets.RtlAddFunctionTable = m_loader.GetKernelModuleExport(kernelBase, "RtlAddFunctionTable");
    if (m_offsets.RtlAddFunctionTable)
        LOG_SUCCESS_HEX("RtlAddFunctionTable", m_offsets.RtlAddFunctionTable);
    else
        LOG_WARNING("RtlAddFunctionTable not found (exception tables will not be registered)");

    LOG_SUCCESS("All exported functions resolved successfully");
    return CraniumStatus::OK;
}

CraniumStatus Resolver::ResolvePatterns()
{
    if (!m_loader.IsValid())
    {
        system("cls");
        LOG_ERROR("Critical failure, invalid loader object, aborting.");
        return CraniumStatus::ERR_RESOLVE_FAILED;
    }

    PatternScanner scanner(m_loader);
    UINT64 kernelBase = m_loader.GetNtoskrnlBaseAddress();
    uint32_t kernelSize = 0;
    PEUtils::GetModuleInfo("ntoskrnl.exe", kernelBase, kernelSize);
    uintptr_t hit{};

    auto inKernelRange = [&](uint64_t addr) -> bool
        {
            if (!kernelSize) return true;
            const uint64_t end = kernelBase + kernelSize;
            return addr >= kernelBase && addr < end;
        };

    hit = scanner.FindPattern(kernelBase,
        MmAllocateIndependentPagesEx.section,
        reinterpret_cast<const BYTE*>(MmAllocateIndependentPagesEx.bytes),
        MmAllocateIndependentPagesEx.mask,
        true,
        false);

    if (!hit)
    {

        LOG_ERROR("Scanner failed to find MmAllocateIndependentPagesEx signature.");
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    }

    hit += 8;

    hit = (uintptr_t)m_loader.ResolveRelativeAddress((PVOID)hit, 1, 5);
    m_offsets.MmAllocateIndependentPagesEx = hit;
    if (!m_loader.IsCanonicalAddress(m_offsets.MmAllocateIndependentPagesEx) || !inKernelRange(m_offsets.MmAllocateIndependentPagesEx))
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;

    hit = 0;

    hit = scanner.FindPattern(kernelBase,
        MmFreeIndependentPages.section,
        reinterpret_cast<const BYTE*>(MmFreeIndependentPages.bytes),
        MmFreeIndependentPages.mask,
        true,
        false);

    if (!hit)
    {
        LOG_ERROR("Scanner failed to find MmFreeIndependentPages signature.");
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    }

    hit += 8;

    hit = (uintptr_t)m_loader.ResolveRelativeAddress((PVOID)hit, 1, 5);
    m_offsets.MmFreeIndependentPages = hit;
    if (!m_loader.IsCanonicalAddress(m_offsets.MmFreeIndependentPages) || !inKernelRange(m_offsets.MmFreeIndependentPages))
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;

    hit = 0;

    hit = scanner.FindPatternRaw(kernelBase,
        MmSetPageProtection0.section,
        reinterpret_cast<const BYTE*>(MmSetPageProtection0.bytes),
        MmSetPageProtection0.mask);

    if (!hit)
    {

        hit = scanner.FindPattern(kernelBase,
            MmSetPageProtection1.section,
            reinterpret_cast<const BYTE*>(MmSetPageProtection1.bytes),
            MmSetPageProtection1.mask,
            true,
            false);

        if (hit)
            hit += 13;
    }
    else
    {
        hit += 10;
    }

    if (!hit)
    {
        LOG_ERROR("Scanner failed to find MmSetPageProtection Signature.");
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    }

    hit = (uintptr_t)m_loader.ResolveRelativeAddress((PVOID)hit, 1, 5);
    m_offsets.MmSetPageProtection = hit;
    if (!m_loader.IsCanonicalAddress(m_offsets.MmSetPageProtection) || !inKernelRange(m_offsets.MmSetPageProtection))
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;

    hit = 0;

    hit = scanner.FindPatternRaw(kernelBase,
        PiDDBLock0.section,
        reinterpret_cast<const BYTE*>(PiDDBLock0.bytes),
        PiDDBLock0.mask,
        true);

    if (hit) hit += 28;
    else
    {

        hit = scanner.FindPatternRaw(kernelBase,
            PiDDBLock1.section,
            reinterpret_cast<const BYTE*>(PiDDBLock1.bytes),
            PiDDBLock1.mask,
            true);

        if (hit) hit += 16;
        else
        {

            hit = scanner.FindPatternRaw(kernelBase,
                PiDDBLock2.section,
                reinterpret_cast<const BYTE*>(PiDDBLock2.bytes),
                PiDDBLock2.mask,
                true);

            if (hit) hit += 19;
        }
    }

    if (!hit)
    {
        LOG_ERROR("Scanner failed to find PIDDBLock signature.");
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    }

    m_offsets.PiDDBLock = (UINT64)m_loader.ResolveRelativeAddress((PVOID)hit, 3, 7);
    if (!m_loader.IsCanonicalAddress(m_offsets.PiDDBLock) || !inKernelRange(m_offsets.PiDDBLock))
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    hit = 0;

    hit = scanner.FindPattern(kernelBase,
        PiDDBCacheTable0.section,
        reinterpret_cast<const BYTE*>(PiDDBCacheTable0.bytes),
        PiDDBCacheTable0.mask,
        true,
        false);

    if (!hit)
    {
        hit = scanner.FindPattern(kernelBase,
            PiDBBCacheTable1.section,
            reinterpret_cast<const BYTE*>(PiDBBCacheTable1.bytes),
            PiDBBCacheTable1.mask,
            true,
            false);

        if (hit)
            hit += 2;

    }
    if (!hit)
    {
        LOG_ERROR("Scanner failed to find PiDBBCacheTable signature.");
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    }

    PRTL_AVL_TABLE table = (PRTL_AVL_TABLE)m_loader.ResolveRelativeAddress((PVOID)hit, 6, 10);
    m_offsets.PiDDBCacheTable = (UINT64)table;
    if (!m_loader.IsCanonicalAddress(m_offsets.PiDDBCacheTable) || !inKernelRange(m_offsets.PiDDBCacheTable))
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;

    hit = 0;

    uintptr_t ciBaseAddress = PEUtils::GetModuleBaseAddress("ci.dll");
    if (!ciBaseAddress)
    {
        LOG_ERROR("ci.dll not found");
        return CraniumStatus::ERR_MODULE_NOT_FOUND;
    }

    uint32_t ciSize = 0;
    PEUtils::GetModuleInfo("ci.dll", ciBaseAddress, ciSize);
    auto inCiRange = [&](uint64_t addr) -> bool
        {
            if (!ciSize) return true;
            const uint64_t end = ciBaseAddress + ciSize;
            return addr >= ciBaseAddress && addr < end;
        };

    uintptr_t bucketHit = scanner.FindPattern(ciBaseAddress,
        CiBucketList0.section,
        reinterpret_cast<const BYTE*>(CiBucketList0.bytes),
        CiBucketList0.mask,
        true, false);

    if (!bucketHit)
    {
        LOG_ERROR("Scanner failed to find CiBucketList signature.");
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    }

    m_offsets.CiBucketList = (UINT64)m_loader.ResolveRelativeAddress((PVOID)bucketHit, 3, 7);
    if (!m_loader.IsCanonicalAddress(m_offsets.CiBucketList) || !inCiRange(m_offsets.CiBucketList))
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;

    uintptr_t searchStart = (bucketHit > 0x1000) ? bucketHit - 0x1000 : ciBaseAddress;
    size_t searchLen = bucketHit - searchStart;

    uintptr_t lockHit = scanner.FindPatternRange(searchStart,
        searchLen,
        reinterpret_cast<const BYTE*>(CiBucketLock0.bytes),
        CiBucketLock0.mask);

    if (!lockHit)
    {
        LOG_ERROR("Scanner failed to find CiBucketLock signature.");
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;
    }

    m_offsets.CiBucketLock = (UINT64)m_loader.ResolveRelativeAddress((PVOID)lockHit, 3, 7);
    if (!m_loader.IsCanonicalAddress(m_offsets.CiBucketLock) || !inCiRange(m_offsets.CiBucketLock))
        return CraniumStatus::ERR_PATTERN_NOT_FOUND;

    return CraniumStatus::OK;

}
