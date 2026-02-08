#pragma once
#define NOMINMAX
#include <Windows.h>
#include <string>
#include <cstdint>
#include <immintrin.h>

bool IsAdmin();
bool WriteDriverFile(const std::wstring& driverPath);
bool DeleteDriverFile(const std::wstring& driverPath);
std::wstring GenerateRandomWString(size_t length);
bool ConfirmYesNo(const std::wstring& question);

PVOID GetNtdllFuncPtr(const char* functioName);
VOID EnumerateSyscalls();
VOID DumpBytes(const char* name, const uint8_t* bytes, size_t len);

std::string FormatHex(uint64_t value);
std::string GetCurrentTimestamp();
std::string WStringToString(const std::wstring& w);
ULONG GetPETimeStamp(const std::wstring& path);
std::wstring FormatHexWString(uint64_t v);
const char* stristr(const char* haystack, const char* needle);
static void RandomSleep(int minMs, int maxMs);

inline static bool GetHardwareRandom64(uint64_t& out)
{
#ifdef _WIN64
	return _rdrand64_step(&out) == 1;
#else
	return false;
#endif
}
