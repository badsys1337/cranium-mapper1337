#pragma once

#include "Args.hpp"
#include "External/Json/json.hpp"
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>

class MenuConfig
{
public:
    static constexpr const char* CONFIG_FILE = "cranium_config.json";
    static constexpr const char* HISTORY_FILE = "cranium_history.json";
    static constexpr size_t MAX_HISTORY = 10;

    static bool SaveConfig(const Args& args);
    static bool LoadConfig(Args& args);

    // Driver history
    static void AddToHistory(const std::wstring& driverPath);
    static std::vector<std::wstring> GetHistory();
    static void ClearHistory();

private:
    static std::wstring GetConfigPath();
    static std::wstring GetHistoryPath();
    static std::string WideToUtf8(const std::wstring& wide);
    static std::wstring Utf8ToWide(const std::string& utf8);
};
