#include "Config.hpp"
#include "XorLog.hpp"
#include <Windows.h>
#include <ShlObj.h>

using json = nlohmann::json;

std::wstring MenuConfig::GetConfigPath()
{
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring path = exePath;
    size_t pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos)
    {
        path = path.substr(0, pos + 1);
    }
    return path + L"cranium_config.json";
}

std::wstring MenuConfig::GetHistoryPath()
{
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring path = exePath;
    size_t pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos)
    {
        path = path.substr(0, pos + 1);
    }
    return path + L"cranium_history.json";
}

std::string MenuConfig::WideToUtf8(const std::wstring& wide)
{
    if (wide.empty()) return {};

    int size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    std::string result(size, 0);
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), result.data(), size, nullptr, nullptr);
    return result;
}

std::wstring MenuConfig::Utf8ToWide(const std::string& utf8)
{
    if (utf8.empty()) return {};

    int size = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), nullptr, 0);
    std::wstring result(size, 0);
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), result.data(), size);
    return result;
}

bool MenuConfig::SaveConfig(const Args& args)
{
    try
    {
        json j;
        j["freeMemory"] = args.freeMemory;
        j["noHeaderScramble"] = args.noHeaderScramble;
        j["noStealth"] = args.noStealth;
        j["deepWipe"] = args.deepWipe;
        j["showDriverInfo"] = args.showDriverInfo;

        if (!args.driverPath.empty())
        {
            j["lastDriverPath"] = WideToUtf8(args.driverPath);
        }

        std::wstring configPath = GetConfigPath();
        std::ofstream file(configPath);
        if (!file.is_open())
        {
            return false;
        }

        file << j.dump(4);
        file.close();

        return true;
    }
    catch (...)
    {
        return false;
    }
}

bool MenuConfig::LoadConfig(Args& args)
{
    try
    {
        std::wstring configPath = GetConfigPath();

        if (!std::filesystem::exists(configPath))
        {
            return false;
        }

        std::ifstream file(configPath);
        if (!file.is_open())
        {
            return false;
        }

        json j;
        file >> j;
        file.close();

        if (j.contains("freeMemory"))
            args.freeMemory = j["freeMemory"].get<bool>();
        if (j.contains("noHeaderScramble"))
            args.noHeaderScramble = j["noHeaderScramble"].get<bool>();
        if (j.contains("noStealth"))
            args.noStealth = j["noStealth"].get<bool>();
        if (j.contains("deepWipe"))
            args.deepWipe = j["deepWipe"].get<bool>();
        if (j.contains("showDriverInfo"))
            args.showDriverInfo = j["showDriverInfo"].get<bool>();
        if (j.contains("lastDriverPath"))
            args.driverPath = Utf8ToWide(j["lastDriverPath"].get<std::string>());

        return true;
    }
    catch (...)
    {
        return false;
    }
}

void MenuConfig::AddToHistory(const std::wstring& driverPath)
{
    try
    {
        std::vector<std::wstring> history = GetHistory();

        auto it = std::find(history.begin(), history.end(), driverPath);
        if (it != history.end())
        {
            history.erase(it);
        }

        // Add to front
        history.insert(history.begin(), driverPath);

        // Limit size
        if (history.size() > MAX_HISTORY)
        {
            history.resize(MAX_HISTORY);
        }

        // Save
        json j = json::array();
        for (const auto& path : history)
        {
            j.push_back(WideToUtf8(path));
        }

        std::wstring historyPath = GetHistoryPath();
        std::ofstream file(historyPath);
        if (file.is_open())
        {
            file << j.dump(4);
            file.close();
        }
    }
    catch (...)
    {
    }
}

std::vector<std::wstring> MenuConfig::GetHistory()
{
    std::vector<std::wstring> history;

    try
    {
        std::wstring historyPath = GetHistoryPath();

        if (!std::filesystem::exists(historyPath))
        {
            return history;
        }

        std::ifstream file(historyPath);
        if (!file.is_open())
        {
            return history;
        }

        json j;
        file >> j;
        file.close();

        if (j.is_array())
        {
            for (const auto& item : j)
            {
                if (item.is_string())
                {
                    std::wstring path = Utf8ToWide(item.get<std::string>());
                    // Only add if file still exists
                    if (std::filesystem::exists(path))
                    {
                        history.push_back(path);
                    }
                }
            }
        }
    }
    catch (...)
    {
    }

    return history;
}

void MenuConfig::ClearHistory()
{
    try
    {
        std::wstring historyPath = GetHistoryPath();
        if (std::filesystem::exists(historyPath))
        {
            std::filesystem::remove(historyPath);
        }
    }
    catch (...)
    {
    }
}
