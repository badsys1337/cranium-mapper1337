#include "Menu.hpp"
#include "Config.hpp"
#include "IntelLoader.hpp"
#include "CraniumMapper.hpp"
#include "StealthKit.hpp"
#include "Resolver.hpp"
#include "PEUtils.hpp"
#include "Init.hpp"
#include "Helpers.hpp"
#include <iostream>
#include <conio.h>
#include <algorithm>
#include <commdlg.h>
#include <filesystem>
#include <memory>

#pragma comment(lib, "Comdlg32.lib")

namespace {

    enum class NavKey
    {
        None,
        Up,
        Down,
        Home,
        End,
        Enter,
        Escape,
        Digit
    };

    struct NavInput
    {
        NavKey key{ NavKey::None };
        int digit{ -1 }; // valid when key == Digit
    };

    static NavInput ReadNavKey()
    {
        int ch = _getch();

        // Extended keys
        if (ch == 0 || ch == 224)
        {
            int ext = _getch();
            switch (ext)
            {
            case 72: return { NavKey::Up, -1 };   // Up arrow
            case 80: return { NavKey::Down, -1 }; // Down arrow
            case 71: return { NavKey::Home, -1 }; // Home
            case 79: return { NavKey::End, -1 };  // End
            default: return { NavKey::None, -1 };
            }
        }

        if (ch == 13) return { NavKey::Enter, -1 };
        if (ch == 27) return { NavKey::Escape, -1 };

        if (ch >= '0' && ch <= '9')
            return { NavKey::Digit, ch - '0' };

        return { NavKey::None, -1 };
    }

    static int WrapIndex(int idx, int count)
    {
        if (count <= 0) return 0;
        while (idx < 0) idx += count;
        while (idx >= count) idx -= count;
        return idx;
    }

    static int ClampIndex(int idx, int lo, int hi)
    {
        if (idx < lo) return lo;
        if (idx > hi) return hi;
        return idx;
    }

    static std::wstring NormalizePathInput(std::wstring path)
    {
        // Trim surrounding quotes and whitespace.
        while (!path.empty() && (path.front() == L' ' || path.front() == L'\t'))
            path.erase(path.begin());
        while (!path.empty() && (path.back() == L' ' || path.back() == L'\t'))
            path.pop_back();

        if (!path.empty() && path.front() == L'"')
            path.erase(path.begin());
        if (!path.empty() && path.back() == L'"')
            path.pop_back();

        while (!path.empty() && (path.front() == L' ' || path.front() == L'\t'))
            path.erase(path.begin());
        while (!path.empty() && (path.back() == L' ' || path.back() == L'\t'))
            path.pop_back();

        return path;
    }

    static void PrintHighlighted(bool selected)
    {
        // ANSI highlight (requires EnableANSI). If ANSI is unavailable, it will just print escape chars.
        if (selected)
            std::cout << "\x1b[36;1m"; // bright cyan
    }

    static void ResetHighlight()
    {
        std::cout << "\x1b[0m";
    }

}

Menu::Menu()
    : m_running(true)
    , m_initialized(false)
{
    m_mainMenuItems = {
        MenuItem(1, "Load Driver",      "Map a kernel driver into memory",           MenuAction::LoadDriver),
        MenuItem(2, "Driver Info",      "Display PE information for a driver",       MenuAction::DriverInfo),
        MenuItem(3, "Settings",         "Configure mapping options",                 MenuAction::Settings),
        MenuItem(4, "Driver History",   "View recently loaded drivers",              MenuAction::DriverHistory),
        MenuItem(5, "Save Config",      "Save current settings to file",             MenuAction::SaveConfig),
        MenuItem(6, "Load Config",      "Load settings from file",                   MenuAction::LoadConfig),
        MenuItem(7, "Help",             "Display usage information",                 MenuAction::Help),
        MenuItem(0, "Exit",             "Exit the application",                      MenuAction::Exit)
    };

    m_settingsMenuItems = {
        MenuItem(1, "Free Memory After Use",    "Clean up driver memory after entry call",     MenuAction::None),
        MenuItem(2, "No Header Scramble",       "Skip PE header obfuscation",                  MenuAction::None),
        MenuItem(3, "No Stealth",               "Disable stealth features",                    MenuAction::None),
        MenuItem(4, "Deep Wipe",                "Aggressive memory cleaning",                  MenuAction::None),
        MenuItem(5, "Show Driver Info",         "Display PE info before mapping",              MenuAction::None),
        MenuItem(0, "Back",                     "Return to main menu",                         MenuAction::None)
    };
}

bool Menu::ShouldShowMenu(int argc)
{
    return argc <= 1;
}

void Menu::ClearScreen() const
{
    system("cls");
}

void Menu::PrintSeparator() const
{
    std::cout << "  ----------------------------------------\n";
}

void Menu::PrintHeader() const
{
    ClearScreen();
    Splash();
    PrintSeparator();
}

void Menu::PrintMainMenu(int selectedIndex) const
{
    PrintHeader();

    std::cout << "\n";

    const int itemCount = static_cast<int>(m_mainMenuItems.size());
    selectedIndex = (itemCount > 0) ? ClampIndex(selectedIndex, 0, itemCount - 1) : 0;

    for (int i = 0; i < itemCount; ++i)
    {
        const auto& item = m_mainMenuItems[i];
        const bool selected = (i == selectedIndex);

        if (item.id == 0)
            std::cout << "\n";

        PrintHighlighted(selected);
        std::cout << "    " << (selected ? "[+] " : "[ ] ");
        std::cout << item.id << ") " << item.label << "\n";
        if (selected)
        {
            ResetHighlight();
            if (!item.description.empty())
                std::cout << "        " << item.description << "\n";
        }
    }

    PrintSeparator();

    std::cout << "\n  flags: ";
    if (m_currentArgs.freeMemory) std::cout << "free-mem ";
    if (m_currentArgs.noHeaderScramble) std::cout << "no-scramble ";
    if (m_currentArgs.noStealth) std::cout << "no-stealth ";
    if (m_currentArgs.deepWipe) std::cout << "deep-wipe ";
    if (m_currentArgs.showDriverInfo) std::cout << "show-info ";
    if (!m_currentArgs.freeMemory && !m_currentArgs.noHeaderScramble &&
        !m_currentArgs.noStealth && !m_currentArgs.deepWipe && !m_currentArgs.showDriverInfo)
    {
        std::cout << "default";
    }
    std::cout << "\n";
    std::cout << "  1-7: open   up/down: move   enter: open   esc: exit\n";
}

void Menu::PrintSettingsMenu(int selectedIndex) const
{
    PrintHeader();

    std::cout << "\n";

    const int maxIndex = 5; // 0..5 (0 = Back)
    selectedIndex = ClampIndex(selectedIndex, 0, maxIndex);

    auto PrintToggle = [&](int index, const std::string& name, bool value, int id)
    {
        const bool selected = (index == selectedIndex);
        PrintHighlighted(selected);
        std::cout << "    " << (selected ? "[+] " : "[ ] ");
        std::cout << id << ") " << name;
        std::cout << (value ? "  [on]" : "  [off]");
        std::cout << "\n";
        if (selected)
            ResetHighlight();
    };

    PrintToggle(1, "Free Memory",        m_currentArgs.freeMemory,        1);
    PrintToggle(2, "No Header Scramble", m_currentArgs.noHeaderScramble, 2);
    PrintToggle(3, "No Stealth",         m_currentArgs.noStealth,         3);
    PrintToggle(4, "Deep Wipe",          m_currentArgs.deepWipe,          4);
    PrintToggle(5, "Show Driver Info",   m_currentArgs.showDriverInfo,    5);

    {
        const bool selected = (selectedIndex == 0);
        PrintHighlighted(selected);
        std::cout << "\n";
        std::cout << "    " << (selected ? "[+] " : "[ ] ") << "0  Back\n";
        if (selected)
            ResetHighlight();
    }

    PrintSeparator();
    std::cout << "\n";
    std::cout << "  0-5: toggle/back   up/down: move   enter: toggle   esc: back\n";
}

void Menu::WaitForKey() const
{
    std::cout << "\n  press any key to continue...";
    _getch();
}

int Menu::GetUserChoice(int maxChoice) const
{
    int choice = -1;
    std::string input;
    std::getline(std::cin, input);

    try
    {
        if (!input.empty())
        {
            choice = std::stoi(input);
        }
    }
    catch (...)
    {
        choice = -1;
    }

    return choice;
}

MenuAction Menu::PromptMainMenuAction()
{
    int selected = 0;
    if (m_mainMenuItems.empty())
        return MenuAction::Exit;

    while (true)
    {
        PrintMainMenu(selected);
        NavInput in = ReadNavKey();

        switch (in.key)
        {
        case NavKey::Up:
            selected = WrapIndex(selected - 1, (int)m_mainMenuItems.size());
            break;
        case NavKey::Down:
            selected = WrapIndex(selected + 1, (int)m_mainMenuItems.size());
            break;
        case NavKey::Home:
            selected = 0;
            break;
        case NavKey::End:
            selected = (int)m_mainMenuItems.size() - 1;
            break;
        case NavKey::Escape:
            return MenuAction::Exit;
        case NavKey::Digit:
        {
            // Direct open by numeric id.
            auto it = std::find_if(m_mainMenuItems.begin(), m_mainMenuItems.end(), [&](const MenuItem& item) {
                return item.id == in.digit;
            });
            if (it != m_mainMenuItems.end())
                return it->action;
            break;
        }
        case NavKey::Enter:
            return m_mainMenuItems[selected].action;
        default:
            break;
        }
    }
}

int Menu::PromptSettingsChoice()
{
    int selected = 1; // start on first toggle
    while (true)
    {
        PrintSettingsMenu(selected);
        NavInput in = ReadNavKey();

        switch (in.key)
        {
        case NavKey::Up:
            selected = (selected <= 0) ? 5 : (selected - 1);
            break;
        case NavKey::Down:
            selected = (selected >= 5) ? 0 : (selected + 1);
            break;
        case NavKey::Home:
            selected = 1;
            break;
        case NavKey::End:
            selected = 0;
            break;
        case NavKey::Escape:
            return 0;
        case NavKey::Digit:
            if (in.digit >= 0 && in.digit <= 5)
                return in.digit;
            break;
        case NavKey::Enter:
            return selected;
        default:
            break;
        }
    }
}

int Menu::PromptHistoryChoice(const std::vector<std::wstring>& history)
{
    if (history.empty())
        return 0;

    const int count = (int)history.size();
    // selected: 0..count-1 => entry, count => Back
    int selected = 0;

    while (true)
    {
        PrintHeader();
        std::cout << "\n";

        for (int i = 0; i < count; ++i)
        {
            const bool isSelected = (i == selected);
            PrintHighlighted(isSelected);
            std::cout << "    " << (isSelected ? "[+] " : "[ ] ");
            std::cout << (i + 1) << "  ";
            std::wcout << history[i] << L"\n";
            if (isSelected)
                ResetHighlight();
        }

        {
            const bool isSelected = (selected == count);
            PrintHighlighted(isSelected);
            std::cout << "\n";
            std::cout << "    " << (isSelected ? "[+] " : "[ ] ") << "0  Back\n";
            if (isSelected)
                ResetHighlight();
        }

        PrintSeparator();
        std::cout << "\n";
        std::cout << "  arrows: navigate   enter: select   esc: back\n";

        NavInput in = ReadNavKey();
        switch (in.key)
        {
        case NavKey::Up:
            selected = WrapIndex(selected - 1, count + 1);
            break;
        case NavKey::Down:
            selected = WrapIndex(selected + 1, count + 1);
            break;
        case NavKey::Home:
            selected = 0;
            break;
        case NavKey::End:
            selected = count;
            break;
        case NavKey::Escape:
            return 0;
        case NavKey::Digit:
            if (in.digit == 0) return 0;
            // single digit direct select (1..9)
            if (in.digit >= 1 && in.digit <= count)
                return in.digit;
            break;
        case NavKey::Enter:
            if (selected == count)
                return 0;
            return selected + 1;
        default:
            break;
        }
    }
}

std::wstring Menu::GetDriverPath() const
{
    // Open Windows file picker for .sys drivers.
    // If the dialog is canceled or fails, returns empty string.
    wchar_t fileBuffer[4096] = { 0 };

    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetConsoleWindow();
    ofn.lpstrFile = fileBuffer;
    ofn.nMaxFile = (DWORD)(sizeof(fileBuffer) / sizeof(fileBuffer[0]));
    ofn.lpstrTitle = L"Select a driver (.sys)";
    ofn.lpstrFilter = L"Driver (*.sys)\0*.sys\0All files (*.*)\0*.*\0\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if (GetOpenFileNameW(&ofn))
    {
        return std::wstring(fileBuffer);
    }

    return L"";
}

void Menu::HandleLoadDriver(IntelLoader& loader, StealthKit& stealthKit, CraniumMapper& mapper, Resolver& resolver)
{
    PrintHeader();
    std::cout << "\n";

    std::wstring driverPath = GetDriverPath();

    if (driverPath.empty())
    {
        // User canceled file picker; allow pasting a path as fallback.
        LOG_INFO("File picker canceled.");
        std::wcout << L"\n  paste path (empty = back): " << std::flush;

        std::wstring manual;
        std::getline(std::wcin, manual);
        driverPath = NormalizePathInput(manual);
        if (driverPath.empty())
            return;
    }

    if (!std::filesystem::exists(driverPath))
    {
        LOG_ERROR(L"Driver file not found: " << driverPath);
        WaitForKey();
        return;
    }

    m_currentArgs.driverPath = driverPath;

    MenuConfig::AddToHistory(driverPath);

    std::cout << "\n";
    LOG_INFO("Loading driver: " << m_currentArgs.DriverName());

    ULONG timestamp = GetPETimeStamp(loader.GetDriverPath());

    std::string narrowedPath = WStringToString(m_currentArgs.driverPath);
    auto pe = PEUtils::ParsePE(narrowedPath);

    if (!pe || !PEUtils::ValidateDriverPE(*pe))
    {
        LOG_ERROR("Invalid PE file or not a valid kernel driver.");
        WaitForKey();
        return;
    }

    if (m_currentArgs.showDriverInfo)
    {
        PEUtils::ShowPEDetails(*pe, m_currentArgs.DriverName());
    }

    NTSTATUS exitCode = 0;

    ULONG64 mappedBase = mapper.MapDriver(
        *pe,
        0, 0,
        m_currentArgs.freeMemory,
        m_currentArgs.noHeaderScramble,
        AllocationMode::AllocateIndependentPages,
        false,
        &exitCode
    );

    JumpLine();
    LOG_SUCCESS_HEX("Driver mapped. Entry returned: ", exitCode);
    JumpLine();

    if (!m_currentArgs.freeMemory)
    {
        LOG_SUCCESS_HEX("Base address: ", mappedBase);
    }
    if (m_currentArgs.freeMemory)
    {
        LOG_SUCCESS("Memory cleaned, driver unloaded.");
    }

    JumpLine();
    LOG_INFO("Cleaning traces...");
    JumpLine();

    CraniumStatus status = stealthKit.CleanPiDDBCache(L"iqvw64e.sys", timestamp);
    status = stealthKit.ClearCIHashTable();
    stealthKit.ClearMmUnloadedDrivers();
    loader.UnloadVulnDriver();
    DeleteDriverFile(loader.GetDriverPath());

    JumpLine();
    LOG_SUCCESS(L"Done.");
    JumpLine();

    WaitForKey();
}

void Menu::HandleDriverInfo()
{
    PrintHeader();
    std::cout << "\n";

    std::wstring driverPath = GetDriverPath();

    if (driverPath.empty())
    {
        LOG_ERROR("No driver path specified.");
        WaitForKey();
        return;
    }

    if (!std::filesystem::exists(driverPath))
    {
        LOG_ERROR("Driver file not found.");
        WaitForKey();
        return;
    }

    std::string narrowedPath = WStringToString(driverPath);
    auto pe = PEUtils::ParsePE(narrowedPath);

    if (!pe)
    {
        LOG_ERROR("Failed to parse PE file.");
        WaitForKey();
        return;
    }

    std::wstring driverName = std::filesystem::path(driverPath).filename().wstring();
    PEUtils::ShowPEDetails(*pe, driverName);

    WaitForKey();
}

void Menu::HandleSettings()
{
    bool inSettings = true;

    while (inSettings)
    {
        int choice = PromptSettingsChoice();

        switch (choice)
        {
        case 1: ToggleFreeMemory(); break;
        case 2: ToggleNoHeaderScramble(); break;
        case 3: ToggleNoStealth(); break;
        case 4: ToggleDeepWipe(); break;
        case 5: ToggleShowDriverInfo(); break;
        case 0: inSettings = false; break;
        default:
            break;
        }
    }
}

void Menu::HandleDriverHistory()
{
    auto history = MenuConfig::GetHistory();

    if (history.empty())
    {
        LOG_INFO("No drivers loaded yet.");
        WaitForKey();
        return;
    }

    int choice = PromptHistoryChoice(history);

    if (choice > 0 && choice <= static_cast<int>(history.size()))
    {
        m_currentArgs.driverPath = history[choice - 1];
        LOG_SUCCESS(L"Selected: " << m_currentArgs.driverPath);
        WaitForKey();
    }
}

void Menu::HandleSaveConfig()
{
    if (MenuConfig::SaveConfig(m_currentArgs))
    {
        LOG_SUCCESS("Configuration saved.");
    }
    else
    {
        LOG_ERROR("Failed to save configuration.");
    }
    WaitForKey();
}

void Menu::HandleLoadConfig()
{
    if (MenuConfig::LoadConfig(m_currentArgs))
    {
        LOG_SUCCESS("Configuration loaded.");
    }
    else
    {
        LOG_WARNING("No configuration file found. Using defaults.");
    }
    WaitForKey();
}

void Menu::HandleHelp() const
{
    PrintHeader();

    std::cout << "\n";
    std::cout << "  cranium-mapper - kernel driver mapper\n\n";

    std::cout << "  menu\n";
    std::cout << "    load driver    select and map a .sys driver file\n";
    std::cout << "    driver info    view PE information without mapping\n";
    std::cout << "    settings       configure mapping behavior\n";
    std::cout << "    history        quick access to recently used drivers\n";
    std::cout << "    save/load      persist settings to disk\n\n";

    std::cout << "  settings\n";
    std::cout << "    free memory        unmap driver after entry call\n";
    std::cout << "    no header scramble keep PE headers intact\n";
    std::cout << "    no stealth         skip trace cleanup\n";
    std::cout << "    deep wipe          extra aggressive cleanup\n";
    std::cout << "    show driver info   display PE details before map\n\n";

    std::cout << "  cli\n";
    std::cout << "    cranium-mapper.exe <driver.sys> [options]\n\n";

    std::cout << "  options\n";
    std::cout << "    -h, --help              show help\n";
    std::cout << "    -fm, --freeMemory       free memory after use\n";
    std::cout << "    -nosc, --noHeaderScramble  no header scramble\n";
    std::cout << "    -nost, --noStealth      no stealth mode\n";
    std::cout << "    -dw, --deepWipe         deep wipe traces\n";
    std::cout << "    -di, --driverInfo       show driver info\n";

    WaitForKey();
}

void Menu::ToggleFreeMemory()
{
    m_currentArgs.freeMemory = !m_currentArgs.freeMemory;
}

void Menu::ToggleNoHeaderScramble()
{
    m_currentArgs.noHeaderScramble = !m_currentArgs.noHeaderScramble;
}

void Menu::ToggleNoStealth()
{
    m_currentArgs.noStealth = !m_currentArgs.noStealth;
}

void Menu::ToggleDeepWipe()
{
    m_currentArgs.deepWipe = !m_currentArgs.deepWipe;
}

void Menu::ToggleShowDriverInfo()
{
    m_currentArgs.showDriverInfo = !m_currentArgs.showDriverInfo;
}

void Menu::Run(IntelLoader& loader, StealthKit& stealthKit, CraniumMapper& mapper, Resolver& resolver)
{
    MenuConfig::LoadConfig(m_currentArgs);

    m_running = true;

    while (m_running)
    {
        MenuAction action = PromptMainMenuAction();

        switch (action)
        {
        case MenuAction::LoadDriver:
            HandleLoadDriver(loader, stealthKit, mapper, resolver);
            break;
        case MenuAction::DriverInfo:
            HandleDriverInfo();
            break;
        case MenuAction::Settings:
            HandleSettings();
            break;
        case MenuAction::DriverHistory:
            HandleDriverHistory();
            break;
        case MenuAction::SaveConfig:
            HandleSaveConfig();
            break;
        case MenuAction::LoadConfig:
            HandleLoadConfig();
            break;
        case MenuAction::Help:
            HandleHelp();
            break;
        case MenuAction::Exit:
            m_running = false;
            ClearScreen();
            break;
        default:
            break;
        }
    }
}

static bool InitializeKernelSubsystem(IntelLoader& loader, Resolver& resolver)
{
    WCHAR tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring randomSuffix = GenerateRandomWString(4);
    std::wstring randomDriverPath = std::wstring(tempPath) + L"iqvw64e_" + randomSuffix + L".sys";
    loader.SetDriverPath(randomDriverPath);
    loader.SetServiceName(L"CraniumLdr_" + randomSuffix);

    if (!WriteDriverFile(randomDriverPath))
    {
        LOG_ERROR("Failed to write Intel driver to disk.");
        return false;
    }

    if (!loader.LoadVulnDriver())
    {
        LOG_ERROR("Failed to load Intel driver service.");
        DeleteDriverFile(randomDriverPath);
        return false;
    }

    if (!loader.OpenDevice())
    {
        LOG_ERROR("Failed to open Intel driver device handle.");
        loader.UnloadVulnDriver();
        DeleteDriverFile(randomDriverPath);
        return false;
    }

    if (CraniumFailed(resolver.ResolveExported()))
    {
        LOG_ERROR("Failed to resolve exported kernel functions.");
        loader.UnloadVulnDriver();
        DeleteDriverFile(randomDriverPath);
        return false;
    }

    if (CraniumFailed(resolver.ResolvePatterns()))
    {
        LOG_ERROR("Failed to resolve kernel patterns.");
        loader.UnloadVulnDriver();
        DeleteDriverFile(randomDriverPath);
        return false;
    }

    if (!resolver.AllOffsetsResolved())
    {
        LOG_ERROR("Failed to resolve all critical kernel offsets.");
        loader.UnloadVulnDriver();
        DeleteDriverFile(randomDriverPath);
        return false;
    }

    loader.SetOffsets(resolver.GetOffsets());
    return true;
}

void Menu::RunStandalone()
{
    MenuConfig::LoadConfig(m_currentArgs);

    m_running = true;
    m_initialized = false;

    std::unique_ptr<IntelLoader> loader;
    std::unique_ptr<Resolver> resolver;
    std::unique_ptr<CraniumMapper> mapper;
    std::unique_ptr<StealthKit> stealthKit;

    while (m_running)
    {
        MenuAction action = PromptMainMenuAction();

        switch (action)
        {
        case MenuAction::LoadDriver:
        {
            // First, let user pick a driver file BEFORE initializing kernel subsystem
            PrintHeader();
            std::cout << "\n";

            std::wstring driverPath = GetDriverPath();

            if (driverPath.empty())
            {
                // User canceled file picker; allow pasting a path as fallback.
                LOG_INFO("File picker canceled.");
                std::wcout << L"\n  paste path (empty = back): " << std::flush;

                std::wstring manual;
                std::getline(std::wcin, manual);
                driverPath = NormalizePathInput(manual);
                if (driverPath.empty())
                    break;  // Go back to menu
            }

            // Validate file exists before heavy kernel init
            if (!std::filesystem::exists(driverPath))
            {
                LOG_ERROR(L"Driver file not found: " << driverPath);
                WaitForKey();
                break;
            }

            m_currentArgs.driverPath = driverPath;

            // Now initialize kernel subsystem if not done yet
            if (!m_initialized)
            {
                PrintHeader();
                std::cout << "\n";
                LOG_INFO("Initializing kernel subsystem...");
                std::cout << "\n";

                loader = std::make_unique<IntelLoader>();
                loader->SetKernelBaseAddress();
                resolver = std::make_unique<Resolver>(*loader);

                if (!InitializeKernelSubsystem(*loader, *resolver))
                {
                    LOG_ERROR("Kernel initialization failed.");
                    LOG_ERROR("  - Run as Administrator");
                    LOG_ERROR("  - Secure Boot / HVCI must be disabled");
                    LOG_ERROR("  - No antivirus blocking the Intel driver");
                    std::cout << "\n";
                    WaitForKey();

                    loader.reset();
                    resolver.reset();
                    break;
                }

                mapper = std::make_unique<CraniumMapper>(*loader);
                stealthKit = std::make_unique<StealthKit>(*loader, resolver->GetOffsets());

                m_initialized = true;
                LOG_SUCCESS("Kernel subsystem ready.");
                std::cout << "\n";
            }

            // Now proceed with mapping (driver path already set in m_currentArgs)
            MenuConfig::AddToHistory(driverPath);

            std::cout << "\n";
            LOG_INFO("Loading driver: " << m_currentArgs.DriverName());

            ULONG timestamp = GetPETimeStamp(loader->GetDriverPath());

            std::string narrowedPath = WStringToString(m_currentArgs.driverPath);
            auto pe = PEUtils::ParsePE(narrowedPath);

            if (!pe || !PEUtils::ValidateDriverPE(*pe))
            {
                LOG_ERROR("Invalid PE file or not a valid kernel driver.");
                WaitForKey();
                break;
            }

            if (m_currentArgs.showDriverInfo)
            {
                PEUtils::ShowPEDetails(*pe, m_currentArgs.DriverName());
            }

            NTSTATUS exitCode = 0;

            ULONG64 mappedBase = mapper->MapDriver(
                *pe,
                0, 0,
                m_currentArgs.freeMemory,
                m_currentArgs.noHeaderScramble,
                AllocationMode::AllocateIndependentPages,
                false,
                &exitCode
            );

            JumpLine();
            LOG_SUCCESS_HEX("Driver mapped. Entry returned: ", exitCode);
            JumpLine();

            if (!m_currentArgs.freeMemory)
            {
                LOG_SUCCESS_HEX("Base address: ", mappedBase);
            }
            if (m_currentArgs.freeMemory)
            {
                LOG_SUCCESS("Memory cleaned, driver unloaded.");
            }

            JumpLine();
            LOG_INFO("Cleaning traces...");
            JumpLine();

            CraniumStatus status = stealthKit->CleanPiDDBCache(L"iqvw64e.sys", timestamp);
            status = stealthKit->ClearCIHashTable();
            stealthKit->ClearMmUnloadedDrivers();
            loader->UnloadVulnDriver();
            DeleteDriverFile(loader->GetDriverPath());

            JumpLine();
            LOG_SUCCESS(L"Done.");
            JumpLine();

            WaitForKey();
            break;
        }
        case MenuAction::DriverInfo:
            HandleDriverInfo();
            break;
        case MenuAction::Settings:
            HandleSettings();
            break;
        case MenuAction::DriverHistory:
            HandleDriverHistory();
            break;
        case MenuAction::SaveConfig:
            HandleSaveConfig();
            break;
        case MenuAction::LoadConfig:
            HandleLoadConfig();
            break;
        case MenuAction::Help:
            HandleHelp();
            break;
        case MenuAction::Exit:
            m_running = false;
            ClearScreen();
            break;
        default:
            break;
        }
    }

    if (m_initialized && loader)
    {
        loader->UnloadVulnDriver();
        DeleteDriverFile(loader->GetDriverPath());
    }
}
