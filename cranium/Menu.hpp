#pragma once

#include "Common.hpp"
#include "XorLog.hpp"
#include "Args.hpp"
#include <string>
#include <vector>
#include <functional>

class IntelLoader;
class StealthKit;
class CraniumMapper;
class Resolver;
class MenuConfig;

enum class MenuAction
{
    None,
    LoadDriver,
    DriverInfo,
    Settings,
    DriverHistory,
    SaveConfig,
    LoadConfig,
    Help,
    Exit
};

struct MenuItem
{
    int id;
    std::string label;
    std::string description;
    MenuAction action;
    bool enabled;

    MenuItem(int _id, const std::string& _label, const std::string& _desc, MenuAction _action, bool _enabled = true)
        : id(_id), label(_label), description(_desc), action(_action), enabled(_enabled) {}
};

class Menu
{
private:
    std::vector<MenuItem> m_mainMenuItems;
    std::vector<MenuItem> m_settingsMenuItems;
    Args m_currentArgs;
    bool m_running;
    bool m_initialized;

    void ClearScreen() const;
    void PrintHeader() const;
    void PrintMainMenu(int selectedIndex) const;
    void PrintSettingsMenu(int selectedIndex) const;
    void PrintSeparator() const;
    void WaitForKey() const;
    int GetUserChoice(int maxChoice) const;
    std::wstring GetDriverPath() const;

    MenuAction PromptMainMenuAction();
    int PromptSettingsChoice();
    int PromptHistoryChoice(const std::vector<std::wstring>& history);

    void HandleLoadDriver(IntelLoader& loader, StealthKit& stealthKit, CraniumMapper& mapper, Resolver& resolver);
    void HandleDriverInfo();
    void HandleSettings();
    void HandleDriverHistory();
    void HandleSaveConfig();
    void HandleLoadConfig();
    void HandleHelp() const;

    void ToggleFreeMemory();
    void ToggleNoHeaderScramble();
    void ToggleNoStealth();
    void ToggleDeepWipe();
    void ToggleShowDriverInfo();

public:
    Menu();
    ~Menu() = default;

    void Run(IntelLoader& loader, StealthKit& stealthKit, CraniumMapper& mapper, Resolver& resolver);
    void RunStandalone();

    static bool ShouldShowMenu(int argc);

    Args& GetArgs() { return m_currentArgs; }
    const Args& GetArgs() const { return m_currentArgs; }
};
