#include <string>
#include <conio.h>

#include "Common.hpp"
#include "Helpers.hpp"
#include "Args.hpp"
#include "PEUtils.hpp"
#include "CraniumMapper.hpp"
#include "StealthKit.hpp"
#include "Init.hpp"
#include "Resolver.hpp"
#include "XorLog.hpp"
#include "EnvProbe.hpp"
#include "Menu.hpp"
#include "Config.hpp"

extern "C" {
	void __asan_init();
}

static void MapDriver(IntelLoader& loader, StealthKit& stealthKit, CraniumMapper& mapper, Args& args)
{

	ULONG timestamp = GetPETimeStamp(loader.GetDriverPath());

	std::string narrowedPath = WStringToString(args.driverPath);

	auto pe = PEUtils::ParsePE(narrowedPath);

	if (!pe || !PEUtils::ValidateDriverPE(*pe))
		return;

	if(args.showDriverInfo)
		PEUtils::ShowPEDetails(*pe,args.DriverName());

	system("cls");
	LOG_INFO("Loading -> : " << args.DriverName());
	JumpLine();

	NTSTATUS exitCode = 0;

	ULONG64 mappedBase = mapper.MapDriver(
		*pe,
		0, 0, args.freeMemory, args.noHeaderScramble,
		AllocationMode::AllocateIndependentPages,
		false,&exitCode);

	JumpLine();
	LOG_SUCCESS_HEX("Driver mapped ! Driver entry called, returned : ", exitCode);
	JumpLine();

	if(!args.freeMemory)
		LOG_SUCCESS_HEX("Base address of mapped driver : ", mappedBase);
	if (args.freeMemory)
		LOG_SUCCESS("Memory cleaned, driver unloaded !");

	JumpLine();
	LOG_INFO("Cleaning Intel driver traces...");
	JumpLine();

	CraniumStatus status = stealthKit.CleanPiDDBCache(L"iqvw64e.sys", timestamp);
	status = stealthKit.ClearCIHashTable();

	stealthKit.ClearMmUnloadedDrivers();
	loader.UnloadVulnDriver();

	DeleteDriverFile(loader.GetDriverPath());

	JumpLine();
	LOG_SUCCESS(L"All operations completed. Farewell !");
	JumpLine();

	return;
}

static bool InitializeLoader(IntelLoader& loader, Resolver& resolver)
{
	WCHAR tempPath[MAX_PATH];
	GetTempPathW(MAX_PATH, tempPath);
	std::wstring randomSuffix = GenerateRandomWString(4);
	std::wstring randomDriverPath = std::wstring(tempPath) + L"iqvw64e_" + randomSuffix + L".sys";
	loader.SetDriverPath(randomDriverPath);
	loader.SetServiceName(L"CraniumLdr_" + randomSuffix);

	if (!WriteDriverFile(randomDriverPath))
		return false;

	if (!loader.LoadVulnDriver())
	{
		DeleteDriverFile(randomDriverPath);
		return false;
	}

	if (!loader.OpenDevice())
	{
		loader.UnloadVulnDriver();
		DeleteDriverFile(randomDriverPath);
		return false;
	}

	if (CraniumFailed(resolver.ResolveExported()))
	{
		system("cls");
		LOG_ERROR("Failed to resolve exported functions. Aborting.");
		loader.UnloadVulnDriver();
		DeleteDriverFile(randomDriverPath);
		return false;
	}

	if (CraniumFailed(resolver.ResolvePatterns()))
	{
		system("cls");
		LOG_ERROR("Failed to resolve kernel patterns. Aborting.");
		loader.UnloadVulnDriver();
		DeleteDriverFile(randomDriverPath);
		return false;
	}

	if (!resolver.AllOffsetsResolved())
	{
		system("cls");
		LOG_ERROR("Failed to resolve at least one critical kernel offsets. Aborting.");
		loader.UnloadVulnDriver();
		DeleteDriverFile(randomDriverPath);
		return false;
	}

	loader.SetOffsets(resolver.GetOffsets());
	return true;
}

int wmain(int argc, wchar_t* arvg[])
{
	XorLog::EnableANSI();

	bool interactiveMode = Menu::ShouldShowMenu(argc);

	if (!interactiveMode)
	{
		// CLI mode - original behavior
		Args args = ParseArgs(__argc, __wargv);

		if (args.help)
		{
			PrintHelp();
			return EXIT_SUCCESS;
		}

		Splash();
		JumpLine();

		if (!IsAdmin())
		{
			LOG_ERROR("cranium-mapper needs to be launched as administrator.");
			return EXIT_FAILURE;
		}

		CraniumStatus status = CraniumStatus::OK;

		IntelLoader loader;
		loader.SetKernelBaseAddress();

		Resolver resolver(loader);
		CraniumMapper mapper(loader);

		if (!InitializeLoader(loader, resolver))
			return EXIT_FAILURE;

		StealthKit stealthKit(loader, resolver.GetOffsets());

		LOG_SUCCESS("All kernel offsets successfully resolved, mapper ready...");

		MapDriver(loader, stealthKit, mapper, args);

		return EXIT_SUCCESS;
	}

	// Interactive menu mode
	Splash();
	JumpLine();

	if (!IsAdmin())
	{
		LOG_ERROR("cranium-mapper needs to be launched as administrator.");
		LOG_INFO("Please run as administrator and try again.");
		std::cout << "\nPress any key to exit...";
		_getch();
		return EXIT_FAILURE;
	}

	// Run interactive menu (initialization happens on-demand when loading driver)
	Menu menu;
	menu.RunStandalone();

	return EXIT_SUCCESS;
}
