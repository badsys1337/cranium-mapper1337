#pragma once

#include "Common.hpp"
#include <ostream>

inline void Splash()
{
	SetConsoleOutputCP(CP_UTF8);

	std::cout << "\n";
	std::cout << "  cranium-mapper\n";
	std::cout << "  kernel driver mapper\n";
	std::cout << "\n";
}
