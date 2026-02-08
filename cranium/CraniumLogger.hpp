#pragma once

#include <iostream>
#include <mutex>
#include <array>

inline std::mutex& GetCraniumMapperLogMutex()
{
	static std::mutex m;
	return m;
}

inline void JumpLine()
{
    std::wcout << "\n";
}

#define LOG_SUCCESS(...)                                             \
    do {                                                             \
        std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());    \
        std::cout << "  [+] ";                                       \
        std::wcout << __VA_ARGS__ << L'\n' << std::flush;            \
    } while (0)

#define LOG_INFO(...)                                                                 \
    do {                                                                              \
        std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                     \
        std::cout << "  [*] ";                                                         \
        std::wcout << __VA_ARGS__ << L'\n' << std::flush;                             \
    } while (0)

#define LOG_INFO_HEX(fmt, val)                                                         \
    do {                                                                               \
        std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                      \
        auto _saved_flags = std::cout.flags();                                         \
        std::cout << "  [*] "                                                           \
                  << fmt << " 0x" << std::hex << val << '\n';                          \
        std::cout.flush();                                                             \
        std::cout.flags(_saved_flags);                                                 \
    } while (0)

#define LOG_ERROR(...)                                                                 \
        do {                                                                           \
            std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                  \
            std::cout << "  [-] ";                                                      \
            std::wcerr << __VA_ARGS__ << L'\n' << std::flush;                          \
        } while (0)

#define LOG_WARNING(...)                                                               \
        do {                                                                           \
            std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                  \
            std::cout << "  [!] ";                                                      \
            std::wcout << __VA_ARGS__ << L'\n' << std::flush;                          \
        } while (0)

#define LOG_SUCCESS_HEX(fmt, val)                                                      \
        do {                                                                           \
            std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                  \
            auto _saved_flags = std::cout.flags();                                     \
            std::cout << "  [+] "                                                       \
                      << fmt << " 0x" << std::hex << val << '\n';                      \
            std::cout.flush();                                                         \
            std::cout.flags(_saved_flags);                                             \
        } while (0)

#define LOG_ERROR_HEX(fmt, val)                                                        \
        do {                                                                           \
            std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                  \
            auto _saved_flags = std::cout.flags();                                     \
            std::cout << "  [-] "                                                       \
                      << fmt << " 0x" << std::hex << val << '\n';                      \
            std::cout.flush();                                                         \
            std::cout.flags(_saved_flags);                                             \
        } while (0)

#define LOG_DEBUG(...)                                                                 \
      do {                                                                             \
        std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                      \
        std::cout << "  [D] ";                                                          \
        std::wcout << __VA_ARGS__ << L'\n' << std::flush;                              \
      } while (0)

#define LOG_ERROR_ANSI(fmt, ...)                                                       \
        do {                                                                           \
            std::lock_guard<std::mutex> _lock(GetCraniumMapperLogMutex());                  \
            std::cout << "  [-] ";                                                      \
            printf(fmt, __VA_ARGS__);                                                  \
            std::cout << '\n' << std::flush;                                           \
        } while (0)
