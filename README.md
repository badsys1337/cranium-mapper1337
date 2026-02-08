# cranium-mapper

Windows x64 kernel driver mapper using vulnerable Intel driver (iqvw64e.sys).

## Features

- Manual map kernel drivers without registering in PiDDBCacheTable
- PE header scrambling
- Import resolution from ntoskrnl and other kernel modules
- Trace cleanup (PiDDBCache, MmUnloadedDrivers, CI hash table)
- Interactive menu with keyboard navigation
- Windows file picker for driver selection
- Configuration save/load

## Requirements

- Windows 10/11 x64
- Administrator privileges
- Secure Boot disabled
- HVCI (Memory Integrity) disabled
- No antivirus blocking Intel driver

## Build

1. Open `cranium-mapper.sln` in Visual Studio 2022
2. Select `Release | x64`
3. Build solution

## Usage

### Interactive mode
```
cranium-mapper.exe
```
Use arrow keys to navigate, Enter to select, Esc to exit.

### Command line
```
cranium-mapper.exe <driver.sys> [options]
```

### Options
| Flag | Description |
|------|-------------|
| `-fm` | Free memory after driver entry |
| `-nosc` | Skip PE header scrambling |
| `-nost` | Disable stealth cleanup |
| `-dw` | Deep wipe traces |
| `-di` | Show driver info before mapping |

## Disclaimer

For educational and research purposes only. Use at your own risk.

## License

MIT
