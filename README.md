# NyxWatch

A userland memory scanner for detecting code injection techniques in Windows processes.

## What it does

Scans process memory to identify suspicious executable regions that could indicate malware injection:
- Detects MEM_PRIVATE pages with RX/RWX permissions
- Identifies PE headers (reflective DLL injection)
- Finds NOP sleds (shellcode patterns)

## Building

Requirements:
- Visual Studio 2019 or later
- Windows 10/11 x64

```powershell
# Open NyxWatch.sln in Visual Studio
# Set platform to x64
# Build > Build Solution (F7)
```

## Project Structure

```
NyxWatch/
├── include/
│   ├── structures.h          # Data structures
│   └── process_scanner.h     # Function declarations
└── src/
    ├── main.cpp              # CLI interface
    └── process_scanner.cpp   # Scanning logic
```

## Roadmap

This is part of a blog series on EDR internals. Future articles will add:
- Module stomping detection (QueryWorkingSetEx)
- Timeline engine for event correlation
- Direct syscall anomaly detection
- C2 beacon identification

## Disclaimer

Educational tool for learning Windows internals and memory forensics. Not intended for production use.
