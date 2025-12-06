#pragma once
#include <windows.h>
#include <vector>
#include <string>

enum DetectionType {
    DETECTION_NONE = 0x0,
    DETECTION_PE_HEADER = 0x1,
    DETECTION_SHELLCODE_NOP = 0x2
};

struct MemoryRegion {
    uintptr_t address;       // The base address of the memory region
    SIZE_T size;             // The size of the memory region
    DWORD rights;           // The rights of the region
    DetectionType detectType; // The detected pattern
    MemoryRegion(uintptr_t addr, SIZE_T sz, DWORD r, DetectionType dT) : address(addr), size(sz), rights(r), detectType(dT) {}
};

struct LoadedModule {
    uintptr_t address;     // The base address
    SIZE_T size;           // The size of the module
    std::wstring name;      // The name of the module e.g. kernel32.dll
    std::wstring path;      // The path of the module on disk
    LoadedModule(uintptr_t addr, SIZE_T sz, std::wstring n, std::wstring p) : address(addr), size(sz), name(n), path(p) {}
};

struct Process {
    DWORD pid;                                   // The PID
    HANDLE processHandle;                        // The handle to the process
    std::vector<MemoryRegion> memoryRegions;     // The list of memory regions
    std::vector<LoadedModule> loadedModules;     // The list of loaded modules
};