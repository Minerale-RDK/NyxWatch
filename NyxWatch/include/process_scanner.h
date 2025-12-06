#pragma once
#include "structures.h"  
#include <vector>        
#include <windows.h>     

Process ScanProcess(DWORD pid);
std::vector<LoadedModule> GetLoadedModules(HANDLE handleProcess);
std::vector<MemoryRegion> GetMemoryRegions(HANDLE handleProcess);
DetectionType CheckMemoryRegion(HANDLE handleProcess, uintptr_t address, SIZE_T size);