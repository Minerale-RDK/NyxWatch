#pragma comment(lib, "Shlwapi.lib")
#pragma comment(lib, "psapi.lib")
#include "process_scanner.h"
#include "structures.h"
#include <psapi.h>
#include <string>
#include <shlwapi.h>

Process ScanProcess(DWORD pid) {

	Process p;
	p.pid = pid;

	HANDLE handleProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
	p.processHandle = handleProcess;  // Our process han
	p.loadedModules = GetLoadedModules(handleProcess); // <- The function we are going to code to get all the loaded modules
	p.memoryRegions = GetMemoryRegions(handleProcess); // <- The second function to look for suspicious memory regions
	CloseHandle(handleProcess); // We close our handle, we don't need it anymore
	p.processHandle = NULL; // We set it to null as it is now closed
	return p;
};

DetectionType CheckMemoryRegion(HANDLE handleProcess, uintptr_t address, SIZE_T size) {
	SIZE_T bytesToRead = min(size, 512); // We read at the minimum the size of the region, at maximum the first 512 bytes
	BYTE buffer[512]; // Our buffer to store the memory
	SIZE_T bytesRead; // The number of bytes read

	if (!ReadProcessMemory(handleProcess, (LPCVOID)address, buffer, bytesToRead, &bytesRead))
		return DETECTION_NONE; // We can't read the memory

	if (bytesRead >= 2 && buffer[0] == 0x4D && buffer[1] == 0x5A)
		return DETECTION_PE_HEADER; // We found our PE Header (MZ)

	if (bytesRead >= 4) {
		BYTE nopPattern[4] = { 0x90, 0x90, 0x90, 0x90 }; // Our NOP sled pattern
		if (memcmp(buffer, nopPattern, 4) == 0)
			return DETECTION_SHELLCODE_NOP; // We detected the NOP sled at the begining of our region
	}

	return DETECTION_NONE; // We did not detect anything
}

std::vector<MemoryRegion> GetMemoryRegions(HANDLE handleProcess) {

	if (handleProcess == NULL)
		return {}; // No access to the process

	std::vector<MemoryRegion> regions; // Our list or suspicious regions
	uintptr_t address = 0; // The base adress of the process memory
	MEMORY_BASIC_INFORMATION mbi; // Our object that will contain the memory basic information

	while (VirtualQueryEx(handleProcess, (LPCVOID)address, &mbi, sizeof(mbi)) != 0) { // We loop over the Virtual Memory until it fails because the address becomes invalid
		
		if (mbi.State != MEM_COMMIT) { 
			address += mbi.RegionSize; // We are not interested in reserved or free memory regions so we skip this region
			continue; 
		}
		if (mbi.Type != MEM_PRIVATE) {
			address += mbi.RegionSize; // We only want MEM_PRIVATE regions
			continue;
		}
		if (mbi.Protect != PAGE_EXECUTE_READWRITE && mbi.Protect != PAGE_EXECUTE_WRITECOPY && mbi.Protect != PAGE_EXECUTE_READ) {
			address += mbi.RegionSize; // Not the Protects we are interested in, so we skip this region as well
			continue;
		}

		DetectionType detectType = CheckMemoryRegion(handleProcess, address, mbi.RegionSize); // We check if any alarm is raised

		MemoryRegion memReg(address, mbi.RegionSize, mbi.Protect, detectType); // And we create our MemoryRegion object 
		regions.push_back(memReg); // So we add it to the list

		address += mbi.RegionSize;
		continue;
	}
	return regions;
};


std::vector<LoadedModule> GetLoadedModules(HANDLE handleProcess){

	if (handleProcess == NULL)
		return {}; // No access to the process

	HMODULE lphModule[1024]; // Array that receives the list of module handles
	DWORD lpcbNeeded(NULL); // Output of EnumProcessModules, giving the number of bytes requires to store all modules handles in the lphModule
	std::vector<LoadedModule> modules; // The final list that will be returned

	if (!EnumProcessModules(handleProcess, lphModule, sizeof(lphModule), &lpcbNeeded))
		return {}; // Impossible to read modules

	int moduleCount = lpcbNeeded / sizeof(HMODULE); // Gives us the number of modules

	for (int i = 0; i < moduleCount; i++) {

		MODULEINFO modinfo;
		WCHAR filePath[MAX_PATH];

		if (!GetModuleInformation(handleProcess, lphModule[i], &modinfo, sizeof(modinfo))) // We put the address and size parameters in our module info
			continue;
		if (!GetModuleFileNameEx(handleProcess, lphModule[i], filePath, MAX_PATH)) { // We retrieve the path of the image
			LoadedModule module((uintptr_t)modinfo.lpBaseOfDll, modinfo.SizeOfImage, L"<unknown>", L"<unknown>"); // We create the module with hardcoded values
			modules.push_back(module);
			continue; 
		}

		wchar_t* fileName = PathFindFileName(filePath); // We retrieve just the name of the image

		LoadedModule module((uintptr_t)modinfo.lpBaseOfDll, modinfo.SizeOfImage, fileName, filePath);; // We create our LoadedModule object
		modules.push_back(module);

	};

	return modules; // Return the modules list 
};



