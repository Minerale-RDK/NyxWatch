#include <iostream>
#include "process_scanner.h"
#include "structures.h"

#define PROT_RWX L"RWX (PAGE_EXECUTE_READWRITE)"
#define PROT_RWXC L"RWXC (PAGE_EXECUTE_WRITECOPY)"
#define PROT_RX L"RX (PAGE_EXECUTE_READ)"

#define DET_PE L"PE_HEADER"
#define DET_NOP L"SHELLCODE_NOP"
#define DET_NONE L"NONE"

int main()
{
    DWORD notepad_pid = 14244;  // Harcoded notepad PID
    Process p = ScanProcess(notepad_pid);

    for (MemoryRegion memReg : p.memoryRegions) { // Display all information for all suspicious regions
        std::wcout << L"Address: 0x" << std::hex << memReg.address << std::dec << L"\n";
        std::wcout << L"Size: " << memReg.size << L"\n";

        std::wcout << L"Protection: ";
        if (memReg.rights == PAGE_EXECUTE_READWRITE)
            std::wcout << PROT_RWX << L"\n";
        else if (memReg.rights == PAGE_EXECUTE_WRITECOPY)
            std::wcout << PROT_RWXC << L"\n";
        else if (memReg.rights == PAGE_EXECUTE_READ)
            std::wcout << PROT_RX << L"\n";
        else
            std::wcout << L"UNKNOWN\n";

        std::wcout << L"Detection: ";
        if (memReg.detectType == DETECTION_PE_HEADER)
            std::wcout << DET_PE << L"\n\n";
        else if (memReg.detectType == DETECTION_SHELLCODE_NOP)
            std::wcout << DET_NOP << L"\n\n";
        else
            std::wcout << DET_NONE << L"\n\n";
    }

    system("pause"); // We pause the system to take another beautiful screenshot
    return 0;
}