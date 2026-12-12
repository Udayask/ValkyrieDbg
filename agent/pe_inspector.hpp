#pragma once

#include "wire_protocol.hpp"
#include <windows.h>

namespace wdbg {

// Reads PE headers, Export Directory DLL name, and CodeView RSDS PDB GUID/Age/path
// directly from target process memory via ReadProcessMemory (works reliably on both
// Windows and Wine, even when LOAD_DLL_DEBUG_EVENT.lpImageName is NULL).
bool InspectRemotePeModule(HANDLE hProcess, uint64_t baseAddress, HANDLE hFileFallback, ModuleInfo& outInfo);

} // namespace wdbg
