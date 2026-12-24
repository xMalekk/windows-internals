# 03 - The PE Format

The Portable Executable (PE) format is the file format for executables (.exe), DLLs (.dll), drivers (.sys), and more on Windows. Understanding it is essential for injection, shellcode, and exploit development.

## High-Level Structure

<div class="diagram"><div class="diagram-cap">PE file structure - headers, then sections</div><div class="stack"><div class="layer"><span class="lt">DOS Header</span><span class="ls">legacy MZ magic</span></div><div class="layer"><span class="lt">DOS Stub</span><span class="ls">"cannot be run in DOS mode"</span></div><div class="layer"><span class="lt">PE Signature</span><span class="ls">PE\0\0 (0x50450000)</span></div><div class="layer"><span class="lt">File Header (COFF)</span><span class="ls">machine type, section count, timestamp</span></div><div class="layer"><span class="lt">Optional Header</span><span class="ls">entry point, image base, subsystem, data directories</span></div><div class="layer"><span class="lt">Section Table</span><span class="ls">array of section headers</span></div><div class="boundary">&#9650; Headers &nbsp;&middot;&nbsp; Sections &#9660;</div><div class="layer accent"><span class="lt">.text</span><span class="ls">executable code</span></div><div class="layer"><span class="lt">.rdata</span><span class="ls">read-only data: imports, strings, constants</span></div><div class="layer"><span class="lt">.data</span><span class="ls">initialised read-write globals</span></div><div class="layer"><span class="lt">.bss</span><span class="ls">uninitialised data</span></div><div class="layer"><span class="lt">.rsrc</span><span class="ls">resources: icons, manifests, version info</span></div><div class="layer"><span class="lt">.reloc</span><span class="ls">relocation table (for ASLR)</span></div><div class="layer"><span class="lt">.edata / .idata</span><span class="ls">export / import tables</span></div></div></div>

## DOS Header

```c
typedef struct _IMAGE_DOS_HEADER {
    WORD e_magic;          // 0x5A4D ("MZ") - magic number
    // ... 29 legacy fields ...
    LONG e_lfanew;         // Offset to PE signature - THIS IS THE IMPORTANT ONE
} IMAGE_DOS_HEADER;
```

`e_lfanew` tells you where the actual PE header starts. To parse a PE:
```c
PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)base + dos->e_lfanew);
```

## PE Signature and File Header

```c
typedef struct _IMAGE_NT_HEADERS64 {
    DWORD                   Signature;      // 0x00004550 ("PE\0\0")
    IMAGE_FILE_HEADER       FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64;
```

The File Header:
```c
typedef struct _IMAGE_FILE_HEADER {
    WORD  Machine;              // 0x8664 = x64, 0x14C = x86
    WORD  NumberOfSections;     // how many sections (.text, .data, etc.)
    DWORD TimeDateStamp;        // compilation timestamp
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;      // flags: DLL, executable, etc.
} IMAGE_FILE_HEADER;
```

`Characteristics` flags tell you what kind of PE this is:
- `IMAGE_FILE_DLL` (0x2000) - it's a DLL
- `IMAGE_FILE_EXECUTABLE_IMAGE` (0x0002) - it's executable

## Optional Header

Despite its name, it's not optional for executables. Contains the most useful fields:

```c
typedef struct _IMAGE_OPTIONAL_HEADER64 {
    WORD  Magic;                    // 0x20B = PE32+ (64-bit)
    BYTE  MajorLinkerVersion;
    BYTE  MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;      // ← RVA of entry point (main/DllMain)
    DWORD BaseOfCode;
    ULONGLONG ImageBase;            // ← preferred load address
    DWORD SectionAlignment;         // alignment in memory (usually 0x1000)
    DWORD FileAlignment;            // alignment on disk (usually 0x200)
    // ... version fields ...
    DWORD SizeOfImage;              // ← total size when loaded in memory
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD  Subsystem;                // GUI, Console, Driver, etc.
    WORD  DllCharacteristics;       // ← ASLR, DEP, CFG flags
    // ... stack/heap sizes ...
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16]; // ← imports, exports, relocations, etc.
} IMAGE_OPTIONAL_HEADER64;
```

### Key Fields

**AddressOfEntryPoint** - the RVA (Relative Virtual Address) where execution starts. For an EXE, this is `main()`/`WinMain()`. For a DLL, this is `DllMain()`. In process hollowing, you modify the thread context to point to this after injecting your PE.

**ImageBase** - the preferred address where the PE wants to be loaded. With ASLR, it's usually loaded elsewhere, and relocations fix up the addresses.

**DllCharacteristics** - security flags:
- `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (0x0040) - ASLR enabled
- `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (0x0100) - DEP/NX enabled
- `IMAGE_DLLCHARACTERISTICS_NO_SEH` (0x0400) - no SEH (Structured Exception Handling)
- `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (0x4000) - Control Flow Guard enabled

## RVA vs VA vs File Offset

Three different ways to reference locations in a PE:

```
File Offset - position in the file on disk
RVA (Relative Virtual Address) - offset from the image base when loaded in memory
VA (Virtual Address) - ImageBase + RVA = actual address in memory

Example:
  ImageBase = 0x7FF6F0000000
  EntryPoint RVA = 0x1234
  EntryPoint VA = 0x7FF6F0000000 + 0x1234 = 0x7FF6F0001234
```

Converting between file offset and RVA requires knowing which section the address falls in, because sections can have different alignments on disk vs in memory.

## Sections

Each section has a header describing it:

```c
typedef struct _IMAGE_SECTION_HEADER {
    BYTE  Name[8];                  // ".text\0\0\0"
    DWORD VirtualSize;              // size in memory
    DWORD VirtualAddress;           // RVA where it's loaded
    DWORD SizeOfRawData;            // size on disk
    DWORD PointerToRawData;         // file offset
    // ... relocation/line number pointers ...
    DWORD Characteristics;          // flags: readable, writable, executable
} IMAGE_SECTION_HEADER;
```

### Section Characteristics (Flags)

| Flag | Value | Meaning |
|------|-------|---------|
| IMAGE_SCN_MEM_EXECUTE | 0x20000000 | Executable |
| IMAGE_SCN_MEM_READ | 0x40000000 | Readable |
| IMAGE_SCN_MEM_WRITE | 0x80000000 | Writable |
| IMAGE_SCN_CNT_CODE | 0x00000020 | Contains code |
| IMAGE_SCN_CNT_INITIALIZED_DATA | 0x00000040 | Contains initialized data |

Typical sections:

| Section | Characteristics | Contents |
|---------|----------------|----------|
| .text | Execute + Read | Compiled code |
| .rdata | Read | Import/export tables, strings, constants |
| .data | Read + Write | Global variables |
| .rsrc | Read | Resources (icons, manifests) |
| .reloc | Read | Base relocation entries |

### Finding the .text Section

```c
// Parse PE to find .text section
PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)module_base;
PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)module_base + dos->e_lfanew);
PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt);

for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
    if (memcmp(section[i].Name, ".text", 5) == 0) {
        void *text_addr = (void*)((BYTE*)module_base + section[i].VirtualAddress);
        DWORD text_size = section[i].Misc.VirtualSize;
        // Found it - this is where code lives
        // Module stomping overwrites this region
        break;
    }
}
```

## Import Table

The import table lists all functions the PE needs from external DLLs. When the Windows loader loads the PE, it resolves these imports by filling in the actual addresses.

<div class="diagram"><div class="diagram-cap">Import directory - what a PE pulls from other DLLs</div><ul class="tree"><li><span class="t">kernel32.dll</span><ul><li><span class="t">CreateFileA</span></li><li><span class="t">ReadFile</span></li><li><span class="t">CloseHandle</span></li></ul></li><li><span class="t">user32.dll</span><ul><li><span class="t">MessageBoxA</span></li><li><span class="t">GetWindowTextA</span></li></ul></li><li><span class="t">ws2_32.dll</span><ul><li><span class="t">socket</span></li><li><span class="t">connect</span></li></ul></li></ul></div>

### The IAT - Import Address Table

The IAT is an array of function pointers. Before loading, it contains hints/names. After loading, the loader overwrites each entry with the actual function address.

```
IAT before loading:
  [0] → "CreateFileA" (hint)
  [1] → "ReadFile" (hint)
  [2] → "CloseHandle" (hint)

IAT after loading:
  [0] → 0x7FFB0E012345 (actual address of CreateFileA in kernel32.dll)
  [1] → 0x7FFB0E015678 (actual address of ReadFile)
  [2] → 0x7FFB0E018901 (actual address of CloseHandle)
```

When code calls `CreateFileA`, it actually does:
```asm
call [IAT_entry_for_CreateFileA]   ; indirect call through the IAT
```

### IAT Hooking

An EDR or rootkit can overwrite IAT entries to redirect API calls:

```
Normal IAT:
  CreateFileA → 0x7FFB0E012345 (real kernel32 address)

Hooked IAT:
  CreateFileA → 0x7FFA99001000 (EDR's handler)
```

Now every call to `CreateFileA` goes through the EDR. This is less common than inline hooking (patching the function itself) because IAT hooks only affect calls made through the import table - direct calls to the function address bypass them.

## Export Table

The export table (in DLLs) lists functions the DLL makes available to other programs:

```
kernel32.dll exports:
  Ordinal 1  → CreateFileA    at RVA 0x12345
  Ordinal 2  → CreateFileW    at RVA 0x12380
  Ordinal 3  → ReadFile       at RVA 0x15678
  ...
```

### Manual Export Resolution

Shellcode that can't call `GetProcAddress` (because it hasn't found kernel32 yet) manually parses the export table:

```c
// Given a DLL base address, find a function by name
FARPROC ManualGetProcAddress(HMODULE hModule, const char *funcName) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hModule;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)hModule + dos->e_lfanew);
    
    DWORD exportRVA = nt->OptionalHeader.DataDirectory[0].VirtualAddress;
    PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)hModule + exportRVA);
    
    DWORD *names = (DWORD*)((BYTE*)hModule + exports->AddressOfNames);
    WORD *ordinals = (WORD*)((BYTE*)hModule + exports->AddressOfNameOrdinals);
    DWORD *functions = (DWORD*)((BYTE*)hModule + exports->AddressOfFunctions);
    
    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        char *name = (char*)((BYTE*)hModule + names[i]);
        if (strcmp(name, funcName) == 0) {
            return (FARPROC)((BYTE*)hModule + functions[ordinals[i]]);
        }
    }
    return NULL;
}
```

This is how shellcode bootstraps itself - walk PEB to find kernel32, parse its export table to find `LoadLibrary` and `GetProcAddress`, then use those to load any other DLL/function needed.

## Relocations

When a PE can't be loaded at its preferred `ImageBase` (because ASLR moved it, or another module is already there), the loader applies **base relocations** to fix up all absolute addresses in the code.

```
Preferred ImageBase:  0x10000000
Actual load address:  0x7FF6F0000000
Delta:                0x7FF5F0000000

Code contains:
  mov rax, 0x10001234    ← absolute address (wrong if not at preferred base)

After relocation:
  mov rax, 0x7FF6F0001234  ← fixed: 0x10001234 + delta
```

The `.reloc` section contains a table of all locations in the PE that need this fixup. Without relocations, ASLR can't work (the PE must be loaded at its preferred address).

**Why this matters for shellcode:** Position-independent code (PIC) avoids absolute addresses entirely, using only relative addressing. This way it works regardless of where in memory it's placed - no relocations needed.

## TLS Callbacks

Thread Local Storage (TLS) callbacks are functions that execute **before the entry point** - before `main()` or `DllMain()` runs.

```c
// TLS callback - runs before main
void NTAPI TlsCallback(PVOID DllHandle, DWORD dwReason, PVOID Reserved) {
    if (dwReason == DLL_PROCESS_ATTACH) {
        // This runs BEFORE main()
        // Malware uses this for anti-debug, unpacking, etc.
    }
}
```

Malware uses TLS callbacks to run anti-analysis code before debuggers hit the entry point breakpoint. If you set a breakpoint on `main()` and the malware already detected your debugger in a TLS callback, you've lost.

## Parsing a PE in Practice

```c
#include <windows.h>
#include <stdio.h>

void ParsePE(BYTE *base) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { printf("Not a PE\n"); return; }
    
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { printf("Invalid PE sig\n"); return; }
    
    printf("Machine: 0x%X\n", nt->FileHeader.Machine);
    printf("Sections: %d\n", nt->FileHeader.NumberOfSections);
    printf("Entry Point RVA: 0x%X\n", nt->OptionalHeader.AddressOfEntryPoint);
    printf("Image Base: 0x%llX\n", nt->OptionalHeader.ImageBase);
    printf("Size of Image: 0x%X\n", nt->OptionalHeader.SizeOfImage);
    
    // Walk sections
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        printf("  Section: %.8s  VA: 0x%X  Size: 0x%X  Flags: 0x%X\n",
            section[i].Name,
            section[i].VirtualAddress,
            section[i].Misc.VirtualSize,
            section[i].Characteristics);
    }
}
```

---

## Key Takeaways

1. The PE format is the foundation - injection, hooking, stomping, and exploitation all require PE parsing
2. `e_lfanew` in the DOS header points to the PE headers - your starting point for parsing
3. The .text section contains code - module stomping overwrites this
4. The IAT holds import addresses - IAT hooking redirects API calls
5. The export table lists available functions - shellcode manually parses this to find `GetProcAddress`
6. Relocations enable ASLR - they fix up absolute addresses when the PE loads at a different base
7. TLS callbacks run before the entry point - used by malware for anti-analysis

---

[← Previous: 02 - Processes, Threads & Memory](02-processes-threads-memory.md) | [Next: 04 - DLLs & The Loader →](04-dlls-and-loading.md)
