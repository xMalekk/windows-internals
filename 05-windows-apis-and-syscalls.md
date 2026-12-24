# 05 - Windows APIs & The Syscall Path

## The API Layers

When your program calls a Windows API, it passes through multiple layers before reaching the kernel:

<div class="diagram"><div class="diagram-cap">The path of a Windows API call to the kernel</div><div class="flow down"><div class="node">Your code</div><span class="arr">&#9660;</span><div class="node">Win32 API<span class="ns">kernel32 / kernelbase - CreateFileA(), friendly &amp; documented</span></div><span class="arr">&#9660;</span><div class="node">NT API<span class="ns">ntdll - NtCreateFile(), low-level</span></div><span class="arr">&#9660;</span><div class="node hl">syscall instruction<span class="ns">CPU goes Ring 3 &rarr; Ring 0</span></div><span class="arr">&#9660;</span><div class="node">Kernel (ntoskrnl.exe)<span class="ns">System Service Dispatcher &rarr; IoCreateFile()</span></div></div></div>

### Layer 1: Win32 API (kernel32.dll)

The documented, friendly API. What Microsoft tells developers to use.

```c
HANDLE hFile = CreateFileA(
    "C:\\test.txt",          // filename
    GENERIC_READ,            // access
    0,                       // share mode
    NULL,                    // security
    OPEN_EXISTING,           // disposition
    FILE_ATTRIBUTE_NORMAL,   // flags
    NULL                     // template
);
```

`CreateFileA` in kernel32.dll:
1. Converts the ANSI string to Unicode
2. Sets up parameters
3. Calls `NtCreateFile` in ntdll.dll

### Layer 2: NT API (ntdll.dll)

Lower-level, fewer abstractions. Uses native NT types (`UNICODE_STRING`, `OBJECT_ATTRIBUTES`).

```c
NTSTATUS status = NtCreateFile(
    &hFile,
    GENERIC_READ,
    &oa,                     // OBJECT_ATTRIBUTES
    &iosb,                   // IO_STATUS_BLOCK
    NULL,                    // allocation size
    FILE_ATTRIBUTE_NORMAL,
    0,                       // share access
    FILE_OPEN,               // disposition
    0,                       // create options
    NULL,                    // EA buffer
    0                        // EA length
);
```

These functions are the **syscall stubs** - each one is just a few instructions that set up the syscall number and execute the `syscall` instruction.

### Layer 3: The Syscall

The actual transition to kernel mode:

```asm
; ntdll!NtCreateFile on x64:
NtCreateFile:
    mov r10, rcx              ; move 1st arg to r10 (syscall convention)
    mov eax, 0x55             ; syscall number for NtCreateFile
    test byte ptr [7FFE0308h], 1  ; check SystemCall type
    jne  use_int2e            ; fallback to int 2Eh if needed
    syscall                   ; fast syscall - transitions to Ring 0
    ret
```

The `syscall` instruction:
1. Saves the return address (RIP) to RCX
2. Saves RFLAGS to R11
3. Loads the kernel's code segment and instruction pointer from the MSR registers
4. CPU switches to Ring 0
5. Jumps to `KiSystemCall64` in the kernel

### Layer 4: Kernel Dispatch

`KiSystemCall64` in ntoskrnl.exe:
1. Saves user-mode register state
2. Looks up the syscall number (EAX) in the **SSDT (System Service Descriptor Table)**
3. Calls the corresponding kernel function
4. Returns the result via `sysret` instruction

## The SSDT - System Service Descriptor Table

The SSDT is a table in kernel memory that maps syscall numbers to kernel functions:

```
SSDT:
  [0x00] → NtAccessCheck
  [0x01] → NtWorkerFactoryWorkerReady
  [0x02] → NtAcceptConnectPort
  ...
  [0x18] → NtAllocateVirtualMemory
  ...
  [0x55] → NtCreateFile
  ...
```

Old rootkits hooked the SSDT by replacing function pointers with their own. Modern Windows prevents this with **Kernel Patch Protection (PatchGuard)**, which detects and BSODs the system if the SSDT is modified.

## Calling Conventions

### x64 Windows Calling Convention (Microsoft ABI)

```
First 4 integer/pointer arguments:  RCX, RDX, R8, R9
First 4 float arguments:            XMM0, XMM1, XMM2, XMM3
Additional arguments:               pushed on stack (right to left)
Return value:                        RAX

Caller must allocate 32 bytes of "shadow space" on the stack
for the callee to save register arguments.

Volatile (caller-saved):    RAX, RCX, RDX, R8, R9, R10, R11
Non-volatile (callee-saved): RBX, RBP, RDI, RSI, R12-R15, RSP
```

Example:
```c
// C code:
NtCreateFile(&hFile, GENERIC_READ, &oa, &iosb, NULL, 0, 0, FILE_OPEN, 0, NULL, 0);

// Assembly (first 4 args in registers, rest on stack):
mov rcx, &hFile       ; arg1
mov rdx, GENERIC_READ ; arg2
mov r8,  &oa          ; arg3
mov r9,  &iosb        ; arg4
push 0                ; arg11 (pushed right to left)
push 0                ; arg10
push 0                ; arg9
push FILE_OPEN        ; arg8
push 0                ; arg7
push 0                ; arg6
push 0                ; arg5
sub rsp, 32           ; shadow space
call NtCreateFile
```

### Syscall Convention

The syscall convention is slightly different:

```
Syscall number:      EAX
First argument:      R10 (not RCX - syscall overwrites RCX with the return address)
Remaining args:      RDX, R8, R9, stack
```

That's why every syscall stub starts with `mov r10, rcx` - it saves the first argument in R10 before the `syscall` instruction clobbers RCX.

## Common API Pairs

Understanding which Win32 API maps to which NT function:

| Win32 API (kernel32) | NT API (ntdll) | Purpose |
|---------------------|----------------|---------|
| CreateFile | NtCreateFile | Open/create files |
| ReadFile | NtReadFile | Read from file |
| WriteFile | NtWriteFile | Write to file |
| VirtualAlloc | NtAllocateVirtualMemory | Allocate memory |
| VirtualProtect | NtProtectVirtualMemory | Change memory protection |
| VirtualFree | NtFreeVirtualMemory | Free memory |
| CreateProcess | NtCreateUserProcess | Create a process |
| OpenProcess | NtOpenProcess | Get process handle |
| ReadProcessMemory | NtReadVirtualMemory | Read another process's memory |
| WriteProcessMemory | NtWriteVirtualMemory | Write to another process |
| CreateThread | NtCreateThreadEx | Create a thread |
| CreateRemoteThread | NtCreateThreadEx | Create thread in another process |
| VirtualAllocEx | NtAllocateVirtualMemory | Allocate in another process |
| VirtualProtectEx | NtProtectVirtualMemory | Change protection in another process |
| QueueUserAPC | NtQueueApcThread | Queue APC to a thread |
| CreateFileMapping | NtCreateSection | Create memory section |
| MapViewOfFile | NtMapViewOfSection | Map section into process |

## Undocumented vs Documented

Microsoft documents the Win32 API layer thoroughly. The NT API (ntdll functions starting with `Nt` or `Zw`) is partially documented - some functions are in the Windows Driver Kit docs, but many aren't officially documented.

However, the NT API is stable across versions (syscall stubs change, but the function signatures rarely do). Offensive tools rely heavily on undocumented NT APIs because:

1. They're lower level - fewer security checks and logging
2. They're the last user-mode stop - no more layers between you and the kernel
3. Calling them directly bypasses any hooks in kernel32/kernelbase

## API Hashing

Shellcode can't have strings like `"LoadLibraryA"` visible - they'd be caught by static analysis. Instead, function names are pre-computed as hashes:

```c
// Hash function (example: DJB2)
DWORD hash(const char *str) {
    DWORD h = 5381;
    while (*str)
        h = ((h << 5) + h) + *str++;
    return h;
}

// Pre-computed:
// hash("LoadLibraryA")  = 0x726774C
// hash("GetProcAddress") = 0x7802F749

// At runtime, shellcode walks the export table and hashes each name
// until it finds a match
```

This is called **API hashing** and is used by virtually all shellcode. Different hash algorithms are used (DJB2, CRC32, ROR13, custom) - if you can identify the algorithm, you can look up what functions the shellcode resolves.

## Dynamic API Resolution

Instead of importing functions normally (which shows them in the import table), malware resolves them at runtime:

```c
// Step 1: Get kernel32 base from PEB
HMODULE hKernel32 = GetKernel32FromPEB();

// Step 2: Find GetProcAddress by walking kernel32's export table
typedef FARPROC (WINAPI *pGetProcAddress)(HMODULE, LPCSTR);
pGetProcAddress myGetProcAddress = FindExportByHash(hKernel32, 0x7802F749);

// Step 3: Find LoadLibraryA
typedef HMODULE (WINAPI *pLoadLibraryA)(LPCSTR);
pLoadLibraryA myLoadLibraryA = (pLoadLibraryA)myGetProcAddress(hKernel32, "LoadLibraryA");

// Step 4: Now you can load any DLL and resolve any function
HMODULE hWs2 = myLoadLibraryA("ws2_32.dll");
// ... resolve connect, send, recv, etc.
```

The EXE's import table is clean - it doesn't import anything suspicious. All the interesting functions are resolved at runtime through pointer variables.

## API Monitoring

Beyond hooking, there are other ways APIs are monitored:

### API Monitor (Tool)

Hooks selected APIs and logs every call with arguments and return values. Useful for understanding what a program does:

```
CreateFileW("C:\Users\user\malware.dat", GENERIC_WRITE, ...)  → Handle 0x1C4
WriteFile(0x1C4, buffer, 4096, ...)  → TRUE
CloseHandle(0x1C4)  → TRUE
```

### Debug Registers (Hardware Breakpoints)

The CPU has 4 debug registers (DR0-DR3) that can set hardware breakpoints on specific addresses:

```
DR0 = address of NtAllocateVirtualMemory  → break when executed
DR1 = address of NtProtectVirtualMemory   → break when executed
DR7 = enable DR0 and DR1 as execution breakpoints
```

Hardware breakpoints don't modify code (unlike software breakpoints that insert `int 3`), so they're invisible to integrity checks. Some advanced EDRs use hardware breakpoints for monitoring.

**Attackers also use hardware breakpoints** for AMSI/ETW bypass - set a breakpoint on `AmsiScanBuffer`, and in the exception handler, modify the return value to "clean" and continue execution. No memory patching needed.

---

## Key Takeaways

1. APIs flow through layers: Win32 (kernel32) → NT (ntdll) → syscall → kernel
2. ntdll syscall stubs are the last user-mode code before kernel transition - that's where EDR hooks
3. Syscall numbers (SSNs) change per Windows version - offensive tools resolve them dynamically
4. The calling convention difference matters: regular calls use RCX for arg1, syscalls use R10
5. API hashing hides suspicious function names from static analysis
6. Dynamic resolution at runtime keeps the import table clean
7. The SSDT maps syscall numbers to kernel functions - it's protected by PatchGuard on modern Windows

---

[← Previous: 04 - DLLs & The Loader](04-dlls-and-loading.md) | [Next: 06 - EDR Architecture →](06-edr-architecture.md)
