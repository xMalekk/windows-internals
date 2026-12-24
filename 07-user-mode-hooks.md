# 07 - User-Mode Hooking

User-mode hooking is the primary mechanism EDRs use to monitor API calls. Understanding how hooks work is essential for understanding how to bypass them.

## Types of Hooks

### Inline Hooks (Detour Hooks)

The most common type used by EDRs. The first few bytes of a function are overwritten with a `JMP` to the EDR's handler.

**Before hooking (clean function):**
```asm
NtAllocateVirtualMemory:
  4C 8B D1           mov r10, rcx         ; save 1st arg
  B8 18 00 00 00     mov eax, 0x18        ; syscall number
  F6 04 25 08 03 FE  test byte ptr [...], 1
  7F 75 03           jne  +3
  0F 05              syscall
  C3                 ret
```

**After EDR hooks it:**
```asm
NtAllocateVirtualMemory:
  E9 XX XX XX XX     jmp  EDR_Handler     ; 5-byte relative jump
  00 00 00           (leftover garbage from overwritten bytes)
  7F 75 03           jne  +3
  0F 05              syscall
  C3                 ret
```

The first instruction is replaced with a `JMP` (opcode `0xE9`, followed by a 4-byte relative offset). This redirects execution to the EDR's code.

### How the EDR Handler Works

```
1. Program calls NtAllocateVirtualMemory
2. JMP redirects to EDR_Handler
3. EDR_Handler:
   a. Log the call (caller, arguments, call stack)
   b. Check for suspicious patterns:
      - Is the caller from unbacked memory?
      - Is it requesting RWX protection?
      - Is it allocating in another process?
   c. Decision:
      - If suspicious → block (return error) or alert
      - If benign → continue
4. Execute the ORIGINAL instructions (saved before hooking)
5. JMP back to NtAllocateVirtualMemory + 5 (after the hook)
6. Syscall executes normally
7. Return to caller
```

### The Trampoline

The original bytes that were overwritten need to be preserved so the real function can still execute. This is called the **trampoline**:

```
Original bytes (saved by EDR):
  4C 8B D1           mov r10, rcx
  B8 18 00 00 00     mov eax, 0x18

Trampoline:
  4C 8B D1           mov r10, rcx       ; execute original instructions
  B8 18 00 00 00     mov eax, 0x18
  E9 XX XX XX XX     jmp NtAllocateVirtualMemory + 8  ; jump back past the hook

EDR Handler flow:
  Log and analyze → Call trampoline → Returns to original function after hook
```

### Detecting Inline Hooks

You can detect hooks by checking if functions start with a `JMP` instruction:

```c
BYTE *funcAddr = (BYTE*)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtAllocateVirtualMemory");

// Check for JMP (0xE9) or MOV RAX + JMP RAX pattern
if (funcAddr[0] == 0xE9) {
    printf("Function is hooked with relative JMP!\n");
    int32_t offset = *(int32_t*)(funcAddr + 1);
    printf("Hook target: 0x%p\n", funcAddr + 5 + offset);
}

// Some EDRs use: mov rax, <addr>; jmp rax (for far jumps)
if (funcAddr[0] == 0x48 && funcAddr[1] == 0xB8) {
    printf("Function is hooked with MOV RAX + JMP RAX!\n");
    uint64_t hookAddr = *(uint64_t*)(funcAddr + 2);
    printf("Hook target: 0x%llX\n", hookAddr);
}

// Clean function starts with: mov r10, rcx (4C 8B D1)
if (funcAddr[0] == 0x4C && funcAddr[1] == 0x8B && funcAddr[2] == 0xD1) {
    printf("Function appears clean (starts with mov r10, rcx)\n");
}
```

### Hook Variations

**Relative JMP (5 bytes):**
```asm
E9 XX XX XX XX    ; jmp rel32 - can reach ±2GB from hook location
```

**Absolute JMP via register (12 bytes):**
```asm
48 B8 XX XX XX XX XX XX XX XX    ; mov rax, imm64
FF E0                             ; jmp rax
```
Used when the EDR's handler is more than 2GB away in memory.

**Push + RET (14 bytes):**
```asm
68 XX XX XX XX                    ; push low 32 bits
C7 44 24 04 XX XX XX XX          ; mov [rsp+4], high 32 bits
C3                                ; ret (pops address and jumps)
```

**INT 3 breakpoint (1 byte):**
```asm
CC    ; int 3 - triggers exception, EDR catches it in the exception handler
```
Stealthier because it only overwrites one byte, but slower due to exception handling overhead.

## IAT Hooking

Instead of patching the function itself, the Import Address Table entry is modified:

```
Normal IAT:
  [CreateFileA] → 0x7FFB0E012345  (real address in kernel32)

Hooked IAT:
  [CreateFileA] → 0x7FFA99001000  (EDR handler address)
```

**Advantages:** Doesn't modify code - the function itself is untouched.

**Disadvantages:** Only catches calls made through the IAT. Direct calls to the function address bypass the hook:

```c
// Through IAT (hooked):
CreateFileA("test.txt", ...);  // Goes through IAT → EDR catches it

// Direct call (bypasses IAT hook):
typedef HANDLE (WINAPI *pCreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
pCreateFileA myCreateFile = (pCreateFileA)GetProcAddress(GetModuleHandle("kernel32.dll"), "CreateFileA");
myCreateFile("test.txt", ...);  // Direct call → skips IAT
```

IAT hooking is less common in modern EDRs because inline hooking catches everything.

## EAT Hooking

The Export Address Table can be hooked to redirect `GetProcAddress` results:

```
Normal EAT:
  kernel32!CreateFileA → RVA 0x12345 → actual function

Hooked EAT:
  kernel32!CreateFileA → RVA 0xABCDE → EDR handler
```

Now when anyone calls `GetProcAddress(kernel32, "CreateFileA")`, they get the EDR's address instead. Rare in practice.

## What EDRs Typically Hook

Not every function is hooked - that would destroy performance. Each EDR has a different hook list, but common targets:

### High-Priority (Almost Always Hooked)

```
NtAllocateVirtualMemory    - memory allocation
NtProtectVirtualMemory     - memory permission changes
NtWriteVirtualMemory       - writing to another process
NtCreateThreadEx           - thread creation
NtOpenProcess              - getting process handles
NtMapViewOfSection         - section mapping (injection)
NtCreateSection            - section creation
NtQueueApcThreadEx         - APC injection
```

### Medium-Priority (Often Hooked)

```
NtSetContextThread         - thread hijacking
NtSuspendThread            - thread manipulation
NtResumeThread             - thread manipulation
NtCreateFile               - file operations
NtReadVirtualMemory        - reading another process (credential dumping)
NtOpenThread               - thread handle access
LdrLoadDll                 - DLL loading
```

### Varies by EDR

```
NtCreateUserProcess        - process creation
NtSetInformationThread     - hiding threads from debugger
NtQuerySystemInformation   - process enumeration
NtDeviceIoControlFile      - device I/O (driver communication)
RtlCreateUserThread        - alternative thread creation
NtCreateProcessEx          - alternative process creation
```

## Identifying Which Functions Are Hooked

Enumerate all Nt functions in ntdll and check each one:

```c
#include <windows.h>
#include <stdio.h>

void EnumerateHooks() {
    HMODULE ntdll = GetModuleHandle("ntdll.dll");
    
    // Get ntdll's export table
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ntdll;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)ntdll + dos->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)(
        (BYTE*)ntdll + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    
    DWORD *names = (DWORD*)((BYTE*)ntdll + exports->AddressOfNames);
    DWORD *functions = (DWORD*)((BYTE*)ntdll + exports->AddressOfFunctions);
    WORD *ordinals = (WORD*)((BYTE*)ntdll + exports->AddressOfNameOrdinals);
    
    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        char *name = (char*)((BYTE*)ntdll + names[i]);
        
        // Only check Nt* functions (Zw* are kernel-mode equivalents)
        if (name[0] == 'N' && name[1] == 't') {
            BYTE *func = (BYTE*)ntdll + functions[ordinals[i]];
            
            // Check if first bytes are a JMP (hooked)
            if (func[0] == 0xE9 || func[0] == 0xE8 ||
                (func[0] == 0x48 && func[1] == 0xB8) ||
                (func[0] == 0xFF && func[1] == 0x25)) {
                printf("[HOOKED] %s\n", name);
            }
            // Check if it starts with mov r10, rcx (clean syscall stub)
            else if (func[0] == 0x4C && func[1] == 0x8B && func[2] == 0xD1) {
                // Clean - not hooked
            }
        }
    }
}
```

## The Hooking Process

How the EDR installs hooks when a new process starts:

```
1. New process created
2. Kernel callback fires (PsSetCreateProcessNotifyRoutineEx)
3. EDR kernel driver queues an APC into the new process
4. APC executes early in process initialization
5. EDR DLL is loaded (via LdrLoadDll call in the APC)
6. EDR DLL's initialization code:
   a. Enumerates ntdll's export table
   b. For each target function:
      - Save original bytes (for the trampoline)
      - Allocate memory near the function (for the trampoline)
      - Overwrite first bytes with JMP to handler
   c. Register exception handlers (for breakpoint-based hooks)
   d. Set up communication channel to the agent process
7. Process continues normal initialization
8. All Nt function calls now go through EDR handlers
```

## Race Conditions

There's a window between process creation and hook installation where no hooks are active:

<div class="diagram"><div class="diagram-cap">The pre-hook window (exploited by Early Bird injection)</div><div class="flow"><div class="node">Process creation</div><span class="arr">&#8594;</span><div class="node">EDR DLL loaded</div><span class="arr">&#8594;</span><div class="node hl">Hooks installed</div><span class="arr">&#8594;</span><div class="node">Normal execution</div></div><p style="font-size:13px;color:var(--muted);margin-top:8px">No hooks are active between process creation and hook installation - the window Early Bird injection abuses.</p></div>

**Early Bird injection** exploits this by queuing an APC that runs before the EDR's APC:

```c
// Create process suspended
CreateProcess("svchost.exe", ..., CREATE_SUSPENDED, ...);

// Queue APC IMMEDIATELY (before EDR gets a chance)
QueueUserAPC(shellcode_addr, hThread, 0);

// Resume - APC runs before EDR hooks are installed
ResumeThread(hThread);
```

Modern EDRs mitigate this by hooking from the kernel driver before the first user-mode APC runs, but the timing window can still be exploited in some configurations.

---

## Key Takeaways

1. Inline hooks replace the first bytes of a function with a JMP to the EDR handler
2. The trampoline preserves the original bytes so the real function can still execute
3. Hooks can be detected by checking if functions start with JMP instructions instead of `mov r10, rcx`
4. IAT hooks only catch calls through the import table - direct calls bypass them
5. EDRs focus hooks on high-value functions: memory allocation, protection changes, thread creation, process access
6. There's a race condition between process creation and hook installation - Early Bird injection exploits this
7. Understanding what's hooked and what isn't guides which evasion techniques to use

---

[← Previous: 06 - EDR Architecture](06-edr-architecture.md) | [Next: 08 - Kernel-Mode Defenses →](08-kernel-defenses.md)
