# 02 — Processes, Threads & Memory

## What Is a Process?

A process is a container. It doesn't execute code — it provides the environment for threads to run in. A process owns:

- A **virtual address space** (its own private memory map)
- An **executable image** (the EXE loaded into memory)
- A **handle table** (open files, registry keys, mutexes, other processes)
- A **security token** (identity — who the process runs as)
- At least one **thread** (the thing that actually executes code)

```
Process (notepad.exe):
┌──────────────────────────────────┐
│ Virtual Address Space            │
│   ├── notepad.exe image          │
│   ├── ntdll.dll                  │
│   ├── kernel32.dll               │
│   ├── Heap                       │
│   └── Stack (per thread)         │
├──────────────────────────────────┤
│ Handle Table                     │
│   ├── Handle 0x04 → File         │
│   ├── Handle 0x08 → RegKey       │
│   └── Handle 0x0C → Mutex        │
├──────────────────────────────────┤
│ Token: DESKTOP\User              │
├──────────────────────────────────┤
│ Threads:                         │
│   ├── Thread 1 (main)            │
│   └── Thread 2 (background)     │
└──────────────────────────────────┘
```

## Kernel Representation — EPROCESS

In kernel memory, each process is represented by an `EPROCESS` structure. This contains everything the kernel needs to manage the process:

```
EPROCESS:
  ├── Pcb (KPROCESS)           — scheduling info, page directory
  ├── UniqueProcessId          — PID
  ├── ActiveProcessLinks       — doubly-linked list connecting all processes
  ├── Token                    — security token (who you are)
  ├── ImageFileName            — process name
  ├── Peb                      — pointer to Process Environment Block
  ├── ObjectTable              — handle table
  ├── VadRoot                  — Virtual Address Descriptor tree (memory map)
  └── ...
```

Some rootkits hide processes by unlinking them from `ActiveProcessLinks`. The process still runs (the scheduler uses a different list) but tools that walk the process list (Task Manager, `ps`) won't see it. This is called **DKOM (Direct Kernel Object Manipulation)**.

## The PEB — Process Environment Block

The PEB lives in user-mode memory (readable by the process itself). It contains critical info that both the OS and the application use:

```c
// Simplified PEB structure
typedef struct _PEB {
    BYTE                          InheritedAddressSpace;
    BYTE                          ReadImageFileExecOptions;
    BYTE                          BeingDebugged;        // ← anti-debug check
    PVOID                         ImageBaseAddress;     // ← base of the EXE
    PPEB_LDR_DATA                 Ldr;                  // ← loaded DLL list
    PRTL_USER_PROCESS_PARAMETERS  ProcessParameters;    // ← command line, env vars
    // ...
} PEB;
```

### Accessing the PEB

The PEB is accessible from user mode via the **TEB (Thread Environment Block)**, which is pointed to by the GS segment register on x64:

```asm
; x64
mov rax, gs:[0x60]    ; gs:[0x60] = pointer to PEB
; Now rax points to the PEB

; Get PEB->Ldr (loaded modules list)
mov rax, [rax + 0x18] ; PEB->Ldr
```

### Why Attackers Care About the PEB

1. **Finding DLL base addresses** — the PEB's `Ldr` field contains a linked list of all loaded DLLs. Shellcode uses this to find `kernel32.dll` and `ntdll.dll` without calling any API:

```asm
; Walk PEB->Ldr->InLoadOrderModuleList to find kernel32.dll
mov rax, gs:[0x60]            ; PEB
mov rax, [rax + 0x18]        ; PEB->Ldr
mov rax, [rax + 0x10]        ; Ldr->InLoadOrderModuleList.Flink
; First entry = EXE itself
mov rax, [rax]               ; Second entry = ntdll.dll
mov rax, [rax]               ; Third entry = kernel32.dll
mov rax, [rax + 0x30]        ; DllBase = kernel32 base address
```

2. **Anti-debug detection** — `PEB->BeingDebugged` is set to 1 when a debugger is attached. Malware checks this to avoid analysis.

3. **Process parameters** — command line, environment variables, current directory are all in the PEB. Useful for environment-aware payloads.

## PEB_LDR_DATA — The Loaded Module List

This structure contains three doubly-linked lists of loaded modules (DLLs):

```c
typedef struct _PEB_LDR_DATA {
    ULONG       Length;
    BOOLEAN     Initialized;
    LIST_ENTRY  InLoadOrderModuleList;       // order loaded
    LIST_ENTRY  InMemoryOrderModuleList;     // memory address order
    LIST_ENTRY  InInitializationOrderModuleList; // init order
} PEB_LDR_DATA;
```

Each entry is an `LDR_DATA_TABLE_ENTRY`:

```c
typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY  InLoadOrderLinks;
    LIST_ENTRY  InMemoryOrderLinks;
    LIST_ENTRY  InInitializationOrderLinks;
    PVOID       DllBase;           // ← base address in memory
    PVOID       EntryPoint;        // ← DllMain address
    ULONG       SizeOfImage;
    UNICODE_STRING FullDllName;    // ← "C:\Windows\System32\kernel32.dll"
    UNICODE_STRING BaseDllName;    // ← "kernel32.dll"
    // ...
} LDR_DATA_TABLE_ENTRY;
```

Shellcode walks this list to find specific DLLs by name, then uses `GetProcAddress` or manual export parsing to find function addresses.

## Threads

A thread is the unit of execution. It has:

- Its own **stack** (for local variables, return addresses)
- Its own **register state** (instruction pointer, stack pointer, etc.)
- Its own **TEB** (Thread Environment Block)
- A **priority** (determines scheduling order)

The kernel representation is `ETHREAD`, containing a `KTHREAD` substructure with scheduling info.

### The TEB — Thread Environment Block

Each thread has a TEB in user-mode memory. It contains:

```c
typedef struct _TEB {
    NT_TIB   NtTib;           // includes stack base/limit, exception list
    PVOID    ProcessEnvironmentBlock;  // ← pointer to PEB (offset 0x60 on x64)
    ULONG    LastErrorValue;
    // ... thread-local storage, etc.
} TEB;
```

Access on x64: `gs:[0x00]` points to the TEB itself. `gs:[0x60]` points to the PEB.

### Thread Context

A thread's context is its complete register state at a given moment:

```c
typedef struct _CONTEXT {
    DWORD64 Rax, Rbx, Rcx, Rdx;
    DWORD64 Rsp, Rbp, Rsi, Rdi;
    DWORD64 R8, R9, R10, R11, R12, R13, R14, R15;
    DWORD64 Rip;              // ← instruction pointer (where the thread is executing)
    // Segment registers, flags, debug registers, FPU/SSE state...
} CONTEXT;
```

Thread hijacking works by suspending a thread, modifying `Rip` to point to shellcode, and resuming.

## Handles

A handle is an index into a process's handle table. It's how user-mode code references kernel objects:

```
Process A's Handle Table:
  Handle 0x04  →  File Object (C:\Users\user\document.txt)
  Handle 0x08  →  Process Object (notepad.exe, PID 1234)
  Handle 0x0C  →  Thread Object (thread in notepad.exe)
  Handle 0x10  →  Registry Key (HKLM\SOFTWARE\...)
```

When you call `OpenProcess(PROCESS_ALL_ACCESS, FALSE, 1234)`, the kernel:
1. Checks if you have permission (token vs target's security descriptor)
2. Creates a Process Object reference in your handle table
3. Returns the handle value (e.g., `0x08`)

You then use that handle for subsequent operations (`ReadProcessMemory(handle, ...)`)

### Handle Access Rights

When opening a process handle, you specify what you want to do with it:

| Access Right | Value | Allows |
|-------------|-------|--------|
| PROCESS_VM_READ | 0x0010 | ReadProcessMemory |
| PROCESS_VM_WRITE | 0x0020 | WriteProcessMemory |
| PROCESS_VM_OPERATION | 0x0008 | VirtualAllocEx, VirtualProtectEx |
| PROCESS_CREATE_THREAD | 0x0002 | CreateRemoteThread |
| PROCESS_QUERY_INFORMATION | 0x0400 | OpenProcessToken |
| PROCESS_ALL_ACCESS | 0x1FFFFF | Everything |

EDRs monitor `OpenProcess` calls with suspicious access rights — `PROCESS_ALL_ACCESS` or `PROCESS_VM_WRITE | PROCESS_CREATE_THREAD` on sensitive processes (lsass.exe) triggers immediate alerting.

## Security Tokens

Every process has a security token that defines its identity and privileges:

```
Token for process running as DOMAIN\admin:
  ├── User SID: S-1-5-21-...-1001 (DOMAIN\admin)
  ├── Group SIDs:
  │     S-1-5-32-544 (BUILTIN\Administrators)
  │     S-1-5-21-...-512 (Domain Admins)
  │     S-1-5-18 (SYSTEM — if elevated)
  ├── Privileges:
  │     SeDebugPrivilege (enabled)     ← can open any process
  │     SeImpersonatePrivilege         ← can impersonate tokens
  │     SeBackupPrivilege              ← can read any file
  │     SeAssignPrimaryTokenPrivilege  ← can replace process token
  └── Integrity Level: High
```

### Privilege Escalation via Tokens

If you have `SeImpersonatePrivilege` (common for service accounts, IIS, SQL Server), you can steal another user's token and run commands as them. Tools like **PrintSpoofer**, **JuicyPotato**, and **GodPotato** exploit this.

### Integrity Levels

Windows has integrity levels that add another access control layer:

```
System    — kernel, core services
High      — elevated admin processes
Medium    — standard user processes (default)
Low       — sandboxed processes (browser tabs, etc.)
Untrusted — most restricted
```

A lower integrity process can't write to objects owned by higher integrity, even if it's the same user. UAC works by giving non-elevated processes Medium integrity and elevated ones High integrity.

## Virtual Memory

Each process has a 128 TB virtual address space (on 64-bit). Virtual addresses are mapped to physical memory through **page tables** managed by the kernel.

### Memory Pages

Memory is managed in pages (4 KB each on x86-64, or 2 MB large pages). Each page has protection flags:

| Protection | Constant | Meaning |
|-----------|----------|---------|
| PAGE_READONLY | 0x02 | Read only |
| PAGE_READWRITE | 0x04 | Read + Write |
| PAGE_EXECUTE | 0x10 | Execute only |
| PAGE_EXECUTE_READ | 0x20 | Execute + Read |
| PAGE_EXECUTE_READWRITE | 0x40 | Read + Write + Execute (RWX) — huge red flag |
| PAGE_NOACCESS | 0x01 | No access at all |

**RWX memory (0x40)** is the biggest red flag for EDRs. Legitimate programs almost never need memory that is simultaneously writable and executable. Shellcode loaders that allocate RWX memory are immediately suspicious.

### VADs — Virtual Address Descriptors

The kernel tracks a process's virtual memory layout using a balanced tree of VADs:

```
VAD Tree for process:
  ├── 0x7FF6F0000000 - 0x7FF6F0050000  Image (notepad.exe)
  ├── 0x7FFB10000000 - 0x7FFB101F0000  Image (ntdll.dll)
  ├── 0x000001C00000 - 0x000001C10000  Private (heap)
  ├── 0x000000B00000 - 0x000000B80000  Private (stack)
  └── 0x00001A000000 - 0x00001A010000  Private (RWX) ← suspicious!
```

Each VAD records:
- Address range
- Protection flags
- Type: Image (backed by file on disk), Private (not backed by file), Mapped (shared section)
- For Image type: the file path on disk

EDR uses this to detect:
- RWX allocations
- Private executable memory (shellcode — not backed by any DLL)
- Memory regions not associated with any known module (unbacked memory)

### Committed vs Reserved Memory

```c
// Reserve 1 MB of address space (no physical memory allocated)
VirtualAlloc(NULL, 0x100000, MEM_RESERVE, PAGE_NOACCESS);

// Commit a page within the reservation (physical memory allocated)
VirtualAlloc(addr, 0x1000, MEM_COMMIT, PAGE_READWRITE);

// Both at once
VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
```

Reserved memory takes address space but no physical memory. Committed memory is backed by physical RAM or the pagefile.

## Heap

The heap is where dynamic memory allocation happens (`malloc`, `new`, `HeapAlloc`). Each process has at least one heap (the default process heap), and can create additional heaps.

```c
// Get the default process heap
HANDLE hHeap = GetProcessHeap();

// Allocate from it
void *ptr = HeapAlloc(hHeap, 0, 256);

// Or create a private heap
HANDLE hPrivate = HeapCreate(0, 0x10000, 0);
void *ptr2 = HeapAlloc(hPrivate, 0, 256);
```

Heap exploitation is a core topic in exploit development — use-after-free, heap overflow, and heap spray techniques all target the heap allocator's internal data structures.

## The Stack

Each thread has its own stack, growing downward in memory:

```
High addresses
┌───────────────────┐
│ Function A locals │ ← called first
│ Return address    │
├───────────────────┤
│ Function B locals │ ← called by A
│ Return address    │
├───────────────────┤
│ Function C locals │ ← called by B
│ Return address    │ ← RSP points here
├───────────────────┤
│                   │
│   (free space)    │
│                   │
└───────────────────┘
Low addresses
```

### Stack Frame Layout (x64)

```
High addresses
┌──────────────────────┐
│ Parameter 5+         │ (extra args beyond 4, if any)
│ Shadow space (32 B)  │ (reserved for first 4 register args)
│ Return address       │ ← pushed by CALL instruction
│ Saved RBP (optional) │ ← if frame pointer is used
│ Local variables      │
│ Saved registers      │
└──────────────────────┘ ← RSP
Low addresses
```

The **return address** on the stack is what gets overwritten in a stack buffer overflow. It's also what EDR examines when doing call stack analysis (walking the stack to check each return address).

### Stack Canaries (GS Cookies)

The compiler inserts a random "canary" value between local variables and the return address:

```
┌──────────────────────┐
│ Return address       │
│ GS Cookie (canary)   │ ← random value, checked before return
│ Local buffer[256]    │ ← overflow this
└──────────────────────┘
```

Before the function returns, it checks if the canary was overwritten. If so, the program crashes instead of executing the corrupted return address. This is a mitigation against stack buffer overflows (covered in exploit dev, Chapter 22).

---

## Key Takeaways

1. A process is a container (address space, handles, token); threads do the actual execution
2. The PEB is accessible from user mode and contains critical info (loaded modules, debug flag)
3. Shellcode walks the PEB's module list to find DLL base addresses without calling APIs
4. Handles are how user-mode code references kernel objects — access rights determine what you can do
5. Security tokens define identity and privileges — `SeImpersonatePrivilege` is a common privesc vector
6. Virtual memory uses page-level protection — RWX pages are the biggest red flag
7. VADs let EDR see the full memory map and detect unbacked executable memory
8. The stack stores return addresses — the foundation of stack-based exploitation and call stack analysis

---

[← Previous: 01 — Windows Architecture](01-windows-architecture.md) | [Next: 03 — The PE Format →](03-pe-format.md)
