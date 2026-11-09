# 01 — Windows Architecture

## The Ring Model

Modern x86-64 CPUs have four privilege levels (rings), but Windows only uses two:

```
┌────────────────────────────────────┐
│         Ring 3 — User Mode         │
│  Applications, DLLs, services      │
│  Can't access hardware directly    │
│  Can't read/write kernel memory    │
│  Each process has its own space    │
├────────────────────────────────────┤
│         Ring 0 — Kernel Mode       │
│  Windows kernel (ntoskrnl.exe)     │
│  Drivers (including EDR drivers)   │
│  Full access to everything         │
│  Shared address space              │
└────────────────────────────────────┘
```

Ring 1 and Ring 2 exist in hardware but Windows doesn't use them. Some hypervisors (Hyper-V) use Ring -1 (VMX root mode) which sits below Ring 0.

### Why This Matters

Every security boundary in Windows is this user/kernel split. When your program wants to do anything privileged — open a file, allocate memory, start a process — it must ask the kernel through a **system call (syscall)**. This transition is the chokepoint where all detection happens.

A user-mode process cannot:
- Read or write another process's memory directly (must ask the kernel via `NtReadVirtualMemory`)
- Access hardware (disk, network, keyboard) without kernel APIs
- Modify kernel memory or driver code
- Bypass kernel-level security checks

## The NT Architecture

Windows NT is built in layers:

```
┌─────────────────────────────────────────────────────────┐
│                    Applications                          │
│            (notepad.exe, chrome.exe, etc.)               │
├─────────────────────────────────────────────────────────┤
│                  Subsystem DLLs                          │
│     kernel32.dll, user32.dll, advapi32.dll, etc.        │
├─────────────────────────────────────────────────────────┤
│                     ntdll.dll                            │
│          (syscall stubs — last stop before kernel)       │
╠═════════════════════════════════════════════════════════╣  ← User/Kernel boundary
│               System Service Dispatcher                  │
│        (KiSystemCall64 — handles the syscall)           │
├─────────────────────────────────────────────────────────┤
│                  Executive Services                      │
│     I/O Manager, Memory Manager, Object Manager,        │
│     Process Manager, Security Reference Monitor         │
├─────────────────────────────────────────────────────────┤
│                     Kernel                               │
│    Thread scheduling, interrupt handling, sync           │
├─────────────────────────────────────────────────────────┤
│              Hardware Abstraction Layer (HAL)            │
│         Abstracts hardware differences                   │
├─────────────────────────────────────────────────────────┤
│                      Hardware                            │
└─────────────────────────────────────────────────────────┘
```

### Key Components

**ntdll.dll** — The most important DLL for offensive security. It's the lowest user-mode layer, containing the syscall stub for every kernel function. When you call `CreateFile()` in kernel32.dll, it eventually calls `NtCreateFile()` in ntdll.dll, which executes the `syscall` instruction to enter the kernel. EDRs hook functions here because it's the last place they can intercept calls before they reach the kernel.

**Executive Services** — The kernel's managers:
- **I/O Manager** — handles all I/O requests (file, network, device)
- **Memory Manager** — virtual memory, paging, working sets
- **Object Manager** — manages kernel objects (processes, threads, files, mutexes)
- **Process Manager** — process/thread creation and termination
- **Security Reference Monitor** — access checks, tokens, ACLs

**HAL (Hardware Abstraction Layer)** — Abstracts hardware differences so the kernel doesn't need to know the specific hardware. Mostly relevant for driver development.

## The Win32 Subsystem

Windows has a subsystem concept — different "personalities" that can run on top of the NT kernel. The Win32 subsystem is what runs normal Windows applications. WSL (Windows Subsystem for Linux) is another subsystem.

The Win32 subsystem consists of:
- **csrss.exe** (Client/Server Runtime Subsystem) — manages console windows, process/thread creation
- **win32k.sys** — kernel-mode component for GUI and window management
- **Subsystem DLLs** — kernel32.dll, user32.dll, gdi32.dll that provide the Win32 API

## Session and Window Station Architecture

```
Session 0 — Services (isolated, no UI)
  ├── Service1.exe
  ├── Service2.exe
  └── svchost.exe (hosts multiple services)

Session 1 — First logged-in user
  ├── Window Station: WinSta0
  │   ├── Desktop: Default (user's desktop)
  │   └── Desktop: Winlogon (lock screen)
  ├── explorer.exe
  ├── chrome.exe
  └── notepad.exe

Session 2 — Second logged-in user (RDP)
  └── ...
```

Session 0 isolation (introduced in Vista) prevents services from interacting with the user's desktop. This matters for exploitation because a service running in Session 0 can't display windows or interact with the logged-in user's desktop directly.

## Virtual Address Space Layout

Every process gets its own virtual address space. On 64-bit Windows:

```
User-mode (per process):
0x00000000'00000000 — 0x00007FFF'FFFFFFFF (128 TB)
  ├── 0x00000000'00010000 — Program image (EXE)
  ├── 0x00007FF0'00000000 — System DLLs (ntdll, kernel32, etc.)
  ├── Stack, Heap, loaded DLLs scattered throughout
  └── 0x00007FFE'0000      — SharedUserData (KUSER_SHARED_DATA)

Kernel-mode (shared across all processes):
0xFFFF8000'00000000 — 0xFFFFFFFF'FFFFFFFF (128 TB)
  ├── Kernel image (ntoskrnl.exe)
  ├── Kernel drivers
  ├── Kernel stacks
  ├── Paged/NonPaged pool
  └── HAL
```

User-mode code cannot access anything in the kernel half. The CPU enforces this — any attempt to read/write kernel addresses from Ring 3 causes an access violation.

**KUSER_SHARED_DATA** — A special page mapped read-only into every process at `0x7FFE0000`. Contains system time, processor info, Windows version. Useful for shellcode that needs system info without making API calls.

## ASLR — Address Space Layout Randomization

Each time a process starts, its EXE, DLLs, stack, and heap are loaded at randomized addresses:

```
First run:
  ntdll.dll at 0x7FFB10000000
  kernel32  at 0x7FFB0E000000

Second run:
  ntdll.dll at 0x7FFA85000000   ← different
  kernel32  at 0x7FFA83000000   ← different
```

ASLR makes exploitation harder because you can't predict addresses. Bypassing ASLR is a core challenge in exploit development (covered in Chapter 22).

**System DLLs share ASLR bases across processes** — within a single boot, ntdll.dll loads at the same address in every process. The address changes on reboot. This is relevant for injection: if you know ntdll's base in your process, you know it in the target process too.

## Important System Processes

| Process | Role | Notes |
|---------|------|-------|
| System (PID 4) | Kernel threads | Hosts kernel-mode threads |
| smss.exe | Session Manager | First user-mode process, creates sessions |
| csrss.exe | Client/Server Runtime | One per session, manages console |
| wininit.exe | Windows Init | Starts services.exe, lsass.exe |
| services.exe | Service Control Manager | Manages Windows services |
| lsass.exe | Local Security Authority | Authentication, credential storage — primary target for credential dumping |
| svchost.exe | Service Host | Hosts multiple services in one process — common injection target (many instances running) |
| explorer.exe | Windows Shell | User's desktop — common injection target |
| winlogon.exe | Logon Manager | Handles Ctrl+Alt+Del, logon |

### Protected Processes

Windows has a Protected Process Light (PPL) mechanism that prevents even admin-level processes from opening handles to certain processes:

```
PPL-protected processes:
  - lsass.exe (when RunAsPPL is enabled)
  - csrss.exe
  - smss.exe
  - Antimalware services (EDR)

Even with SYSTEM privileges, you can't:
  - OpenProcess() with PROCESS_VM_READ
  - Dump their memory
  - Inject code into them
```

PPL is enforced by the kernel. Bypassing it requires a kernel-mode exploit or a vulnerable signed driver (known as Bring Your Own Vulnerable Driver — BYOVD).

---

## Key Takeaways

1. Windows has two privilege levels: user mode (Ring 3) and kernel mode (Ring 0)
2. Every privileged operation requires a syscall to cross the boundary
3. ntdll.dll is the gateway — it contains syscall stubs that EDRs hook
4. Each process has its own isolated virtual address space
5. ASLR randomizes addresses on each boot (but system DLLs share bases within a boot)
6. Protected processes (PPL) add kernel-enforced protection beyond normal access controls
7. Understanding this architecture is prerequisite to understanding how EDRs work and how to evade them

---

[Next: 02 — Processes, Threads & Memory →](02-processes-threads-memory.md)
