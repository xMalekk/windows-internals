# Windows Internals & EDR Evasion

A structured, progressive set of notes covering Windows internals, endpoint detection and response (EDR) mechanisms, and offensive evasion techniques. Written as a learning path from foundational knowledge to advanced tradecraft, with the goal of building toward exploit development.

These notes assume basic familiarity with C programming and x86-64 assembly. Each chapter builds on the previous one.

> **Read it as a course site:** [**xmalekk.github.io/windows-internals**](https://xmalekk.github.io/windows-internals/) - a guided, cross-linked field manual with a proper reading flow. The Markdown in this repo is the source.

---

## Table of Contents

### Start Here

| # | Topic | Description |
|---|-------|-------------|
| 00 | [Introduction: The Descent](00-introduction.md) | Why this is a descent, how to read it, prerequisites, lab setup, rules of engagement |

### Foundation - Understanding Windows

| # | Topic | Description |
|---|-------|-------------|
| 01 | [Windows Architecture](01-windows-architecture.md) | Ring model, user vs kernel mode, subsystems, NT architecture |
| 02 | [Processes, Threads & Memory](02-processes-threads-memory.md) | Virtual memory, process internals, PEB/TEB, handles, tokens |
| 03 | [The PE Format](03-pe-format.md) | Portable Executable structure, sections, imports, exports, relocations |
| 04 | [DLLs & The Loader](04-dlls-and-loading.md) | How DLLs work, search order, IAT, PEB_LDR_DATA, DLL hijacking |
| 05 | [Windows APIs & The Syscall Path](05-windows-apis-and-syscalls.md) | Win32 → ntdll → syscall → kernel, calling conventions, the SSDT |

### Defensive Landscape - How EDRs Work

| # | Topic | Description |
|---|-------|-------------|
| 06 | [EDR Architecture](06-edr-architecture.md) | Components, user-mode agent, kernel driver, cloud analytics |
| 07 | [User-Mode Hooking](07-user-mode-hooks.md) | Inline hooks, trampoline hooks, IAT hooks, how EDRs instrument ntdll |
| 08 | [Kernel-Mode Defenses](08-kernel-defenses.md) | Kernel callbacks, minifilters, object callbacks, Kernel Patch Protection |
| 09 | [ETW - Event Tracing for Windows](09-etw.md) | Providers, consumers, sessions, Threat Intelligence provider, .NET/AMSI events |
| 10 | [AMSI & Script-Level Defenses](10-amsi.md) | How AMSI works, scan flow, PowerShell integration, CLM |

### Offensive Tradecraft - Evasion Techniques

| # | Topic | Description |
|---|-------|-------------|
| 11 | [Shellcode & Loaders](11-shellcode-and-loaders.md) | Shellcode fundamentals, PIC, staged vs stageless, encryption, environmental keying |
| 12 | [Process Injection](12-process-injection.md) | Classic injection, APC, thread hijacking, section mapping, early bird, process hollowing |
| 13 | [Module Stomping & DLL Hollowing](13-module-stomping.md) | Overwriting legitimate DLL code, phantom DLL hollowing, TxF transacted hollowing |
| 14 | [Direct & Indirect Syscalls](14-syscalls.md) | SysWhispers, Hell's Gate, Halo's Gate, indirect syscalls, SSN resolution |
| 15 | [Unhooking Techniques](15-unhooking.md) | Full/partial unhooking, from disk/KnownDlls/suspended process, Perun's Fart |
| 16 | [Call Stack Spoofing](16-call-stack-spoofing.md) | Return address spoofing, synthetic frames, thread pool abuse, stack desync |
| 17 | [Sleep Obfuscation](17-sleep-obfuscation.md) | Ekko, Foliage, Gargoyle, timer-based encryption, ROP chains |
| 18 | [AMSI & ETW Bypasses](18-amsi-etw-bypass.md) | Memory patching, unhooking AMSI, blinding ETW, hardware breakpoint bypasses |
| 19 | [C2 Frameworks & Infrastructure](19-c2-frameworks.md) | Cobalt Strike, Sliver, Mythic, Havoc, malleable profiles, redirectors, domain fronting |

### Delivery & Post-Exploitation

| # | Topic | Description |
|---|-------|-------------|
| 20 | [Initial Access & Delivery](20-initial-access.md) | Phishing, HTML smuggling, DLL sideloading, ISO/LNK, MotW bypass |
| 21 | [Post-Exploitation Tradecraft](21-post-exploitation.md) | LOLBins, PPID spoofing, token manipulation, credential dumping, lateral movement |

### Next Steps - Exploit Development Foundations

| # | Topic | Description |
|---|-------|-------------|
| 22 | [Exploit Development Foundations](22-exploit-dev-foundations.md) | Stack overflows, SEH, DEP, ASLR, ROP, heap exploitation, kernel exploits |

### Reference

| File | Description |
|------|-------------|
| [Glossary](glossary.md) | A working vocabulary for the whole course |
| [Resources](resources.md) | Books, courses, tools, blogs, practice labs |

---

## How to Use These Notes

1. **Read sequentially** - each chapter assumes knowledge from the previous ones
2. **Try the code** - snippets are meant to be compiled and tested (in a lab, not production)
3. **Build a lab** - use Windows VMs with a debugger (x64dbg, WinDbg) and an EDR trial
4. **Read source code** - tools listed in Resources have open-source implementations of every technique

## Lab Setup

Recommended environment for practicing:

- Windows 10/11 VM (disable Defender for initial learning, then re-enable to test evasion)
- Visual Studio 2022 with C/C++ workload
- x64dbg or WinDbg for debugging
- Process Hacker / System Informer for process inspection
- PE-bear or CFF Explorer for PE analysis
- API Monitor for tracing API calls
- A trial EDR (Elastic EDR is free and open source)

---

## Disclaimer

These notes are for **authorized security testing, CTF competitions, and educational purposes only**. Always obtain proper authorization before testing on systems you don't own.
