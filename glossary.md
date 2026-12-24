# Glossary

A working vocabulary for the course. These are the terms the chapters assume you already hold in your head. Definitions are deliberately short; the chapters are where they earn their meaning.

## Core Windows

**Ring 0 / Ring 3** - The CPU privilege levels Windows uses. Ring 0 is kernel mode (full access to hardware and memory); Ring 3 is user mode, where applications run under restrictions. The whole descent of this course is from Ring 3 toward Ring 0.

**ntdll.dll** - The lowest user-mode library. It holds the thin stubs that issue `syscall` instructions to cross into the kernel. Almost every EDR's user-mode visibility is built on watching ntdll.

**Syscall / System Service Number (SSN)** - A syscall is the instruction that transfers control from user mode to the kernel. The SSN is the index into the kernel's System Service Descriptor Table (SSDT) that selects *which* kernel routine runs. SSNs vary between Windows builds.

**PEB (Process Environment Block)** - A user-mode structure describing the current process: loaded modules, heap, image base, and more. Readable without any API call, which makes it a favourite for both enumeration and evasion.

**TEB (Thread Environment Block)** - The per-thread counterpart to the PEB, reachable through the `GS` segment register. Holds the thread's stack bounds, last-error value, and a pointer back to the PEB.

**Handle** - An opaque reference to a kernel object (a process, thread, file, token, section). Access rights are baked into the handle at creation and checked by the kernel on every use.

**Token** - The kernel object that carries a process or thread's security identity: the user SID, group SIDs, and privileges. Manipulating tokens is the heart of privilege work in post-exploitation.

## Binaries and loading

**PE (Portable Executable)** - The file format of Windows `.exe`, `.dll`, and `.sys` files. Its headers describe sections, imports, exports, and relocations - the blueprint the loader follows.

**IAT (Import Address Table)** - The table the loader fills with the resolved addresses of functions a module imports. Overwriting IAT entries is one classic way to hook, and reading it is how tools map what a binary calls.

**Relocations** - Fix-ups the loader applies so a module can run at a base address other than its preferred one. Essential background for position-independent code.

**DLL search order** - The sequence Windows follows to locate a DLL by name. Misorderings and missing DLLs enable hijacking and sideloading.

**Position-Independent Code (PIC)** - Code that runs correctly regardless of where it is loaded in memory, resolving its own imports at runtime. The defining property of shellcode.

## Detection machinery

**EDR (Endpoint Detection and Response)** - A security product that collects behavioural telemetry from endpoints, correlates it, and flags or blocks malicious activity. Combines a user-mode agent, a kernel driver, and cloud analytics.

**User-mode hook** - A redirection placed at the start of a function (often in ntdll) so the EDR sees the call before the real code runs. Usually an inline `jmp` to EDR-controlled code.

**Kernel callback** - A notification the kernel delivers to registered drivers when security-relevant events occur (process/thread creation, image loads, handle operations). The backbone of modern EDR visibility and hard to evade from user mode.

**Minifilter** - A file-system filter driver. EDRs use minifilters to observe and control file operations.

**ETW (Event Tracing for Windows)** - A built-in high-performance tracing framework. The Microsoft-Windows-Threat-Intelligence provider in particular surfaces events that EDRs consume.

**AMSI (Antimalware Scan Interface)** - An interface that lets applications (PowerShell, WScript, .NET, Office macros) submit content to the registered antivirus for scanning just before execution - defeating simple obfuscation of scripts.

**PPL (Protected Process Light)** - A kernel-enforced protection level that restricts which processes can open a handle to a protected one, used to shield AV/EDR and LSASS.

## Offensive tradecraft

**Shellcode** - Self-contained position-independent machine code delivered and executed in a target process, typically to stage a larger payload or a C2 beacon.

**Loader** - The code responsible for getting a payload into memory and executing it: allocating, decrypting, and triggering the shellcode while minimising detectable artefacts.

**Process injection** - Running code in the address space of another process. Variants include classic `CreateRemoteThread`, APC queuing, thread hijacking, section mapping, early-bird, and process hollowing.

**Direct syscall** - Issuing the `syscall` instruction from your own code using a resolved SSN, bypassing any user-mode hook placed on ntdll's stub.

**Indirect syscall** - Like a direct syscall, but the `syscall` instruction is reached by jumping into ntdll's own gadget, so the return address points back inside ntdll and the call stack looks legitimate.

**Hell's Gate / Halo's Gate / Tartarus' Gate** - A family of techniques for resolving SSNs dynamically at runtime, including when neighbouring stubs are hooked.

**Unhooking** - Restoring the original, un-instrumented bytes of a hooked module (from disk, KnownDlls, or a fresh suspended process) to remove an EDR's user-mode hooks.

**Call-stack spoofing** - Forging or desynchronising a thread's call stack so that stack-walking detections see a benign chain of return addresses instead of the real one.

**Sleep obfuscation** - Encrypting a beacon's memory and masking its presence while it waits between check-ins (e.g. Ekko, Foliage, Gargoyle), defeating memory scanners that catch sleeping implants.

**Module stomping / DLL hollowing** - Overwriting the code of a legitimately loaded DLL with your payload so it executes from memory that is backed by a trusted file on disk.

**C2 (Command and Control)** - The infrastructure and protocol an operator uses to control compromised hosts. A *beacon* or *implant* is the agent on the host; *malleable profiles*, *redirectors*, and *domain fronting* shape and hide its traffic.

**LOLBin (Living-off-the-Land Binary)** - A signed, trusted binary already present on Windows that can be abused to execute code or move data, letting an operator avoid dropping their own tools.

**MotW (Mark of the Web)** - The `Zone.Identifier` tag Windows applies to files downloaded from the internet, triggering extra scrutiny. Bypassing MotW is a recurring theme in initial access.

## Exploit development

**DEP (Data Execution Prevention)** - Marks memory as non-executable so injected data cannot run as code, forcing attackers toward code-reuse techniques.

**ASLR (Address Space Layout Randomisation)** - Randomises module and stack/heap base addresses so attackers cannot rely on fixed locations; defeated with an information leak.

**ROP (Return-Oriented Programming)** - Chaining small existing code fragments ("gadgets") ending in `ret` to perform arbitrary computation without injecting new executable code - the standard answer to DEP.

**SEH (Structured Exception Handling)** - Windows' exception-dispatch mechanism; historically abused by overwriting handler pointers on the stack, now guarded by SafeSEH and SEHOP.
