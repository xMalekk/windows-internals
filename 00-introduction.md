# 00 - Introduction: The Descent

Every evasion technique worth knowing is really a statement about how Windows works. You cannot hide a thread from an EDR without first understanding what a thread *is*, where its start address lives, and who gets told when it is created. You cannot spoof a call stack without knowing how the stack is walked. Tradecraft that is memorised but not understood breaks the moment a defender changes one detail - and defenders change details constantly.

So this is not a cookbook. It is a descent. We start at the surface, where applications call friendly Win32 functions, and we work downward: through the loader, the PE format, and the syscall boundary; into the machinery EDRs use to watch that boundary; and finally into the techniques that live in the gap between what the operating system does and what a sensor can actually see. By the end you should be able to read a piece of offensive tooling and explain not just *what* it does, but *why it works* and *what would catch it*.

## Who this is for

This material assumes you can read C and are comfortable with x86-64 assembly at the level of "I know what `mov rax, rsp` does and roughly how a function call sets up a stack frame." You do not need prior malware-development experience. If you have done CTFs, written a buffer-overflow exploit, or passed an entry-level offensive certification, you are ready.

If assembly is new to you, work through a short primer first (see [Resources](resources.html)). You will not get far in syscalls or sleep obfuscation without it.

## How to read this

Read in order, at least once. The chapters are deliberately layered: Part III assumes Part II, which assumes Part I. Jumping straight to "process injection" without understanding handles, tokens, and the loader is how people end up copy-pasting code they cannot debug.

- **Read the code.** Snippets are meant to be compiled and single-stepped in a debugger, not skimmed. A technique becomes yours the first time you watch it execute instruction by instruction.
- **Build the lab before Part II.** You cannot study detection without something that detects. Setup is below.
- **Keep a defender's eye open.** Each offensive chapter ends with how the technique is caught. Tradecraft is a conversation between two sides; learn both voices.

## The map

The course descends through five depths and closes with two references.

- **Part I - Foundations.** The ground truth: architecture, processes and memory, the PE format, the loader, and the path an API call takes down to the kernel. Everything else is a consequence of these five chapters.
- **Part II - The Defensive Landscape.** How EDRs actually observe you: user-mode hooks, kernel callbacks, ETW, and AMSI. You are learning the sensor before you learn to blind it.
- **Part III - Offensive Tradecraft.** The core of the craft: loaders, injection, syscalls, unhooking, call-stack spoofing, sleep obfuscation, and bypassing AMSI/ETW - each framed against the detections from Part II.
- **Part IV - Delivery & Post-Exploitation.** Getting the payload to run in the first place, and what disciplined operators do once it does.
- **Part V - Exploit Development Foundations.** Where to go next: memory-corruption primitives and the mitigations that stand between a bug and a shell.

A running [Glossary](glossary.html) defines the terms the chapters lean on, and [Resources](resources.html) points to the books, labs, and source code worth your time.

## Lab setup

You need somewhere to run offensive code safely and watch it get caught.

- A **Windows 10 or 11 VM**, isolated from anything you care about. Snapshot it before each experiment.
- **Visual Studio 2022** with the C/C++ workload (or clang/MinGW if you prefer).
- A debugger: **x64dbg** for user mode, **WinDbg** when you need the kernel.
- **Process Hacker / System Informer** and **PE-bear** (or CFF Explorer) for inspecting processes and binaries.
- A sensor to test against: **Elastic Defend** is free and open source and will teach you more than a black-box product, because you can read its rules.

Start with Defender active so you can see baseline detections, and learn to toggle exclusions deliberately rather than disabling everything.

## Rules of engagement

Everything here is for authorised testing, lab study, and CTFs. Run these techniques only against systems you own or have explicit written permission to test. The craft is the same on both sides of the engagement; keep yours on the authorised side.

---

*Begin the descent at [Part I - Windows Architecture](01-windows-architecture.html).*
