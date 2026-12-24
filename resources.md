# Resources

Curated list of books, courses, tools, blogs, and practice platforms for learning Windows internals, EDR evasion, and exploit development.

---

## Books

### Windows Internals

- **Windows Internals, Part 1 & Part 2** (Pavel Yosifovich, Mark Russinovich, et al.) - The definitive reference on how Windows works internally. Dense but essential. Read the sections on processes, memory management, and security mechanisms first.
- **Windows Kernel Programming** (Pavel Yosifovich) - Practical guide to writing Windows kernel drivers. Prerequisite for understanding EDR kernel components and BYOVD attacks.

### Offensive Security / Red Team

- **Red Team Development and Operations** (Joe Vest, James Tubberville) - End-to-end red team operations including infrastructure, C2, tradecraft.
- **The Hacker Playbook 3** (Peter Kim) - Practical offensive security with walkthroughs.
- **Attacking Network Protocols** (James Forshaw) - Deep dive into network protocol analysis and exploitation.

### Exploit Development

- **Hacking: The Art of Exploitation, 2nd Edition** (Jon Erickson) - Classic introduction to exploitation concepts. Covers stack overflows, format strings, shellcode, networking. Linux-focused but foundational concepts apply to Windows.
- **A Guide to Kernel Exploitation** (Enrico Perla, Massimiliano Oldani) - Kernel exploitation across operating systems.
- **The Shellcoder's Handbook** (Chris Anley et al.) - Comprehensive reference on writing exploits and shellcode.

### Malware Analysis / Reverse Engineering

- **Practical Malware Analysis** (Michael Sikorski, Andrew Honig) - Learn to analyze malware. Understanding what defenders look for helps you write better evasive code.
- **Practical Reverse Engineering** (Bruce Dang et al.) - x86/x64 assembly, Windows kernel data structures, rootkits.

---

## Courses

### EDR Evasion / Malware Development

- **Sektor7 - RED TEAM Operator: Malware Development Essentials** - Shellcode loaders, injection, AV evasion. Practical hands-on.
- **Sektor7 - RED TEAM Operator: Malware Development Intermediate** - Unhooking, syscalls, module stomping.
- **Sektor7 - RED TEAM Operator: Windows Evasion** - Advanced EDR evasion, AMSI bypass, ETW patching.
- **MalDev Academy** (maldevacademy.com) - Comprehensive malware development curriculum. Covers payloads, injection, syscalls, IAT camouflage, module stomping, sleep obfuscation. Highly recommended.
- **Zero-Point Security - Red Team Ops (CRTO)** - Cobalt Strike-focused red team operations. Covers C2, evasion, Active Directory attacks.
- **Zero-Point Security - Red Team Ops II (CRTO II)** - Advanced C2 tradecraft, custom tooling, OPSEC.

### Exploit Development

- **OffSec - OSED (EXP-301)** - Windows user-mode exploit development. Stack overflows, SEH, DEP bypass, ASLR bypass, egghunters, custom shellcode. The certification is well-respected.
- **OffSec - OSEE (EXP-401)** - Advanced Windows exploitation. Kernel exploits, browser exploitation, advanced ROP. Very challenging.
- **Corelan - Exploit Development Training** - Corelan (Peter Van Eeckhoutte) wrote the definitive exploit dev tutorials. The training covers stack overflows through advanced heap and kernel exploitation.
- **Pentester Academy - x86/x64 Assembly and Shellcoding** - Learn to write shellcode from scratch.

### Offensive Security Certifications

- **OSEP (PEN-300)** - Evasion Techniques and Breaching Defenses. Covers AV/EDR evasion, process injection, application whitelisting bypass, C2.
- **eWPTX v3 (INE)** - Web application pentesting (advanced). Useful for initial access via web.
- **eCPTX (INE)** - Penetration testing extreme. Covers AD, pivoting, advanced exploitation.
- **PNPT (TCM Security)** - Practical Network Penetration Tester. Good starting cert.
- **CRTP / CRTE (Pentester Academy)** - AD attack and defense. CRTP is the starter, CRTE is advanced.

---

## Tools

### Debuggers & Reverse Engineering

| Tool | Purpose |
|------|---------|
| WinDbg | Microsoft debugger - best for kernel debugging |
| x64dbg | User-mode debugger with modern GUI |
| Ghidra | Free RE framework (decompiler, disassembler) |
| IDA Pro / IDA Free | Industry-standard disassembler |
| dnSpy / ILSpy | .NET assembly decompiler and debugger |
| PE-bear | PE file analysis |
| CFF Explorer | PE header viewer/editor |
| API Monitor | Real-time Windows API call tracer |
| Process Hacker / System Informer | Advanced process manager |

### Offensive Frameworks

| Tool | Purpose |
|------|---------|
| Cobalt Strike | Commercial C2 framework |
| Sliver | Open-source C2 (Go) |
| Mythic | Modular open-source C2 |
| Havoc | Open-source C2 with EDR evasion features |
| Metasploit | Exploitation framework |
| Impacket | Python tools for network protocols (secretsdump, psexec, etc.) |
| CrackMapExec / NetExec | AD/network pentesting swiss army knife |
| Mimikatz | Credential dumping |
| Rubeus | Kerberos abuse (.NET) |
| Certipy | AD Certificate Services exploitation |
| BloodHound | AD attack path visualization |

### Evasion Tools

| Tool | Purpose |
|------|---------|
| SysWhispers (1/2/3) | Direct syscall stub generation |
| HellsGate | Dynamic SSN resolution (runtime) |
| ScareCrow | Payload generation with EDR evasion |
| Nimcrypt2 | .NET/PE packer with encryption and syscalls |
| Donut | Convert .NET assemblies, EXEs, DLLs to position-independent shellcode |
| PEzor | PE packer with syscalls and sleep encryption |
| InlineWhispers | BOF-compatible syscall inlining |
| SharpUnhooker | .NET-based ntdll unhooking |

### Exploit Development

| Tool | Purpose |
|------|---------|
| pwntools | Python exploit development library |
| ROPgadget | ROP gadget finder |
| ropper | ROP/JOP/SOP gadget finder |
| mona.py | Immunity Debugger exploit dev automation |
| checksec | Check binary security mitigations |
| winchecksec | Windows-specific checksec |
| villoc | Heap visualization |
| HeapViewer | Windows heap inspector plugin |

### Active Directory

| Tool | Purpose |
|------|---------|
| BloodHound + SharpHound | AD attack path mapping |
| Responder | LLMNR/NBT-NS poisoning |
| ntlmrelayx | NTLM relay attacks |
| Kerbrute | Kerberos user enumeration and spraying |
| Evil-WinRM | WinRM shell with PTH support |
| ldapdomaindump | LDAP enumeration |
| ADSearch | C# AD enumeration |
| StandIn | .NET AD post-exploitation |
| Certify / Certipy | ADCS enumeration and exploitation |
| noPac | sAMAccountName impersonation exploit |
| PetitPotam | NTLM relay via EFS RPC |
| PrintSpoofer | Potato-style privilege escalation |

---

## Blogs & Research

### Must-Follow Blogs

- **ired.team** (ired.team) - Huge collection of red team notes and techniques. Covers almost everything in this repo with practical examples.
- **Elastic Security Labs** (elastic.co/security-labs) - Detection engineering, malware analysis, EDR research from the Elastic EDR team.
- **MDSec** (mdsec.co.uk/blog) - Red team tradecraft, EDR evasion, Nighthawk C2 research.
- **SpecterOps** (posts.specterops.io) - AD attacks, BloodHound, offensive .NET, detection engineering. Research-driven.
- **The DFIR Report** (thedfirreport.com) - Real-world intrusion analysis. Shows exact TTPs used by threat actors - what they ran, in what order, and what was detected.

### Evasion / Malware Dev Blogs

- **0xPat** (0xpat.github.io) - Malware development, process injection, EDR bypass.
- **rastamouse** (rastamouse.me) - Red team ops, C2 development, CRTO author.
- **Outflank** (outflank.nl/blog) - EDR research, direct syscalls, BOF development.
- **Cerbersec** (cerbersec.com) - Syscall evasion, sleep obfuscation, advanced tradecraft.
- **Sektor7** (blog.sektor7.net) - Complementary material to their courses.

### Exploit Development Blogs

- **Corelan** (corelan.be) - The foundational exploit dev tutorial series. Start here.
- **FuzzySecurity** (fuzzysecurity.com) - Windows exploit dev tutorials, kernel exploitation.
- **Connor McGarr** (connormcgarr.github.io) - Windows kernel exploitation, browser exploitation.
- **j00ru** (j00ru.vexillium.org) - Windows kernel security research.

### Windows Internals

- **Alex Ionescu** (alex-ionescu.com) - Co-author of Windows Internals. Deep kernel internals research.
- **James Forshaw** (tyranidslair.blogspot.com) - Windows security research, token manipulation, DCOM.
- **Secret Club** (secret.club) - Anti-cheat and game hacking research - same techniques as EDR evasion.

---

## Practice Platforms

### Exploit Development

- **exploit.education** (exploit.education) - Progressive challenges from stack overflows to heap and format strings. Phoenix, Protostar, and Fusion VMs.
- **pwnable.kr** - Capture the flag focused on binary exploitation. Korean-based, excellent progression.
- **pwnable.tw** - More advanced binary exploitation challenges.
- **ROP Emporium** (ropemporium.com) - Dedicated to learning ROP. Progressive challenges that teach ROP techniques one at a time.
- **Nightmare** (guyinatuxedo.github.io) - Intro to binary exploitation and reverse engineering using CTF challenges.

### General Pentesting / Red Team

- **Hack The Box** (hackthebox.com) - Machines and labs covering everything from web to AD to binary exploitation. Pro Labs (Offshore, RastaLabs, APTLabs) for AD attack chains.
- **TryHackMe** (tryhackme.com) - Guided learning paths. More beginner-friendly than HTB. Rooms on Windows, AD, malware analysis.
- **PentesterLab** (pentesterlab.com) - Web exploitation exercises. Good for initial access via web vulnerabilities.
- **VulnHub** - Downloadable vulnerable VMs for local practice.
- **CyberDefenders** (cyberdefenders.org) - Blue team / DFIR challenges. Good for understanding what defenders see.

### Malware Development

- **MalDev Academy** (maldevacademy.com) - Interactive labs for payload development and evasion.
- **Sektor7 Labs** - Hands-on labs accompanying each Sektor7 course.
- **YOURLAB** - Build your own Windows + EDR lab. Install Elastic EDR (free) or a Defender-only setup, and test your loaders against it.

---

## GitHub Repositories

### Learning Resources

- **HackTricks** (github.com/HackTricks-wiki/hacktricks) - Massive pentesting knowledge base.
- **PayloadsAllTheThings** (github.com/swisskyrepo/PayloadsAllTheThings) - Payload lists for every vuln class.
- **LOLBAS** (lolbas-project.github.io) - Full catalog of Living Off the Land binaries and scripts.
- **GTFOBins** (gtfobins.github.io) - Unix equivalent of LOLBAS.
- **WADComs** (wadcoms.github.io) - Windows/AD command reference for offensive security.
- **The-Art-of-Hacking** (github.com/The-Art-of-Hacking/h4cker) - Curated resources for ethical hacking.

### Tool Source Code (Learn by Reading)

- **Cobalt Strike Community Kit** (github.com/Cobalt-Strike/community_kit) - BOFs, aggressor scripts, extensions.
- **Sliver** (github.com/BishopFox/sliver) - Full C2 source code (Go). Great for understanding C2 architecture.
- **Havoc** (github.com/HavocFramework/Havoc) - C2 with built-in evasion. Study the Demon agent code.
- **SharpCollection** (github.com/Flangvik/SharpCollection) - Pre-compiled .NET offensive tools.
- **C2-Tracker** (github.com/montysecurity/C2-Tracker) - Track active C2 servers in the wild.

### Evasion Research Code

- **SysWhispers3** (github.com/klezVirus/SysWhispers3) - Direct/indirect syscall generation.
- **BokuLoader** (github.com/boku7/BokuLoader) - Cobalt Strike user-defined reflective loader.
- **KaynLdr** (github.com/Cracked5pider/KaynLdr) - Reflective DLL loader with evasion.
- **Freeze** (github.com/Optiv/Freeze) - Payload creation with syscalls and suspend-resume.
- **Ekko** - Sleep obfuscation via timer queue.
- **TartarusGate** (github.com/trickster0/TartarusGate) - SSN resolution even when neighbors are hooked.

---

## Suggested Learning Path

<div class="roadmap">
<div class="phase"><div class="ph"><span class="pn">Phase 1</span> Foundations <span class="pd">1-2 months</span></div><ul><li>Read <em>Windows Internals</em> (processes, memory, security)</li><li>Set up a debugging lab (x64dbg, WinDbg, Process Hacker)</li><li>Practice PE analysis (PE-bear on random DLLs/EXEs)</li><li>Complete Chapters 01-05</li></ul></div>
<div class="phase"><div class="ph"><span class="pn">Phase 2</span> Understanding Defenses <span class="pd">~1 month</span></div><ul><li>Install Elastic Defend in a lab</li><li>Run common tools (Mimikatz, Rubeus) and watch the detections</li><li>Use Process Hacker to examine hooks in ntdll</li><li>Read The DFIR Report for real attacks and detections</li><li>Complete Chapters 06-10</li></ul></div>
<div class="phase"><div class="ph"><span class="pn">Phase 3</span> Evasion Development <span class="pd">2-3 months</span></div><ul><li>Take Sektor7 Malware Development Essentials</li><li>Write your own loader (basic → encrypted → syscalls)</li><li>Implement unhooking, direct syscalls, process injection</li><li>Test against your lab EDR</li><li>Read MalDev Academy if budget allows</li><li>Complete Chapters 11-18</li></ul></div>
<div class="phase"><div class="ph"><span class="pn">Phase 4</span> Tradecraft <span class="pd">1-2 months</span></div><ul><li>Set up a C2 framework (Sliver is free and excellent)</li><li>Practice on HTB Pro Labs (RastaLabs, Offshore)</li><li>Take CRTO for Cobalt Strike tradecraft</li><li>Practice the loader → beacon → EDR-evasion chain</li><li>Complete Chapters 19-21</li></ul></div>
<div class="phase"><div class="ph"><span class="pn">Phase 5</span> Exploit Development <span class="pd">3-6 months</span></div><ul><li>Complete exploit.education Phoenix/Protostar</li><li>Complete ROP Emporium</li><li>Read the Corelan exploit-dev tutorials</li><li>Take OSED (EXP-301) when ready</li><li>Practice on pwnable.kr</li><li>Complete Chapter 22</li></ul></div>
</div>

---

[← Previous: 22 - Exploit Development Foundations](22-exploit-dev-foundations.md)
