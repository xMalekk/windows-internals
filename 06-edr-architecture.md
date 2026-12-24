# 06 - EDR Architecture

## What Is an EDR?

An EDR (Endpoint Detection and Response) is a security product that monitors, detects, and responds to threats on an endpoint (workstation, server). Unlike traditional antivirus that relies primarily on file signatures, EDR monitors behavior - it watches what programs do, not just what they look like.

Major EDR products: CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint, Carbon Black, Elastic EDR, Cortex XDR, Cybereason, Sophos Intercept X.

## Components

An EDR has components in every layer of the system:

<div class="diagram"><div class="diagram-cap">Where an EDR lives - every layer of the system</div><ul class="tree"><li><span class="t hl">Cloud Backend</span> <span class="d">threat intel, ML models, dashboards, automated response</span></li><li><span class="t">Endpoint</span><ul><li><span class="t">User Mode</span><ul><li><span class="t">EDR Agent Process</span> <span class="d">the main service</span><ul><li><span class="t">manages hooks &amp; monitoring</span></li><li><span class="t">processes kernel telemetry</span></li><li><span class="t">runs local detection rules</span></li><li><span class="t">talks to the cloud</span></li><li><span class="t">executes response (kill, isolate)</span></li></ul></li><li><span class="t">EDR DLL</span> <span class="d">injected into every process</span><ul><li><span class="t hl">hooks ntdll.dll functions</span></li><li><span class="t">monitors AMSI scans</span></li><li><span class="t">reports to the agent</span></li></ul></li></ul></li><li><span class="t">Kernel Mode</span><ul><li><span class="t">EDR Kernel Driver (.sys)</span><ul><li><span class="t">kernel callbacks</span> <span class="d">process, thread, image</span></li><li><span class="t">object callbacks</span> <span class="d">handle monitoring</span></li><li><span class="t">filesystem minifilter</span></li><li><span class="t">network filter (WFP)</span></li><li><span class="t">registry callbacks</span></li><li><span class="t">ETW consumer</span></li><li><span class="t">tamper protection</span></li></ul></li></ul></li></ul></li></ul></div>

## User-Mode Component: The Injected DLL

When a new process starts, the EDR's kernel driver gets notified (via `PsSetCreateProcessNotifyRoutineEx`). The kernel driver or the user-mode agent then injects the EDR's DLL into the new process.

Once loaded, the EDR DLL:

1. **Hooks ntdll.dll functions** - patches critical functions with jumps to the EDR's handler code
2. **Monitors API calls** - logs every hooked call with its arguments, call stack, and thread context
3. **Applies detection rules** - checks for suspicious patterns (RWX allocation, remote thread creation, etc.)
4. **Reports telemetry** - sends data back to the agent process via shared memory, named pipes, or ETW

### What Gets Hooked

The EDR doesn't hook everything - that would be too expensive. It targets the most security-relevant functions:

**Process/Thread:**
- `NtCreateProcess` / `NtCreateUserProcess`
- `NtCreateThreadEx`
- `NtOpenProcess`
- `NtOpenThread`
- `NtSuspendThread` / `NtResumeThread`
- `NtQueueApcThread` / `NtQueueApcThreadEx`
- `NtSetContextThread`

**Memory:**
- `NtAllocateVirtualMemory`
- `NtProtectVirtualMemory`
- `NtWriteVirtualMemory`
- `NtReadVirtualMemory`
- `NtMapViewOfSection`
- `NtCreateSection`

**Other:**
- `NtCreateFile`
- `NtLoadDriver`
- `LdrLoadDll` (internal - DLL loading)
- `NtSetInformationThread` (hide thread from debugger)

### DLL Injection Methods Used by EDRs

EDRs use different methods to get their DLL into every process:

1. **AppInit_DLLs** - old method, loads into every GUI process
2. **Image File Execution Options** - registry-based, can target specific processes
3. **Kernel-mode APC injection** - inject during process creation (before the process runs)
4. **`PsSetLoadImageNotifyRoutine` + APC** - the kernel driver detects ntdll loading and injects the EDR DLL via APC

The kernel APC method is most common in modern EDRs. The DLL is loaded very early - often before the application's own DLLs, making it hard to avoid.

## User-Mode Component: The Agent Process

The main EDR service runs as a protected process (PPL) or with anti-tamper mechanisms:

<div class="diagram"><div class="diagram-cap">The agent process correlates and responds</div><ul class="tree"><li><span class="t">EDR Agent Process</span><ul><li><span class="t">receives telemetry</span> <span class="d">from injected DLLs and the kernel driver</span></li><li><span class="t">correlates events</span> <span class="d">e.g. RWX alloc &rarr; write shellcode &rarr; remote thread into another process</span></li><li><span class="t">runs behavioural rules &amp; ML models</span></li><li><span class="t">sends events to the cloud</span></li><li><span class="t">receives threat-intel updates</span></li><li><span class="t">takes response actions</span><ul><li><span class="t">kill the process</span></li><li><span class="t">quarantine the file</span></li><li><span class="t">isolate the endpoint</span></li><li><span class="t">collect forensics</span></li></ul></li></ul></li></ul></div>

### Tamper Protection

EDR agents protect themselves against termination:

- Run as **Protected Process Light (PPL)** - kernel prevents opening handles with terminate access
- **Kernel driver watchdog** - driver monitors the agent process and restarts it if killed
- **Service recovery** - Windows service manager restarts the service on failure
- **Object callbacks** - kernel driver filters `OpenProcess` calls targeting the agent, stripping dangerous access rights

Killing an EDR agent from user mode requires a kernel-mode exploit or a BYOVD (Bring Your Own Vulnerable Driver) attack.

## Kernel-Mode Component: The Driver

The EDR kernel driver runs in Ring 0 with full system access. It can't be tampered with from user mode (unless you exploit a vulnerability).

### Kernel Callbacks

The most important detection mechanism. The kernel notifies the driver when security-relevant events occur:

```c
// Process creation/termination
PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, FALSE);
// Called EVERY time any process is created or exits
// Receives: process ID, parent process ID, image path, command line

// Thread creation
PsSetCreateThreadNotifyRoutine(ThreadNotifyCallback);
// Called when any thread is created in any process

// Image load (DLL/EXE)
PsSetLoadImageNotifyRoutine(ImageLoadCallback);
// Called when any EXE or DLL is loaded
// Receives: image path, process ID, image base address, image size

// Handle operations
ObRegisterCallbacks(&CallbackRegistration, &RegistrationHandle);
// Called when any process/thread handle is opened
// Can STRIP access rights from the handle before returning it
// This is how EDRs prevent tools from getting full access to lsass.exe
```

### Object Callbacks - Deep Dive

`ObRegisterCallbacks` is critical for EDR self-protection and credential theft prevention:

```c
OB_CALLBACK_REGISTRATION reg;
OB_OPERATION_REGISTRATION opReg[2];

// Monitor process handle operations
opReg[0].ObjectType = PsProcessType;
opReg[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
opReg[0].PreOperation = ProcessHandleCallback;

// Monitor thread handle operations
opReg[1].ObjectType = PsThreadType;
opReg[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
opReg[1].PreOperation = ThreadHandleCallback;

OB_PREOP_CALLBACK_STATUS ProcessHandleCallback(PVOID context, POB_PRE_OPERATION_INFORMATION info) {
    if (IsTargetProtected(info->Object)) {
        // Strip dangerous access rights
        info->Parameters->CreateHandleInformation.DesiredAccess &= 
            ~(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD);
    }
    return OB_PREOP_SUCCESS;
}
```

When Mimikatz tries `OpenProcess(PROCESS_ALL_ACCESS, lsass_pid)`, the callback strips the access rights, and Mimikatz gets a handle that can't read memory - credential dumping fails.

### Filesystem Minifilter

Monitors all file I/O on the system:

```c
FLT_PREOP_CALLBACK_STATUS PreCreateCallback(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext)
{
    // Check the file being created/opened
    UNICODE_STRING fileName = Data->Iopb->TargetFileObject->FileName;
    
    // Scan file contents on write
    // Block known malware
    // Log suspicious file access patterns
    
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}
```

This is how EDR catches malware written to disk, detects suspicious file access (reading SAM/NTDS.dit), and quarantines malicious files.

### Network Filter (WFP)

Windows Filtering Platform callbacks let the driver inspect and block network connections:

```
Monitors:
  - Outbound connections to known-malicious IPs
  - Unusual ports or protocols
  - DNS queries to suspicious domains
  - Network scanning behavior
  - Beaconing patterns (regular-interval callbacks to C2)
```

### Registry Callbacks

```c
CmRegisterCallbackEx(RegistryCallback, &Altitude, DriverObject, NULL, &Cookie, NULL);

// Called on registry operations:
// - Creating/deleting keys
// - Setting/deleting values
// - Monitoring persistence locations (Run keys, Services, etc.)
```

Monitors for persistence mechanisms like adding run keys, creating services, registering scheduled tasks, etc.

## The Detection Pipeline

When something happens on the endpoint, it flows through the detection pipeline:

<div class="diagram"><div class="diagram-cap">The detection pipeline</div><div class="flow down"><div class="node">Event occurs<span class="ns">API call, file write, process creation</span></div><span class="arr">&#9660;</span><div class="node">Telemetry collection<span class="ns">hooks, callbacks, ETW</span></div><span class="arr">&#9660;</span><div class="node">Local analysis <span class="ns">agent process</span><ul><li>signature matching</li><li>behavioural rules</li><li>ML anomaly detection</li><li>heuristics (entropy, code shape)</li></ul></div><span class="arr">&#9660;</span><div class="node">Cloud analysis <span class="ns">deep inspection</span><ul><li>threat-intel correlation</li><li>sandbox detonation</li><li>cross-customer correlation</li><li>heavier ML models</li></ul></div><span class="arr">&#9660;</span><div class="node hl">Decision <ul><li>Allow (clean)</li><li>Alert (notify SOC)</li><li>Block + respond (kill, quarantine, isolate)</li></ul></div></div></div>

## Telemetry vs Detection

**Telemetry** is raw data: "process X called NtAllocateVirtualMemory with RWX protection."

**Detection** is the conclusion: "process X is injecting shellcode based on the telemetry pattern."

An EDR might collect telemetry on everything but only alert on specific patterns. This is important for evasion: reducing telemetry (syscalls, unhooking) prevents the EDR from seeing what you did, while behavioral evasion (module stomping, sleep obfuscation) makes what it does see look benign.

## EDR Weaknesses

### Visibility Gaps

1. **Pre-hook window** - between process creation and EDR DLL injection, there's a brief window where hooks aren't in place. Early Bird injection exploits this.
2. **Unhooked functions** - EDRs don't hook everything. If a function isn't hooked, it's invisible.
3. **Direct syscalls** - bypass all user-mode hooks. The kernel sees the call but the user-mode analysis doesn't.
4. **Kernel limitations** - kernel callbacks provide less detail than user-mode hooks (no full argument logging in some cases).

### Performance Constraints

EDRs have to balance security with performance. They can't:
- Hook every single function (too slow)
- Scan all memory continuously (too CPU-intensive)
- Log every API call's full arguments (too much data)
- Hold up process creation for deep analysis (users notice lag)

### Evasion Surface

```
Layer:                          Evasion:
User-mode hooks                → Direct/indirect syscalls, unhooking
User-mode DLL                  → Reflective loading (no DLL injection detection)
Kernel callbacks                → Limited evasion from user mode
Object callbacks                → BYOVD to remove callbacks
Filesystem minifilter           → Fileless attack (never touch disk)
Network filter                  → Encrypted C2, domain fronting, DNS tunneling
Memory scanning                 → Sleep obfuscation, module stomping
Call stack analysis             → Call stack spoofing, indirect syscalls
Behavioral rules                → Varying attack patterns, living off the land
```

---

## Key Takeaways

1. EDR operates at three levels: injected DLL (user mode), agent process, and kernel driver
2. User-mode hooks intercept API calls in ntdll - this is the primary bypass target
3. Kernel callbacks provide un-bypassable (from user mode) visibility into process, thread, and image events
4. Object callbacks strip access rights - this is how EDR protects lsass and itself
5. The detection pipeline correlates telemetry locally and in the cloud
6. EDR has structural weaknesses: the pre-hook window, performance limits, and the user/kernel boundary
7. Effective evasion targets multiple layers simultaneously - syscalls alone aren't enough if behavioral detection catches the pattern

---

[← Previous: 05 - Windows APIs & The Syscall Path](05-windows-apis-and-syscalls.md) | [Next: 07 - User-Mode Hooking →](07-user-mode-hooks.md)
