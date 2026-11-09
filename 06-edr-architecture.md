# 06 — EDR Architecture

## What Is an EDR?

An EDR (Endpoint Detection and Response) is a security product that monitors, detects, and responds to threats on an endpoint (workstation, server). Unlike traditional antivirus that relies primarily on file signatures, EDR monitors behavior — it watches what programs do, not just what they look like.

Major EDR products: CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint, Carbon Black, Elastic EDR, Cortex XDR, Cybereason, Sophos Intercept X.

## Components

An EDR has components in every layer of the system:

```
┌─────────────────────────────────────────────────────────┐
│                    Cloud Backend                         │
│  Threat intelligence, ML models, centralized analysis   │
│  Alert dashboard, incident response, automated response │
╠═════════════════════════════════════════════════════════╣
│                                                         │
│  ┌──── User Mode ────────────────────────────────────┐ │
│  │                                                    │ │
│  │  EDR Agent Process (main service)                  │ │
│  │  ├── Manages hooks and monitoring                  │ │
│  │  ├── Processes telemetry from kernel driver         │ │
│  │  ├── Runs local detection rules                    │ │
│  │  ├── Communicates with cloud backend               │ │
│  │  └── Executes response actions (kill, isolate)     │ │
│  │                                                    │ │
│  │  EDR DLL (injected into every process)             │ │
│  │  ├── Hooks ntdll.dll functions                     │ │
│  │  ├── Monitors AMSI scans                           │ │
│  │  └── Reports to the agent process                  │ │
│  │                                                    │ │
│  └────────────────────────────────────────────────────┘ │
│                                                         │
│  ┌──── Kernel Mode ──────────────────────────────────┐ │
│  │                                                    │ │
│  │  EDR Kernel Driver (.sys)                          │ │
│  │  ├── Kernel callbacks (process, thread, image)     │ │
│  │  ├── Object callbacks (handle monitoring)          │ │
│  │  ├── Filesystem minifilter (file I/O monitoring)   │ │
│  │  ├── Network filter (WFP — connection monitoring)  │ │
│  │  ├── Registry callbacks (reg key monitoring)       │ │
│  │  ├── ETW consumer (system telemetry)               │ │
│  │  └── Tamper protection (prevent agent termination) │ │
│  │                                                    │ │
│  └────────────────────────────────────────────────────┘ │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

## User-Mode Component: The Injected DLL

When a new process starts, the EDR's kernel driver gets notified (via `PsSetCreateProcessNotifyRoutineEx`). The kernel driver or the user-mode agent then injects the EDR's DLL into the new process.

Once loaded, the EDR DLL:

1. **Hooks ntdll.dll functions** — patches critical functions with jumps to the EDR's handler code
2. **Monitors API calls** — logs every hooked call with its arguments, call stack, and thread context
3. **Applies detection rules** — checks for suspicious patterns (RWX allocation, remote thread creation, etc.)
4. **Reports telemetry** — sends data back to the agent process via shared memory, named pipes, or ETW

### What Gets Hooked

The EDR doesn't hook everything — that would be too expensive. It targets the most security-relevant functions:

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
- `LdrLoadDll` (internal — DLL loading)
- `NtSetInformationThread` (hide thread from debugger)

### DLL Injection Methods Used by EDRs

EDRs use different methods to get their DLL into every process:

1. **AppInit_DLLs** — old method, loads into every GUI process
2. **Image File Execution Options** — registry-based, can target specific processes
3. **Kernel-mode APC injection** — inject during process creation (before the process runs)
4. **`PsSetLoadImageNotifyRoutine` + APC** — the kernel driver detects ntdll loading and injects the EDR DLL via APC

The kernel APC method is most common in modern EDRs. The DLL is loaded very early — often before the application's own DLLs, making it hard to avoid.

## User-Mode Component: The Agent Process

The main EDR service runs as a protected process (PPL) or with anti-tamper mechanisms:

```
EDR Agent Process:
  ├── Receives telemetry from injected DLLs and kernel driver
  ├── Correlates events (e.g., "process A allocated RWX memory, 
  │   wrote shellcode, created remote thread into process B")
  ├── Runs behavioral rules and ML models
  ├── Sends events to cloud for deeper analysis
  ├── Receives threat intelligence updates
  └── Takes response actions:
       ├── Kill malicious process
       ├── Quarantine file
       ├── Isolate the endpoint from network
       └── Collect forensic data
```

### Tamper Protection

EDR agents protect themselves against termination:

- Run as **Protected Process Light (PPL)** — kernel prevents opening handles with terminate access
- **Kernel driver watchdog** — driver monitors the agent process and restarts it if killed
- **Service recovery** — Windows service manager restarts the service on failure
- **Object callbacks** — kernel driver filters `OpenProcess` calls targeting the agent, stripping dangerous access rights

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

### Object Callbacks — Deep Dive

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

When Mimikatz tries `OpenProcess(PROCESS_ALL_ACCESS, lsass_pid)`, the callback strips the access rights, and Mimikatz gets a handle that can't read memory — credential dumping fails.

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

```
Event occurs (API call, file write, process creation)
    │
    ▼
Telemetry collection (hooks, callbacks, ETW)
    │
    ▼
Local analysis (agent process)
    ├── Signature matching (known bad file hashes, byte patterns)
    ├── Behavioral rules (suspicious API sequence detection)
    ├── ML model (anomaly detection)
    └── Heuristic analysis (entropy of memory, code characteristics)
    │
    ▼
Cloud analysis (deep inspection)
    ├── Threat intelligence correlation
    ├── Sandbox detonation (run suspicious files in isolated VM)
    ├── Cross-customer correlation ("is this happening elsewhere?")
    └── Advanced ML models (more compute available)
    │
    ▼
Decision
    ├── Allow (clean)
    ├── Alert (suspicious — notify SOC)
    └── Block + Response (malicious — kill process, quarantine, isolate)
```

## Telemetry vs Detection

**Telemetry** is raw data: "process X called NtAllocateVirtualMemory with RWX protection."

**Detection** is the conclusion: "process X is injecting shellcode based on the telemetry pattern."

An EDR might collect telemetry on everything but only alert on specific patterns. This is important for evasion: reducing telemetry (syscalls, unhooking) prevents the EDR from seeing what you did, while behavioral evasion (module stomping, sleep obfuscation) makes what it does see look benign.

## EDR Weaknesses

### Visibility Gaps

1. **Pre-hook window** — between process creation and EDR DLL injection, there's a brief window where hooks aren't in place. Early Bird injection exploits this.
2. **Unhooked functions** — EDRs don't hook everything. If a function isn't hooked, it's invisible.
3. **Direct syscalls** — bypass all user-mode hooks. The kernel sees the call but the user-mode analysis doesn't.
4. **Kernel limitations** — kernel callbacks provide less detail than user-mode hooks (no full argument logging in some cases).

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
2. User-mode hooks intercept API calls in ntdll — this is the primary bypass target
3. Kernel callbacks provide un-bypassable (from user mode) visibility into process, thread, and image events
4. Object callbacks strip access rights — this is how EDR protects lsass and itself
5. The detection pipeline correlates telemetry locally and in the cloud
6. EDR has structural weaknesses: the pre-hook window, performance limits, and the user/kernel boundary
7. Effective evasion targets multiple layers simultaneously — syscalls alone aren't enough if behavioral detection catches the pattern

---

[← Previous: 05 — Windows APIs & The Syscall Path](05-windows-apis-and-syscalls.md) | [Next: 07 — User-Mode Hooking →](07-user-mode-hooks.md)
