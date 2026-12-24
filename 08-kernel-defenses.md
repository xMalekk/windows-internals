# 08 - Kernel-Mode Defenses

Kernel-mode defenses are the hardest to bypass from user mode because they operate at Ring 0. No amount of ntdll unhooking or syscall evasion can bypass a kernel callback - the kernel itself generates the event.

## Kernel Callbacks

### Process Notify Callback

```c
PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, FALSE);

void ProcessNotifyCallback(
    PEPROCESS Process,
    HANDLE ProcessId,
    PPS_CREATE_NOTIFY_INFO CreateInfo)  // NULL on process exit
{
    if (CreateInfo) {
        // Process creation
        // CreateInfo->ImageFileName → path of the EXE
        // CreateInfo->CommandLine → full command line
        // CreateInfo->ParentProcessId → parent PID
        // CreateInfo->CreatingThreadId → thread that called CreateProcess
        
        // EDR can BLOCK process creation:
        // CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    } else {
        // Process exit
    }
}
```

This fires for **every** process creation system-wide. The EDR can:
- Log the process and its command line
- Check the image against known-bad hashes
- Analyze the parent-child relationship (is cmd.exe spawning from Word? suspicious)
- Block the process entirely by setting `CreationStatus`

**Cannot be bypassed from user mode.** Even direct syscalls go through the kernel, and the kernel fires this callback.

### Thread Notify Callback

```c
PsSetCreateThreadNotifyRoutine(ThreadNotifyCallback);

void ThreadNotifyCallback(
    HANDLE ProcessId,
    HANDLE ThreadId,
    BOOLEAN Create)     // TRUE = created, FALSE = exiting
{
    if (Create) {
        // New thread created
        // EDR checks: is this a remote thread? (thread created in a different process)
        // Remote threads are a strong injection indicator
    }
}
```

Remote thread creation (CreateRemoteThread) triggers this callback with a `ProcessId` that doesn't match the calling process - a clear indicator of injection.

### Image Load Notify Callback

```c
PsSetLoadImageNotifyRoutine(ImageLoadCallback);

void ImageLoadCallback(
    PUNICODE_STRING FullImageName,  // path of loaded image
    HANDLE ProcessId,               // which process loaded it
    PIMAGE_INFO ImageInfo)          // base address, size, etc.
{
    // Fires when ANY EXE or DLL is loaded
    // EDR checks:
    // - Is this a known-bad DLL?
    // - Is it loaded from an unusual path?
    // - Is it an unsigned DLL?
    // - Was it loaded via reflective loading (no file path)?
}
```

This detects:
- DLL side-loading (DLL loaded from unexpected path)
- DLL injection (DLL loaded into a process that normally doesn't use it)
- Unsigned/suspicious DLLs

**Reflective DLL loading** partially evades this because the DLL isn't loaded through the normal loader. However, some implementations still trigger the callback.

### Object Callbacks

```c
ObRegisterCallbacks(&Registration, &Handle);
```

The most granular kernel callback. It fires when **any process or thread handle is created or duplicated**, and can modify the handle's access rights before they're granted.

**How EDR protects lsass.exe:**

```c
OB_PREOP_CALLBACK_STATUS HandlePreCallback(
    PVOID RegistrationContext,
    POB_PRE_OPERATION_INFORMATION OperationInfo)
{
    PEPROCESS targetProcess = (PEPROCESS)OperationInfo->Object;
    
    // Check if the target is a protected process (lsass, EDR agent, etc.)
    if (IsProtectedProcess(targetProcess)) {
        // Strip dangerous access rights
        if (OperationInfo->Operation == OB_OPERATION_HANDLE_CREATE) {
            OperationInfo->Parameters->CreateHandleInformation.DesiredAccess &=
                ~(PROCESS_VM_READ | PROCESS_VM_WRITE | 
                  PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD |
                  PROCESS_DUP_HANDLE);
        }
    }
    return OB_PREOP_SUCCESS;
}
```

When Mimikatz calls `OpenProcess(PROCESS_ALL_ACCESS, FALSE, lsass_pid)`:
1. Kernel creates the handle
2. Object callback fires
3. EDR strips `PROCESS_VM_READ` and other rights
4. Mimikatz gets a handle but can't read memory with it
5. `ReadProcessMemory` fails → no credential dump

**Bypasses:**
- Duplicate an existing handle instead of opening a new one
- Use a kernel driver to open the handle directly (no object callback for kernel callers)
- BYOVD (load a vulnerable driver and exploit it to gain kernel access)

## Minifilter Drivers

The filesystem minifilter monitors all file I/O:

```c
const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE, 0, PreCreate, PostCreate },       // File open/create
    { IRP_MJ_WRITE, 0, PreWrite, PostWrite },           // File write
    { IRP_MJ_SET_INFORMATION, 0, PreSetInfo, NULL },    // File rename/delete
    { IRP_MJ_OPERATION_END }
};

FLT_PREOP_CALLBACK_STATUS PreWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext)
{
    // Get the file name being written to
    // Scan the content being written
    // Block if malicious
    
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}
```

**What the minifilter detects:**
- Malware being written to disk
- Reading sensitive files (SAM, NTDS.dit, SECURITY hive)
- Suspicious file extensions being created (.exe in temp directories)
- Mass file encryption (ransomware behavior)
- Shadow copy deletion

**Evasion:**
- Fileless attacks - never write the payload to disk
- Direct volume access - read disk sectors directly, bypassing the filesystem filter
- Rename before write - write to a benign extension, then rename

## Registry Callbacks

```c
CmRegisterCallbackEx(RegistryCallback, &Altitude, DriverObject, NULL, &Cookie, NULL);

NTSTATUS RegistryCallback(
    PVOID CallbackContext,
    PVOID Argument1,    // operation type
    PVOID Argument2)    // operation details
{
    REG_NOTIFY_CLASS operation = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    
    switch (operation) {
        case RegNtPreSetValueKey:
            // A registry value is being set
            // Check for persistence (Run keys, services, scheduled tasks)
            break;
        case RegNtPreCreateKeyEx:
            // A new key is being created
            break;
    }
    return STATUS_SUCCESS;
}
```

**Monitored locations:**
```
Persistence:
  HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
  HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
  HKLM\SYSTEM\CurrentControlSet\Services
  HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options

Security-relevant:
  HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders
  HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies
  HKLM\SYSTEM\CurrentControlSet\Control\Lsa
```

## Kernel Patch Protection (PatchGuard)

PatchGuard periodically checks the integrity of critical kernel structures:

```
Protected structures:
  - SSDT (System Service Descriptor Table)
  - IDT (Interrupt Descriptor Table)
  - GDT (Global Descriptor Table)
  - MSR registers (LSTAR - syscall entry point)
  - Critical kernel code (ntoskrnl.exe .text section)
  - Kernel object types
```

If any of these are modified (e.g., an SSDT hook), PatchGuard triggers a **BSOD (Blue Screen of Death)** with `CRITICAL_STRUCTURE_CORRUPTION`.

PatchGuard makes kernel-mode hooking by EDRs impossible - they can't hook the SSDT or patch kernel functions. That's why modern EDRs rely on the callback mechanism instead of patching.

**PatchGuard itself can be bypassed** by sophisticated attackers (timing attacks, finding and disabling the PatchGuard contexts), but it's complex and risk of BSOD is high.

## Hypervisor-Protected Code Integrity (HVCI)

On systems with Virtualization-Based Security (VBS):

<div class="diagram"><div class="diagram-cap">Virtualization-Based Security - VTLs</div><div class="stack"><div class="layer"><span class="lt">Normal Windows - VTL 0</span><span class="ls">Ring 3 apps &middot; Ring 0 kernel + drivers</span></div><div class="layer accent"><span class="lt">Secure Kernel - VTL 1</span><span class="ls">Credential Guard &middot; HVCI &middot; isolated from VTL 0</span></div><div class="boundary">enforced by the layer below</div><div class="layer"><span class="lt">Hypervisor</span><span class="ls">controls both VTLs, enforces code integrity</span></div></div></div>

HVCI prevents:
- Loading unsigned kernel drivers (blocks BYOVD with unsigned drivers)
- Modifying kernel code in memory
- Executing code from non-executable kernel pages

This significantly raises the bar for kernel-mode attacks. Even with Ring 0 access, you can't run unsigned code.

## Credential Guard

Part of VBS - isolates credential material (NTLM hashes, Kerberos tickets) in the Secure Kernel (VTL 1):

```
Without Credential Guard:
  lsass.exe (Ring 3, VTL 0) → stores NTLM hashes in memory → Mimikatz reads them

With Credential Guard:
  lsass.exe (Ring 3, VTL 0) → sends credentials to LSAIso.exe (VTL 1) → isolated
  Mimikatz dumps lsass → finds nothing useful (hashes are in VTL 1)
```

Even with SYSTEM or kernel access in VTL 0, you can't read VTL 1 memory. The hypervisor enforces the boundary.

## BYOVD - Bring Your Own Vulnerable Driver

When all user-mode evasion is exhausted, attackers turn to the kernel by loading a legitimate signed driver with a known vulnerability:

```
1. Find a signed driver with a known vulnerability
   (many exist - old hardware drivers, OEM tools, etc.)
2. Load it on the target (requires admin privileges)
3. Exploit the vulnerability to get arbitrary kernel read/write
4. Use kernel access to:
   - Remove EDR's kernel callbacks
   - Unprotect lsass (remove object callbacks)
   - Kill EDR agent process
   - Load unsigned code into kernel
```

**Common vulnerable drivers used:**
- `RTCore64.sys` (MSI Afterburner) - arbitrary read/write
- `dbutil_2_3.sys` (Dell BIOS utility) - arbitrary read/write
- `gdrv.sys` (Gigabyte) - arbitrary read/write
- `IQVW64E.sys` (Intel Network Adapter) - arbitrary read/write

**Detection:**
- EDR monitors driver loading (image load callback)
- Known vulnerable driver hashes are blocklisted
- Microsoft maintains a vulnerable driver blocklist (WDAC)
- HVCI blocks unsigned and known-vulnerable drivers

**Microsoft's driver blocklist:**
```
HKLM\SYSTEM\CurrentControlSet\Control\CI\Config
  → VulnerableDriverBlocklistEnable = 1
```

## Removing Kernel Callbacks (With Kernel Access)

Once you have kernel read/write (via BYOVD or kernel exploit), you can remove EDR callbacks:

```c
// Kernel callbacks are stored in arrays
// PsSetCreateProcessNotifyRoutineEx stores callbacks in PspCreateProcessNotifyRoutine
// This is an array of pointers to callback routines

// With arbitrary kernel read:
// 1. Find the callback array
// 2. Walk through entries
// 3. Identify EDR's callback by the driver it belongs to
// 4. Zero it out or replace with a no-op

// Result: the kernel never notifies the EDR about process creation
```

Tools like **PPLKiller** and **PPLmedic** use vulnerable drivers to remove PPL protection from processes, allowing credential dumping from protected lsass.

---

## Key Takeaways

1. Kernel callbacks are the backbone of EDR detection - they fire at the kernel level and can't be bypassed from user mode
2. Object callbacks enable EDR to protect lsass and itself by stripping handle access rights
3. Minifilters monitor all file I/O - fileless attacks evade them
4. PatchGuard prevents SSDT/kernel patching, forcing EDRs to use callbacks instead
5. HVCI and Credential Guard raise the bar even beyond Ring 0 by isolating critical operations in VTL 1
6. BYOVD is the real-world approach to bypassing kernel defenses - load a signed vulnerable driver
7. With kernel access, all user-mode and most kernel-mode EDR defenses can be disabled

---

[← Previous: 07 - User-Mode Hooking](07-user-mode-hooks.md) | [Next: 09 - ETW →](09-etw.md)
