# 17 - Sleep Obfuscation

## The Problem

A beacon spends most of its time sleeping - waiting between C2 callbacks. During that sleep window, the beacon's shellcode sits in memory as readable, executable bytes. EDR memory scanners run periodically, and if they scan during a sleep cycle (which is most of the time), they find the beacon.

```
Beacon lifecycle:

  [Wake] Execute → call C2 → receive task → execute task → send results
    |
  [Sleep 60 seconds]         ← 98% of the time is spent here
    |                           shellcode is in memory, unencrypted
    |                           memory scanner finds it
  [Wake] Execute → call C2 → ...
```

Even with module stomping (shellcode lives in a legitimate DLL's memory), the shellcode's byte patterns are detectable by YARA rules or signature matching during a scan.

## The Solution: Encrypt During Sleep

Encrypt the beacon's memory region before sleeping and decrypt it after waking up:

```
[Wake] Decrypt shellcode → Execute → Encrypt shellcode → [Sleep] → repeat

During sleep:
  Memory contents: encrypted garbage
  Memory protection: RW (not executable)
  Scanner finds: nothing recognizable
```

### The chicken-and-egg problem

If the shellcode encrypts itself, what decrypts it when it's time to wake up? The decryption routine can't be in the encrypted region - it would be encrypted too.

Solutions:
1. **Timer callbacks** - register a system timer that fires after the sleep interval. The timer callback (running from system code) decrypts the beacon.
2. **APC callbacks** - queue an APC that decrypts the beacon.
3. **External thread** - a separate thread handles the encrypt/decrypt cycle.

## Ekko - Timer-Based Sleep Obfuscation

Ekko uses `CreateTimerQueueTimer` to schedule the encryption and decryption as system timer callbacks. The entire cycle runs from system thread pool threads - no beacon code executes during the process.

### How Ekko works

```
Step 1: Beacon sets up the following chain of timer callbacks:
  Timer 1 (fires at T=0):     NtContinue → sets RIP to VirtualProtect(RW)
  Timer 2 (fires at T=0+ε):   NtContinue → sets RIP to SystemFunction032 (RC4 encrypt)
  Timer 3 (fires at T=sleep): NtContinue → sets RIP to SystemFunction032 (RC4 decrypt)
  Timer 4 (fires at T=sleep+ε): NtContinue → sets RIP to VirtualProtect(RX)

Step 2: Beacon calls WaitForSingleObject(event, sleep_time) to sleep

Step 3: Timer 1 fires → the thread pool executes VirtualProtect, making beacon memory RW
Step 4: Timer 2 fires → SystemFunction032 RC4-encrypts the beacon in place
         (beacon is now encrypted garbage, not executable, not scannable)
Step 5: ... sleep interval passes ...
Step 6: Timer 3 fires → SystemFunction032 RC4-decrypts the beacon
Step 7: Timer 4 fires → VirtualProtect makes beacon memory RX again
Step 8: WaitForSingleObject returns → beacon wakes up, decrypted and executable
```

### Key API: SystemFunction032

`SystemFunction032` is an undocumented function in `advapi32.dll` that performs RC4 encryption/decryption. It's a Microsoft-signed function already present in every Windows process - no suspicious DLL loads, no custom crypto implementation.

```c
// SystemFunction032 prototype
typedef struct {
    DWORD Length;
    DWORD MaximumLength;
    PBYTE Buffer;
} USTRING;

typedef NTSTATUS (WINAPI *pSystemFunction032)(USTRING *data, USTRING *key);

// Usage:
USTRING data = { beaconSize, beaconSize, beaconAddress };
USTRING key  = { keyLen, keyLen, keyBuffer };

// Encrypt (RC4 is symmetric - same call encrypts and decrypts)
SystemFunction032(&data, &key);
// ... sleep ...
SystemFunction032(&data, &key);  // decrypt with same key
```

### Key API: NtContinue

`NtContinue` takes a `CONTEXT` structure and resumes execution with those register values. Ekko uses it to set `RIP` to the address of `VirtualProtect` or `SystemFunction032`, effectively making the system thread pool call these functions with controlled arguments.

```c
// Simplified: set up a CONTEXT that will call VirtualProtect
CONTEXT ctx;
memset(&ctx, 0, sizeof(ctx));
ctx.ContextFlags = CONTEXT_FULL;

ctx.Rip = (DWORD64)VirtualProtect;     // function to call
ctx.Rcx = (DWORD64)beaconAddress;       // arg1: address
ctx.Rdx = (DWORD64)beaconSize;          // arg2: size
ctx.R8  = PAGE_READWRITE;               // arg3: new protection
ctx.R9  = (DWORD64)&oldProtect;         // arg4: old protection
ctx.Rsp = (DWORD64)spoofedStack;        // stack pointer

// Timer callback calls NtContinue(&ctx, FALSE)
// Result: VirtualProtect is called from a system thread with a clean stack
```

### The full Ekko flow in pseudocode

```c
void EkkoSleep(DWORD sleepMs) {
    HANDLE hEvent = CreateEvent(NULL, FALSE, FALSE, NULL);
    HANDLE hTimerQueue = CreateTimerQueue();
    CONTEXT ctxBackup;
    
    // Save current thread context
    RtlCaptureContext(&ctxBackup);
    
    // Generate random RC4 key
    BYTE key[16];
    GenerateRandom(key, 16);
    
    USTRING dataStruct = { beaconSize, beaconSize, beaconAddr };
    USTRING keyStruct  = { 16, 16, key };
    
    // Timer 1: VirtualProtect(beaconAddr, beaconSize, PAGE_READWRITE, &old)
    CONTEXT ctx1 = BuildContext(VirtualProtect, beaconAddr, beaconSize, PAGE_READWRITE, &old);
    
    // Timer 2: SystemFunction032(&dataStruct, &keyStruct) - ENCRYPT
    CONTEXT ctx2 = BuildContext(SystemFunction032, &dataStruct, &keyStruct, 0, 0);
    
    // Timer 3: SystemFunction032(&dataStruct, &keyStruct) - DECRYPT
    CONTEXT ctx3 = BuildContext(SystemFunction032, &dataStruct, &keyStruct, 0, 0);
    
    // Timer 4: VirtualProtect(beaconAddr, beaconSize, PAGE_EXECUTE_READ, &old)
    CONTEXT ctx4 = BuildContext(VirtualProtect, beaconAddr, beaconSize, PAGE_EXECUTE_READ, &old);
    
    // Timer 5: SetEvent(hEvent) - wake up the beacon
    CONTEXT ctx5 = BuildContext(SetEvent, hEvent, 0, 0, 0);
    
    // Schedule timers
    HANDLE t1, t2, t3, t4, t5;
    CreateTimerQueueTimer(&t1, hTimerQueue, NtContinueCallback, &ctx1, 0, 0, ...);
    CreateTimerQueueTimer(&t2, hTimerQueue, NtContinueCallback, &ctx2, 100, 0, ...);
    CreateTimerQueueTimer(&t3, hTimerQueue, NtContinueCallback, &ctx3, sleepMs, 0, ...);
    CreateTimerQueueTimer(&t4, hTimerQueue, NtContinueCallback, &ctx4, sleepMs + 100, 0, ...);
    CreateTimerQueueTimer(&t5, hTimerQueue, NtContinueCallback, &ctx5, sleepMs + 200, 0, ...);
    
    // Sleep until the event is signaled (by Timer 5)
    WaitForSingleObject(hEvent, INFINITE);
    
    // Beacon is now decrypted and executable - continue operations
    DeleteTimerQueue(hTimerQueue);
    CloseHandle(hEvent);
}
```

### Why Ekko is effective

- **No beacon code runs during sleep** - all operations are performed by system timer callbacks
- **Memory is encrypted** - scanners see random bytes
- **Memory is not executable during sleep** - `PAGE_READWRITE` instead of `PAGE_EXECUTE_READ`
- **Clean call stacks** - timer callbacks run from `ntdll!TppTimerQueueExpiration` and system thread pool routines
- **No custom crypto** - uses Microsoft's `SystemFunction032`, which is a legitimate system function

## Foliage - APC-Based Sleep Obfuscation

Instead of timer callbacks, Foliage uses **Asynchronous Procedure Calls (APCs)** to schedule the encrypt/decrypt cycle.

```
Concept:
  1. Queue an APC to encrypt the beacon
  2. Queue an APC to change memory protection to RW
  3. Enter alertable wait (SleepEx / WaitForSingleObjectEx)
  4. APCs execute: encrypt + protect
  5. ... sleep ...
  6. Timer fires → queues decrypt APCs
  7. APCs execute: decrypt + restore RX
  8. Beacon wakes up
```

### APC mechanism

APCs execute when a thread enters an **alertable wait state** (`SleepEx`, `WaitForSingleObjectEx`, `MsgWaitForMultipleObjectsEx` with `bAlertable = TRUE`).

```c
// Queue an APC to encrypt
QueueUserAPC(EncryptAPC, GetCurrentThread(), (ULONG_PTR)&params);

// Enter alertable wait - APC fires
SleepEx(sleepTime, TRUE);

// After sleep, decrypt APC runs
```

### Foliage vs Ekko

| | Ekko | Foliage |
|--|------|---------|
| Mechanism | Timer queue | APC queue |
| Execution context | System thread pool | Current thread (alertable wait) |
| Call stack during encrypt/decrypt | System timer threads | Current thread with APC frames |
| Complexity | Higher (cross-thread context manipulation) | Lower |

## Gargoyle - ROP-Based Sleep Obfuscation

Gargoyle uses Return-Oriented Programming to build the entire encrypt/sleep/decrypt cycle from ROP gadgets in legitimate modules.

### Concept

```
Instead of calling VirtualProtect and SystemFunction032 directly (which leaves traces),
build a ROP chain that does:

1. VirtualProtect(beacon, RW)         - via gadgets in kernel32
2. SystemFunction032(encrypt)         - via gadgets in advapi32
3. WaitForSingleObject(event, sleep)  - via gadgets in kernel32
4. SystemFunction032(decrypt)         - via gadgets in advapi32
5. VirtualProtect(beacon, RX)         - via gadgets in kernel32
6. Return to beacon                   - continue execution
```

The entire chain runs through legitimate module addresses. At no point does the instruction pointer leave backed module memory.

### Gargoyle's original approach

The original Gargoyle technique focuses on making the beacon's memory non-executable during sleep and using a timer to trigger a ROP chain that re-enables execution:

```
1. Set up a ROP chain on the stack:
   - VirtualProtect(beaconAddr, PAGE_EXECUTE_READWRITE)
   - JMP beacon_entry

2. Register a timer callback that triggers the ROP chain
   - The callback uses SetThreadContext to redirect a thread to the ROP chain

3. VirtualProtect(beaconAddr, PAGE_READWRITE)  - mark non-executable

4. Sleep (beacon is NX, undetectable as code)

5. Timer fires → ROP chain runs:
   - VirtualProtect(PAGE_EXECUTE_READWRITE) → beacon is executable again
   - JMP to beacon → beacon resumes
```

### Advantages of ROP-based sleep

- Entire execution chain through legitimate module addresses
- No suspicious function calls from unbacked memory
- Call stack is clean at every point
- Combines sleep obfuscation with call stack spoofing

### Challenges

- Finding suitable gadgets in the target system's loaded modules
- Gadget addresses change with ASLR (must be resolved at runtime)
- Complex to implement correctly - one wrong stack alignment crashes the process
- Slower execution due to many small gadget jumps

## Combining Module Stomping + Sleep Obfuscation

The strongest configuration combines both techniques:

```
Module stomping:
  Beacon code overwrites mshtml.dll's .text section
  → Execution comes from mshtml.dll's address range
  → Call stacks show mshtml.dll, not unbacked memory

Sleep obfuscation:
  During sleep, mshtml.dll's .text is encrypted
  → Memory scanner sees encrypted garbage in mshtml.dll's code section
  → Memory protection is RW (not executable)

Combined result:
  While awake: beacon runs from mshtml.dll - looks legitimate
  While asleep: mshtml.dll contains encrypted noise - nothing to detect
```

```
Timeline:

  [AWAKE]
  mshtml.dll .text = beacon shellcode (executable, appears as mshtml code)
  EDR sees: normal execution from a loaded Microsoft DLL ✓
    |
  [ENCRYPT + SLEEP]
  mshtml.dll .text = encrypted garbage (RW, not executable)
  EDR scanner sees: some corrupted DLL code, not matching any signatures ✓
    |
  [DECRYPT + WAKE]
  mshtml.dll .text = beacon shellcode again
  EDR sees: normal execution from mshtml.dll ✓
```

## Detection Methods

### Timer/APC pattern detection

EDRs can monitor for the pattern:
1. `CreateTimerQueueTimer` with a short initial delay
2. Followed by `VirtualProtect` on a code section
3. Followed by `WaitForSingleObject`

Behavioral detection flags this sequence even if individual calls look benign.

### Memory permission flip detection

The Threat Intelligence ETW provider logs `NtProtectVirtualMemory` calls. A pattern of:
```
RX → RW → RX → RW → RX (repeating)
```
on the same memory region is a strong indicator of sleep obfuscation.

### Periodic memory scanning timing

Some EDRs vary their scan timing to catch beacons during the brief awake window. If the beacon is awake for even a second, a well-timed scan catches it.

### SystemFunction032 monitoring

If `SystemFunction032` is called on large memory regions that happen to coincide with code sections, it's suspicious. EDRs can hook this function specifically.

### Thread state analysis

During sleep, the beacon's thread is in a wait state. The EDR can examine:
- What object is the thread waiting on? (an event set by a timer = suspicious)
- Does the thread have unusual timer registrations?
- Is the thread's wait correlated with periodic network activity?

### Heap-based detection

Ekko and similar techniques leave artifacts in heap memory - the `CONTEXT` structures, `USTRING` structures, and RC4 keys. These can be found by scanning heap allocations.

### Call stack during sleep

Even during sleep, the thread has a call stack showing `WaitForSingleObject`. The EDR can check:
- Where was the wait initiated from?
- Is the calling module suspicious?
- Are there timer/APC registrations from unbacked memory?

## Evolution of Sleep Obfuscation

```
Gen 1: No sleep obfuscation
  → Beacon detectable 100% of the time via memory scan

Gen 2: Basic XOR encryption during sleep (Ekko)
  → Memory encrypted, but permission changes and SystemFunction032 usage detectable

Gen 3: ROP-based encryption (Gargoyle)
  → No direct API calls from beacon, but timer registration patterns detectable

Gen 4: Module stomping + ROP sleep + stack spoofing
  → Minimal footprint: code in legitimate module, encrypted during sleep,
    all API calls through ROP with clean stacks

Gen 5: Beacon hibernation + on-demand wake
  → Beacon fully encrypted in memory indefinitely
  → External trigger (network packet, registry change) wakes it
  → Minimizes awake time to seconds
```

---

## Key Takeaways

1. Beacons sleep 98%+ of the time - memory scanning during sleep is the primary detection risk
2. Sleep obfuscation encrypts beacon memory and removes executable permissions during sleep
3. Ekko uses timer callbacks to schedule encrypt/decrypt cycles from system thread pool threads
4. Foliage uses APCs (lighter weight, same thread) for the same purpose
5. Gargoyle uses ROP chains through legitimate modules for maximum stealth
6. Combining module stomping + sleep obfuscation is the strongest approach: legitimate module address while awake, encrypted garbage while sleeping
7. EDRs detect sleep obfuscation through permission flip patterns, timer/APC registration analysis, and timed memory scans

---

[← Previous: 16 - Call Stack Spoofing](16-call-stack-spoofing.md) | [Next: 18 - AMSI & ETW Bypasses →](18-amsi-etw-bypass.md)
