# 16 - Call Stack Spoofing

Direct and indirect syscalls bypass user-mode hooks, but modern EDRs have a second line of detection: **call stack analysis**. When a syscall enters the kernel, the EDR's kernel driver examines the calling thread's stack to determine where the call originated. If the return addresses don't point to known, legitimate modules, the call is flagged as shellcode or an injected payload.

## Why the Call Stack Matters

### A legitimate call stack

```
NtAllocateVirtualMemory       ← syscall being made
  ← kernel32.dll + 0x1A3F0   ← called by kernel32
    ← myapp.exe + 0x1234     ← called by the application
      ← ntdll.dll + 0x5678   ← thread start routine
```

Every return address points into a **known module** (a PE loaded on disk). The EDR can verify each address by:
1. Checking which module's address range contains it
2. Verifying that the address corresponds to a `CALL` instruction in that module
3. Confirming the module is backed by a file on disk (not anonymous memory)

### A suspicious call stack (from shellcode)

```
NtAllocateVirtualMemory       ← syscall being made
  ← 0x00001A0040050          ← return address in unbacked memory
```

The return address `0x00001A0040050` doesn't fall inside any loaded module. It's in a private, unbacked memory region - almost certainly shellcode or injected code. Immediate detection.

### A suspicious call stack (direct syscall from a loader)

```
NtAllocateVirtualMemory       ← syscall (not from ntdll!)
  ← loader.exe + 0x2A00      ← the syscall instruction is in the loader
```

The `syscall` instruction came from `loader.exe`, not from `ntdll.dll`. Legitimate programs never contain `syscall` instructions - they always go through ntdll. The EDR flags this as a direct syscall bypass attempt.

## How EDRs Walk the Stack

### RBP-based stack walking

The traditional approach uses frame pointers (RBP) to walk the call chain:

<div class="diagram"><div class="diagram-cap">Walking the stack with frame pointers (RBP)</div><div class="stack-cap">High addresses</div><div class="stack mem"><div class="layer"><span class="lt">Caller's RBP</span><span class="ls">saved frame pointer</span></div><div class="layer"><span class="lt">Return address</span><span class="ls">return into function B</span></div><div class="layer"><span class="lt">Function B locals</span></div><div class="layer accent"><span class="lt">Current RBP</span><span class="ls">&rarr; points to caller's saved RBP</span></div><div class="layer"><span class="lt">Return address</span><span class="ls">return into function C</span></div><div class="layer"><span class="lt">Function C locals</span></div><div class="layer"><span class="lt">RSP (current)</span></div></div><div class="stack-cap bot">Low addresses</div><ol style="font-size:13.5px;color:var(--body);margin:10px 0 0 1.2em"><li>Read <code>[RBP]</code> &rarr; previous RBP</li><li>Read <code>[RBP + 8]</code> &rarr; return address</li><li>Follow the chain upward</li></ol></div>

### RtlVirtualUnwind-based stack walking

Modern x64 Windows uses **unwind information** stored in the PE's `.pdata` section. Each function has an `UNWIND_INFO` record describing its stack frame, saved registers, and how to restore the previous frame.

```c
// The EDR (or debugger) uses this API:
RtlVirtualUnwind(
    UNW_FLAG_NHANDLER,
    ImageBase,          // module base
    ControlPc,          // current instruction address
    FunctionEntry,      // RUNTIME_FUNCTION from .pdata
    &Context,           // thread context (modified to previous frame)
    &HandlerData,
    &EstablisherFrame,
    NULL
);
// After this call, Context.Rip = the return address (previous frame)
// Repeat to walk up the entire stack
```

The key detail: `RtlVirtualUnwind` finds `RUNTIME_FUNCTION` entries by searching the PE's `.pdata` section. If the current `Rip` doesn't fall within any module, or the module has no `.pdata` entry for that address, the unwinding fails - signaling unbacked or anomalous code.

### What EDR checks at each frame

For each return address found during the stack walk:

```
1. Does the address fall within a loaded module?
   No → ALERT: executing from unbacked memory (shellcode)

2. Is the module backed by a file on disk?
   No → ALERT: reflectively loaded code

3. Is the instruction at [return_address - 5] a CALL instruction?
   No → ALERT: the return address wasn't reached by a normal CALL
   (spoofed return addresses often don't have a preceding CALL)

4. Does the module have a valid .pdata entry for this frame?
   No → ALERT: missing unwind info (custom shellcode rarely has .pdata)

5. Is the module signed?
   No → WARNING: unsigned code in the call chain
```

## Spoofing Techniques

### Synthetic Stack Frames

Manually construct fake stack frames before making the API call, so the stack looks like a legitimate call chain:

```c
// Concept: push fake return addresses onto the stack before the syscall

// We want the stack to look like:
//   NtAllocateVirtualMemory
//     ← ntdll.dll + 0xXXXX    (fake)
//       ← kernel32.dll + 0xYYYY  (fake)
//         ← our_code             (real, but deep enough that EDR might not check)

void SpoofedSyscall() {
    // Find gadget addresses in legitimate modules
    // A "gadget" is a RET instruction (0xC3) at a known address in a DLL
    BYTE *ntdllBase = (BYTE*)GetModuleHandleA("ntdll.dll");
    BYTE *k32Base   = (BYTE*)GetModuleHandleA("kernel32.dll");
    
    // Find a RET gadget in kernel32 (just scan for 0xC3)
    DWORD_PTR k32RetGadget = FindGadget(k32Base, 0xC3);
    DWORD_PTR ntdllRetGadget = FindGadget(ntdllBase, 0xC3);
    
    // Build a fake call chain by pushing these addresses
    // When the stack is walked, it sees:
    //   return to ntdll → return to kernel32 → looks normal
}
```

### The problem with simple spoofing

Pushing fake return addresses is easy, but modern stack unwinding uses `.pdata` records that describe each function's stack frame size and saved registers. A fake return address that points to the middle of a function, or to an address without a matching `RUNTIME_FUNCTION` entry, will cause `RtlVirtualUnwind` to fail or produce inconsistent results.

Effective spoofing requires:
- Return addresses that point to the **start of real functions** (or at least to addresses with valid `.pdata` entries)
- Correct frame sizes between each fake frame (so the unwinder finds the next frame correctly)
- Proper RBP chain (if the EDR uses frame-pointer walking)

### Thread Pool Abuse

Windows thread pool functions execute callbacks from legitimate system threads with clean call stacks. Instead of calling APIs directly from your shellcode, queue the work through the thread pool:

```c
// Using TpAllocWork / TpPostWork / TpReleaseWork

// 1. Resolve thread pool functions
typedef NTSTATUS (NTAPI *pTpAllocWork)(PTP_WORK*, PTP_WORK_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
typedef VOID (NTAPI *pTpPostWork)(PTP_WORK);
typedef VOID (NTAPI *pTpReleaseWork)(PTP_WORK);

pTpAllocWork TpAllocWork = (pTpAllocWork)GetProcAddress(GetModuleHandleA("ntdll.dll"), "TpAllocWork");
pTpPostWork TpPostWork = (pTpPostWork)GetProcAddress(GetModuleHandleA("ntdll.dll"), "TpPostWork");
pTpReleaseWork TpReleaseWork = (pTpReleaseWork)GetProcAddress(GetModuleHandleA("ntdll.dll"), "TpReleaseWork");

// 2. Define callback (this is what you want to execute)
VOID CALLBACK WorkCallback(PTP_CALLBACK_INSTANCE Instance, PVOID Context, PTP_WORK Work) {
    // Your API calls here
    // The call stack will show:
    //   YourFunction
    //     ← ntdll.dll!TppWorkerThread
    //       ← kernel32.dll!BaseThreadInitThunk
    //         ← ntdll.dll!RtlUserThreadStart
    // All legitimate return addresses!
    
    NtAllocateVirtualMemory(...);
}

// 3. Queue and execute
PTP_WORK work;
TpAllocWork(&work, WorkCallback, NULL, NULL);
TpPostWork(work);
WaitForSingleObject(GetCurrentThread(), 1000);  // wait for callback
TpReleaseWork(work);
```

**Why this works:**
The thread pool callback runs on a system-managed worker thread. The call stack naturally contains `ntdll!TppWorkerThread` → `kernel32!BaseThreadInitThunk` - perfectly legitimate. The EDR sees a normal thread pool callback, not shellcode.

**Limitation:** Your callback address still needs to be in a legitimate module or at least in backed memory. If the callback function is in unbacked memory, the first frame in the stack is still suspicious.

### Timer Callbacks (CreateTimerQueueTimer)

Similar to thread pool abuse - execute code via a timer callback:

```c
VOID CALLBACK TimerCallback(PVOID Parameter, BOOLEAN TimerOrWaitFired) {
    // This runs from a system thread pool thread
    // Clean call stack:
    //   TimerCallback
    //     ← ntdll.dll!RtlpTpTimerCallback
    //       ← ntdll.dll!TppTimerpExecuteCallback
    //         ← ntdll.dll!TppWorkerThread
    //           ← kernel32.dll!BaseThreadInitThunk
    
    // Your malicious operations here
    VirtualAlloc(...);
    // ...
}

// Schedule immediate execution
HANDLE hTimer;
CreateTimerQueueTimer(&hTimer, NULL, TimerCallback, NULL,
                      0,      // due time: 0 = immediate
                      0,      // period: 0 = one-shot
                      WT_EXECUTEINTIMERTHREAD);
```

### SilentMoonwalk

An open-source technique that uses `RtlVirtualUnwind` data from legitimate modules to construct valid synthetic stack frames.

**Core idea:**
1. Scan `.pdata` sections of loaded modules to find functions with known frame layouts
2. Build fake stack frames that match those layouts exactly
3. Chain them together so `RtlVirtualUnwind` follows the fake chain and sees valid frames at every step

```
Before SilentMoonwalk:
  Stack: [shellcode_addr] → DETECTED

After SilentMoonwalk:
  Stack: [ntdll!RtlpTpWorkCallback + 0x120]
       → [kernel32!BaseThreadInitThunk + 0x14]
       → [ntdll!RtlUserThreadStart + 0x21]
       
  Each address has a valid RUNTIME_FUNCTION entry
  Each frame size matches what .pdata says
  RtlVirtualUnwind walks cleanly through every frame
```

The technical challenge is ensuring that:
- Frame sizes are correct (the gap between each saved RBP matches the function's stack frame)
- The RBP chain is coherent
- Each return address has a valid `RUNTIME_FUNCTION` entry in `.pdata`
- The instruction at each return address makes sense contextually

### Stack Desync

Instead of building the entire fake stack before the call, modify the stack just before and after the syscall:

```
Normal:
  1. Set up arguments
  2. CALL NtAllocateVirtualMemory (pushes return address to stack)
  3. Function runs, returns to our code

Stack Desync:
  1. Set up arguments
  2. Push a FAKE return address (pointing into kernel32)
  3. JMP to the syscall stub (not CALL - no real return address pushed)
  4. Syscall sees fake return address on top of stack
  5. When the function returns, it goes to kernel32 (the fake address)
  6. kernel32 gadget (a RET) pops the next address - which we also control
  7. Eventually returns to our real code
```

```asm
; Example: desync the stack for NtAllocateVirtualMemory

; Save our real return address somewhere safe
lea rax, [rip + after_call]
mov [rbp - 0x10], rax          ; save real return to a local variable

; Push fake return address
lea rax, [kernel32_base + gadget_offset]  ; legitimate address
push rax

; Push another fake frame for the next level
lea rax, [ntdll_base + gadget2_offset]
push rax

; Set up syscall arguments
mov r10, rcx
mov eax, SSN_NtAllocateVirtualMemory

; JMP to syscall instruction (not CALL)
jmp qword ptr [ntdll_syscall_addr]

; ... control eventually returns here via the gadget chain ...
after_call:
  ; continue execution
```

### ROP-Style Call Stack Construction

Build the entire API call using Return-Oriented Programming gadgets from legitimate modules:

```
Instead of:
  Your code → CALL NtAllocateVirtualMemory

Do:
  Your code → ROP chain through kernel32/ntdll gadgets → NtAllocateVirtualMemory

The entire execution path goes through legitimate module addresses.
No single frame in the stack points to your code.
```

This is the most complex but most thorough approach. The entire call chain consists of addresses inside signed, backed modules.

**Challenges:**
- Finding suitable gadgets (instruction sequences ending in RET)
- Setting up arguments through gadgets instead of direct register manipulation
- Maintaining stack alignment (x64 requires 16-byte aligned RSP before CALL)
- Dealing with ASLR (gadget addresses change per boot)

## Detection of Call Stack Spoofing

### Frame validation

EDRs can validate that each return address has a corresponding `CALL` instruction immediately before it:

```
Legitimate:
  call NtAllocateVirtualMemory   ; at kernel32 + 0x1A3EB
  ; next instruction at kernel32 + 0x1A3F0
  ; return address = kernel32 + 0x1A3F0
  ; 5 bytes before (0x1A3EB): E8 XX XX XX XX (CALL opcode) ✓

Spoofed:
  ; return address = kernel32 + 0x5000 (a RET gadget)
  ; 5 bytes before (0x4FFB): random instructions, not a CALL ✗
```

**Counter:** Choose gadget addresses that are preceded by a CALL instruction. In large modules, many RET instructions follow a CALL chain - scan for addresses where `[addr - 5]` starts with `E8` (relative CALL) or `FF 15` (indirect CALL through IAT).

### Unwind consistency checks

The EDR verifies that the frame sizes implied by RBP values match the `.pdata` unwind info:

```
.pdata says: function at kernel32+0x1A300 has frame size 0x40
Stack shows: RBP delta between frames = 0x38  ✗ mismatch → spoofed
```

**Counter:** SilentMoonwalk addresses this by reading `.pdata` and constructing frames with exactly the right sizes.

### Thread start address validation

The bottom of every stack should trace back to a legitimate thread start routine (`RtlUserThreadStart`, `BaseThreadInitThunk`). If the stack walk ends at an unusual address, it's suspicious.

**Counter:** Thread pool abuse naturally provides a legitimate thread start.

---

## Key Takeaways

1. Call stack analysis is the EDR's answer to direct/indirect syscalls - it looks at WHERE the call came from, not HOW it was made
2. Each return address is validated against loaded modules, their `.pdata` sections, and preceding CALL instructions
3. Thread pool abuse (TpAllocWork, timers) provides the cleanest call stacks because callbacks run on system-managed threads
4. SilentMoonwalk constructs synthetic frames using real `.pdata` entries for complete stack coherence
5. Simple spoofing (pushing fake addresses) fails against `.pdata`-based unwinding - frame sizes must match
6. ROP-style approaches are the most thorough but most complex
7. Combining module stomping (code runs from a real module's address) with call stack spoofing is the most complete evasion of stack-based detection

---

[← Previous: 15 - Unhooking Techniques](15-unhooking.md) | [Next: 17 - Sleep Obfuscation →](17-sleep-obfuscation.md)
