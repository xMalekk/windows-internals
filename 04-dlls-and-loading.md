# 04 - DLLs & The Loader

## What Is a DLL?

A DLL (Dynamic Link Library) is a PE file that can't run on its own - it needs a host process to load it. It shares code and data across multiple processes. Instead of every program including its own file-handling code, they all use `kernel32.dll`.

<div class="diagram"><div class="diagram-cap">One DLL, many processes</div><div class="flow"><div class="node">notepad.exe<br>chrome.exe<br>explorer.exe</div><span class="arr">&#8594;</span><div class="node hl">kernel32.dll<span class="ns">file I/O, memory, processes</span></div></div><div class="flow"><div class="node">chrome.exe<br>firefox.exe<br>outlook.exe</div><span class="arr">&#8594;</span><div class="node hl">ws2_32.dll<span class="ns">networking</span></div></div></div>

### DLL vs EXE

| | EXE | DLL |
|--|-----|-----|
| Entry point | `main()` / `WinMain()` | `DllMain()` |
| Can run standalone | Yes | No - needs a host process |
| PE Characteristics flag | `IMAGE_FILE_EXECUTABLE_IMAGE` | `IMAGE_FILE_DLL` |
| Loaded by | OS | Host process (at load time or runtime) |

### DllMain

Every DLL can have a `DllMain` function that's called when the DLL is loaded or unloaded:

```c
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:
            // DLL is being loaded into a process
            // Malware: execute payload here
            break;
        case DLL_PROCESS_DETACH:
            // DLL is being unloaded
            break;
        case DLL_THREAD_ATTACH:
            // A new thread is being created
            break;
        case DLL_THREAD_DETACH:
            // A thread is exiting
            break;
    }
    return TRUE;
}
```

`DLL_PROCESS_ATTACH` is the most important - it runs when the DLL is first loaded. Malicious DLLs put their payload here, so it executes as soon as the DLL is loaded, regardless of which function the host program intended to call.

## How Windows Loads DLLs

### Implicit Loading (Load-Time)

The EXE's import table lists DLLs it needs. The Windows loader maps them into the process before execution starts:

```
1. OS creates the process
2. Loader reads EXE's import table
3. For each imported DLL:
   a. Find the DLL file
   b. Map it into the process's address space
   c. Process the DLL's own imports (recursive)
   d. Call DllMain(DLL_PROCESS_ATTACH)
   e. Resolve imported function addresses (fill IAT)
4. Start executing the EXE
```

### Explicit Loading (Run-Time)

Programs can load DLLs dynamically at any time:

```c
// Load a DLL
HMODULE hMod = LoadLibrary("ws2_32.dll");

// Get a function address from it
FARPROC pConnect = GetProcAddress(hMod, "connect");

// Call the function
((int(*)(SOCKET, const struct sockaddr*, int))pConnect)(sock, &addr, sizeof(addr));

// Unload when done
FreeLibrary(hMod);
```

This is how shellcode works - it finds `LoadLibrary` and `GetProcAddress` in kernel32.dll, then uses them to load any other DLL and resolve any function.

## DLL Search Order

When `LoadLibrary("example.dll")` is called with just a filename (no full path), Windows searches for it in this order:

```
1. Known DLLs registry key (HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs)
2. The directory of the application (where the EXE is)
3. The System directory (C:\Windows\System32)
4. The 16-bit System directory (C:\Windows\System)
5. The Windows directory (C:\Windows)
6. The current working directory
7. Directories listed in the PATH environment variable
```

**Safe DLL Search Mode** (enabled by default since XP SP2) moves the current directory lower in the search order. But the application directory always comes before System32.

### DLL Hijacking

If you can place a malicious DLL in a directory that's searched **before** the legitimate one, the application loads yours instead:

```
Legitimate scenario:
  C:\Program Files\App\app.exe  →  loads helper.dll
  helper.dll found in C:\Windows\System32\helper.dll  ✓

DLL hijack:
  C:\Program Files\App\app.exe  →  loads helper.dll
  C:\Program Files\App\helper.dll  ← YOUR malicious DLL (found first!)
  C:\Windows\System32\helper.dll   ← never reached
```

**DLL hijacking is powerful because:**
- The application is legitimate and signed - AV trusts it
- Your DLL runs in the context of that trusted application
- If the app runs as SYSTEM or admin, your DLL does too
- The load looks completely normal to EDR

### Finding Hijackable DLLs

Tools like **Process Monitor (ProcMon)** from Sysinternals can show DLL loads:

```
Filter: Operation = "CreateFile", Result = "NAME NOT FOUND", Path ends with ".dll"

This shows every DLL a process tried to load but couldn't find.
If you can place a DLL at that path, you win.
```

### DLL Proxying / Side-Loading

Instead of completely replacing the legitimate DLL (which might crash the application), your malicious DLL forwards all the original exports to the real DLL:

```c
// malicious_helper.dll
// Forwards all exports to the real DLL
#pragma comment(linker, "/export:OriginalFunction1=C:\\Windows\\System32\\real_helper.OriginalFunction1")
#pragma comment(linker, "/export:OriginalFunction2=C:\\Windows\\System32\\real_helper.OriginalFunction2")
// ... forward all exports

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Your payload here - runs when loaded
        CreateThread(NULL, 0, PayloadThread, NULL, 0, NULL);
    }
    return TRUE;
}
```

The application works normally (exports are forwarded), but your payload runs in the background. This is called **DLL side-loading** and is used extensively by APTs.

## The Windows Loader Internals

### How the Loader Maps a DLL

```
1. NtCreateFile() - open the DLL file
2. NtCreateSection() - create a section object (file mapping)
3. NtMapViewOfSection() - map the section into the process's address space
4. Process relocations - fix up addresses if loaded at non-preferred base
5. Resolve imports - recursively load dependencies
6. Initialize TLS - set up Thread Local Storage
7. Call TLS callbacks
8. Call DllMain(DLL_PROCESS_ATTACH)
9. Update PEB_LDR_DATA - add entry to the loaded module list
```

### Reflective DLL Loading

Normal DLL loading leaves traces:
- Entry in the PEB loaded module list
- File on disk
- Section object
- Image load ETW event
- Kernel callback (`PsSetLoadImageNotifyRoutine`)

**Reflective loading** bypasses the Windows loader entirely. The DLL contains its own loader code that:

```
1. Parse its own PE headers
2. Allocate memory (VirtualAlloc, not NtMapViewOfSection)
3. Copy sections to the right offsets
4. Process relocations manually
5. Resolve imports manually (walk PEB to find dependencies)
6. Call DllMain
```

No `LoadLibrary` call, no section object, no entry in the PEB module list, no image load event. The DLL appears as anonymous private memory, not as a loaded module.

**Detection:** EDR scans for executable memory that's not backed by a file on disk. The memory has code in it but doesn't correspond to any loaded module - suspicious.

### Manual Mapping

Similar to reflective loading but done by an injector rather than the DLL itself:

```c
// Injector reads the DLL file
BYTE *dll_bytes = ReadFile("payload.dll");

// Allocate memory in the target process
void *remote_mem = VirtualAllocEx(hTarget, NULL, image_size, MEM_COMMIT, PAGE_READWRITE);

// Copy PE headers and sections
WriteProcessMemory(hTarget, remote_mem, dll_bytes, headers_size, NULL);
for (each section) {
    WriteProcessMemory(hTarget, remote_mem + section_rva, section_data, section_size, NULL);
}

// Inject a stub that processes relocations and imports, then calls DllMain
// ... (complex - needs to be PIC and run in the target's context)
```

## KnownDLLs

Windows caches commonly used DLLs in the `\KnownDlls` object directory. When a program loads a Known DLL, the loader uses the cached section object instead of opening the file from disk.

```
Known DLLs (HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs):
  kernel32.dll
  ntdll.dll
  user32.dll
  advapi32.dll
  ws2_32.dll
  ...
```

**Implications:**
- You can't DLL-hijack a Known DLL (the loader uses the cached version, ignoring the search path)
- Unhooking techniques use `\KnownDlls\ntdll.dll` as a source of clean bytes (avoids file I/O)

```c
// Open the clean ntdll from KnownDlls
HANDLE hSection;
UNICODE_STRING name;
RtlInitUnicodeString(&name, L"\\KnownDlls\\ntdll.dll");
OBJECT_ATTRIBUTES oa;
InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
NtOpenSection(&hSection, SECTION_MAP_READ, &oa);

// Map it - this gives a clean, unhooked copy
void *clean = NULL;
SIZE_T size = 0;
NtMapViewOfSection(hSection, GetCurrentProcess(), &clean, 0, 0, NULL, &size, ViewUnmap, 0, PAGE_READONLY);
```

## DLL Injection Techniques

### LoadLibrary Injection

The simplest injection: force a remote process to call `LoadLibrary` on your DLL:

```c
// 1. Write DLL path into target process
char dllPath[] = "C:\\evil\\payload.dll";
void *remote = VirtualAllocEx(hTarget, NULL, sizeof(dllPath), MEM_COMMIT, PAGE_READWRITE);
WriteProcessMemory(hTarget, remote, dllPath, sizeof(dllPath), NULL);

// 2. Create remote thread that calls LoadLibrary with the path
HMODULE hKernel32 = GetModuleHandle("kernel32.dll");
FARPROC pLoadLib = GetProcAddress(hKernel32, "LoadLibraryA");
CreateRemoteThread(hTarget, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLib, remote, 0, NULL);
```

**Why this works:** `LoadLibrary` takes one argument (the DLL path), which is the same signature as a thread start routine. `CreateRemoteThread` calls `LoadLibrary("C:\\evil\\payload.dll")` in the target process, which loads your DLL and calls its `DllMain`.

**Detection:** Very noisy - `CreateRemoteThread` into another process is a classic IOC.

### SetWindowsHookEx

Install a Windows hook that forces your DLL to be loaded into processes that handle the hooked message type:

```c
// Your DLL exports the hook procedure
HMODULE hDll = LoadLibrary("hook.dll");
HOOKPROC hookProc = (HOOKPROC)GetProcAddress(hDll, "HookProc");

// Install a keyboard hook - DLL gets loaded into every process that receives keyboard input
SetWindowsHookEx(WH_KEYBOARD_LL, hookProc, hDll, 0);
```

Less suspicious than `CreateRemoteThread` because `SetWindowsHookEx` is a legitimate Windows mechanism.

### AppInit_DLLs

Registry key that lists DLLs to be loaded into every process that uses `user32.dll`:

```
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows
  AppInit_DLLs = C:\evil\payload.dll
  LoadAppInit_DLLs = 1
```

This is a persistence mechanism more than an injection technique. Requires admin to set, and it's heavily monitored. Disabled by default with Secure Boot.

---

## Key Takeaways

1. DLLs are shared libraries - `DllMain(DLL_PROCESS_ATTACH)` runs when loaded, making it the payload trigger for malicious DLLs
2. The DLL search order creates hijacking opportunities - placing a DLL in the application directory beats System32
3. DLL side-loading forwards exports to the real DLL while running a payload - the application works normally
4. The Windows loader creates observable artifacts (PEB entries, section objects, ETW events) - reflective loading avoids these
5. KnownDLLs are cached and can't be hijacked, but they're a clean source for unhooking
6. `LoadLibrary` injection via `CreateRemoteThread` is the simplest but most detected injection method
7. Manual mapping gives the most stealth but requires implementing your own PE loader

---

[← Previous: 03 - The PE Format](03-pe-format.md) | [Next: 05 - Windows APIs & The Syscall Path →](05-windows-apis-and-syscalls.md)
