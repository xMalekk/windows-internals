#!/usr/bin/env python3
"""One-shot: replace every ASCII box-drawing diagram in the chapter markdown
with real, semantic HTML (trees / stacks / flows / tables). Idempotent-ish:
it only matches fenced blocks that still contain box-drawing characters, so a
second run finds nothing to do for already-converted diagrams.

Run from repo root:  python tools/diagrams.py
"""
import glob, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOX = set('┌┐└┘├┤┬┴┼─│═║╔╗╚╝╠╣╦╩╬▲▼')

# ---- builders -----------------------------------------------------------
def D(cap, inner): return f'<div class="diagram"><div class="diagram-cap">{cap}</div>{inner}</div>'

def stack(layers, mem=False):
    cls = "stack mem" if mem else "stack"
    rows = ""
    for L in layers:
        if L[0] == "__b__":
            rows += f'<div class="boundary">{L[1]}</div>'; continue
        t, s, acc = L
        a = " accent" if acc else ""
        sub = f'<span class="ls">{s}</span>' if s else ""
        rows += f'<div class="layer{a}"><span class="lt">{t}</span>{sub}</div>'
    return f'<div class="{cls}">{rows}</div>'

def memstack(top, bot, layers):
    return (f'<div class="stack-cap">{top}</div>' + stack(layers, mem=True)
            + f'<div class="stack-cap bot">{bot}</div>')

def flow(nodes, down=False):
    cls = "flow down" if down else "flow"
    parts = []
    for i, N in enumerate(nodes):
        if i > 0:
            parts.append('<span class="arr">' + ("&#9660;" if down else "&#8594;") + '</span>')
        t, s, hl = N
        h = " hl" if hl else ""
        sub = f'<span class="ns">{s}</span>' if s else ""
        parts.append(f'<div class="node{h}">{t}{sub}</div>')
    return f'<div class="{cls}">{"".join(parts)}</div>'

def tree(inner): return f'<ul class="tree">{inner}</ul>'

def li(t, d="", children="", hl=False):
    c = ' hl' if hl else ''
    dd = f' <span class="d">{d}</span>' if d else ''
    ch = f'<ul>{children}</ul>' if children else ''
    return f'<li><span class="t{c}">{t}</span>{dd}{ch}</li>'

def table(head, rows):
    th = "".join(f'<th>{h}</th>' for h in head)
    trs = ""
    for r in rows:
        trs += "<tr>" + "".join(f'<td>{c}</td>' for c in r) + "</tr>"
    return f'<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>'

def code(txt):
    return f'<div class="highlight"><pre>{txt}</pre></div>'

C = lambda s: f'<code>{s}</code>'

# ---- the 38 conversions -------------------------------------------------
REPL = {}

REPL["01-windows-architecture.md"] = {
 1: D("Sessions, window stations &amp; desktops", tree(
      li("Session 0", "services, isolated, no UI",
         li("Service1.exe") + li("Service2.exe") + li("svchost.exe", "hosts multiple services")) +
      li("Session 1", "first logged-in user",
         li("Window Station: WinSta0", "",
            li("Desktop: Default", "the interactive desktop") + li("Desktop: Winlogon", "secure/lock screen")) +
         li("explorer.exe") + li("chrome.exe") + li("notepad.exe")) +
      li("Session 2", "second user over RDP, and so on"))),
 2: D("64-bit virtual address space (per process)", table(
      ["Range", "Region"],
      [["<strong>User mode</strong>", "<strong>0x0 – 0x00007FFF&#96;FFFFFFFF &nbsp;(128 TB)</strong>"],
       [C("0x…00010000"), "Program image (EXE)"],
       [C("0x00007FF0&#96;…"), "System DLLs (ntdll, kernel32, …)"],
       ["scattered", "Stack, heap, loaded DLLs"],
       [C("0x00007FFE&#96;0000"), "SharedUserData (KUSER_SHARED_DATA)"],
       ["<strong>Kernel mode</strong>", "<strong>0xFFFF8000&#96;… – 0xFFFFFFFF&#96;… &nbsp;(shared, 128 TB)</strong>"],
       ["", "Kernel image (ntoskrnl.exe)"],
       ["", "Kernel drivers &middot; kernel stacks"],
       ["", "Paged / NonPaged pool"],
       ["", "HAL"]])),
}

REPL["02-processes-threads-memory.md"] = {
 1: D("Anatomy of a process", tree(
      li("Process (notepad.exe)", "", 
         li("Virtual Address Space", "", 
            li("notepad.exe image") + li("ntdll.dll") + li("kernel32.dll") + li("Heap") + li("Stack", "one per thread")) +
         li("Handle Table", "",
            li("0x04", "&rarr; File") + li("0x08", "&rarr; RegKey") + li("0x0C", "&rarr; Mutex")) +
         li("Token", "DESKTOP\\User") +
         li("Threads", "",
            li("Thread 1", "main") + li("Thread 2", "background"))))),
 2: D("EPROCESS — the kernel's view of a process", table(
      ["Field", "Meaning"],
      [[C("Pcb"), "KPROCESS: scheduling info, page directory"],
       [C("UniqueProcessId"), "the PID"],
       [C("ActiveProcessLinks"), "doubly-linked list joining all processes"],
       [C("Token"), "security token — who the process is"],
       [C("ImageFileName"), "process name"],
       [C("Peb"), "pointer to the Process Environment Block"],
       [C("ObjectTable"), "the handle table"],
       [C("VadRoot"), "Virtual Address Descriptor tree — the memory map"]])),
 3: D("A process token (running as DOMAIN\\admin)", tree(
      li("User SID", "S-1-5-21-…-1001 (DOMAIN\\admin)") +
      li("Group SIDs", "",
         li("S-1-5-32-544", "BUILTIN\\Administrators") +
         li("S-1-5-21-…-512", "Domain Admins") +
         li("S-1-5-18", "SYSTEM, if elevated")) +
      li("Privileges", "",
         li("SeDebugPrivilege", "can open any process", hl=True) +
         li("SeImpersonatePrivilege", "can impersonate tokens", hl=True) +
         li("SeBackupPrivilege", "can read any file") +
         li("SeAssignPrimaryTokenPrivilege", "can replace a process token")) +
      li("Integrity Level", "High"))),
 4: D("VAD tree — a process's memory map", table(
      ["Address range", "Region"],
      [[C("0x7FF6F0000000 – …0050000"), "Image (notepad.exe)"],
       [C("0x7FFB10000000 – …01F0000"), "Image (ntdll.dll)"],
       [C("0x000001C00000 – …C10000"), "Private (heap)"],
       [C("0x000000B00000 – …B80000"), "Private (stack)"],
       [C("0x00001A000000 – …010000"), '<strong class="hl">Private (RWX) &larr; suspicious</strong>']])),
 5: D("Call stack — frames grow downward", memstack("High addresses", "Low addresses", [
      ("Function A locals", "called first", False),
      ("Return address", "", False),
      ("Function B locals", "called by A", False),
      ("Return address", "", False),
      ("Function C locals", "called by B", True),
      ("Return address", "RSP points here", True),
      ("(free space)", "stack grows into here", False)])),
 6: D("x64 stack frame layout", memstack("High addresses", "Low addresses &larr; RSP", [
      ("Parameter 5+", "extra args beyond 4, if any", False),
      ("Shadow space (32 B)", "reserved for first 4 register args", False),
      ("Return address", "pushed by CALL", False),
      ("Saved RBP", "if a frame pointer is used", False),
      ("Local variables", "", False),
      ("Saved registers", "", False)])),
 7: D("Stack canary (GS cookie) guards the return address", memstack("High addresses", "Low addresses", [
      ("Return address", "", False),
      ("GS cookie (canary)", "random, checked before return", True),
      ("Local buffer[256]", "overflow this", False)])),
}

REPL["03-pe-format.md"] = {
 1: D("PE file structure — headers, then sections", stack([
      ("DOS Header", "legacy MZ magic", False),
      ("DOS Stub", "\"cannot be run in DOS mode\"", False),
      ("PE Signature", "PE\\0\\0 (0x50450000)", False),
      ("File Header (COFF)", "machine type, section count, timestamp", False),
      ("Optional Header", "entry point, image base, subsystem, data directories", False),
      ("Section Table", "array of section headers", False),
      ("__b__", "&#9650; Headers &nbsp;&middot;&nbsp; Sections &#9660;"),
      (".text", "executable code", True),
      (".rdata", "read-only data: imports, strings, constants", False),
      (".data", "initialised read-write globals", False),
      (".bss", "uninitialised data", False),
      (".rsrc", "resources: icons, manifests, version info", False),
      (".reloc", "relocation table (for ASLR)", False),
      (".edata / .idata", "export / import tables", False)])),
 2: D("Import directory — what a PE pulls from other DLLs", tree(
      li("kernel32.dll", "", li("CreateFileA") + li("ReadFile") + li("CloseHandle")) +
      li("user32.dll", "", li("MessageBoxA") + li("GetWindowTextA")) +
      li("ws2_32.dll", "", li("socket") + li("connect")))),
}

REPL["04-dlls-and-loading.md"] = {
 1: D("One DLL, many processes", (
      flow([("notepad.exe<br>chrome.exe<br>explorer.exe", "", False),
            ("kernel32.dll", "file I/O, memory, processes", True)]) +
      flow([("chrome.exe<br>firefox.exe<br>outlook.exe", "", False),
            ("ws2_32.dll", "networking", True)]))),
}

REPL["05-windows-apis-and-syscalls.md"] = {
 1: D("The path of a Windows API call to the kernel", flow([
      ("Your code", "", False),
      ("Win32 API", "kernel32 / kernelbase — CreateFileA(), friendly &amp; documented", False),
      ("NT API", "ntdll — NtCreateFile(), low-level", False),
      ("syscall instruction", "CPU goes Ring 3 &rarr; Ring 0", True),
      ("Kernel (ntoskrnl.exe)", "System Service Dispatcher &rarr; IoCreateFile()", False)], down=True)),
}

REPL["06-edr-architecture.md"] = {
 1: D("Where an EDR lives — every layer of the system", tree(
      li("Cloud Backend", "threat intel, ML models, dashboards, automated response", hl=True) +
      li("Endpoint", "", 
         li("User Mode", "",
            li("EDR Agent Process", "the main service",
               li("manages hooks &amp; monitoring") + li("processes kernel telemetry") +
               li("runs local detection rules") + li("talks to the cloud") +
               li("executes response (kill, isolate)")) +
            li("EDR DLL", "injected into every process",
               li("hooks ntdll.dll functions", hl=True) + li("monitors AMSI scans") + li("reports to the agent"))) +
         li("Kernel Mode", "",
            li("EDR Kernel Driver (.sys)", "",
               li("kernel callbacks", "process, thread, image") + li("object callbacks", "handle monitoring") +
               li("filesystem minifilter") + li("network filter (WFP)") + li("registry callbacks") +
               li("ETW consumer") + li("tamper protection")))))),
 2: D("The agent process correlates and responds", tree(
      li("EDR Agent Process", "",
         li("receives telemetry", "from injected DLLs and the kernel driver") +
         li("correlates events", "e.g. RWX alloc &rarr; write shellcode &rarr; remote thread into another process") +
         li("runs behavioural rules &amp; ML models") +
         li("sends events to the cloud") +
         li("receives threat-intel updates") +
         li("takes response actions", "",
            li("kill the process") + li("quarantine the file") +
            li("isolate the endpoint") + li("collect forensics"))))),
 3: D("The detection pipeline", flow([
      ("Event occurs", "API call, file write, process creation", False),
      ("Telemetry collection", "hooks, callbacks, ETW", False),
      ('Local analysis <span class="ns">agent process</span><ul><li>signature matching</li><li>behavioural rules</li><li>ML anomaly detection</li><li>heuristics (entropy, code shape)</li></ul>', "", False),
      ('Cloud analysis <span class="ns">deep inspection</span><ul><li>threat-intel correlation</li><li>sandbox detonation</li><li>cross-customer correlation</li><li>heavier ML models</li></ul>', "", False),
      ('Decision <ul><li>Allow (clean)</li><li>Alert (notify SOC)</li><li>Block + respond (kill, quarantine, isolate)</li></ul>', "", True)], down=True)),
}

REPL["07-user-mode-hooks.md"] = {
 1: D("The pre-hook window (exploited by Early Bird injection)", flow([
      ("Process creation", "", False),
      ("EDR DLL loaded", "", False),
      ("Hooks installed", "", True),
      ("Normal execution", "", False)]) +
      '<p style="font-size:13px;color:var(--muted);margin-top:8px">No hooks are active between process creation and hook installation &mdash; the window Early Bird injection abuses.</p>'),
}

REPL["08-kernel-defenses.md"] = {
 1: D("Virtualization-Based Security — VTLs", stack([
      ("Normal Windows &mdash; VTL 0", "Ring 3 apps &middot; Ring 0 kernel + drivers", False),
      ("Secure Kernel &mdash; VTL 1", "Credential Guard &middot; HVCI &middot; isolated from VTL 0", True),
      ("__b__", "enforced by the layer below"),
      ("Hypervisor", "controls both VTLs, enforces code integrity", False)])),
}

REPL["09-etw.md"] = {
 1: D("ETW architecture — providers, session, consumers", flow([
      ('ETW Providers <span class="ns">user + kernel mode</span><ul><li>PowerShell, .NET runtime, WinINet</li><li>Security Auditing</li><li>Kernel Logger, File I/O, Network, Process</li></ul>', "", False),
      ("ETW Session", "buffers events and delivers them to consumers", False),
      ('ETW Consumers <ul><li>EDR agent</li><li>Event Log service (writes .evtx)</li><li>Performance Monitor</li><li>Threat-Intelligence tools</li></ul>', "", True)], down=True)),
 2: D("Windows Event Log files", tree(
      li("C:\\Windows\\System32\\winevt\\Logs\\", "",
         li("Security.evtx", "logon &amp; audit events") +
         li("System.evtx", "driver loads, service changes") +
         li("Application.evtx", "application errors") +
         li("PowerShell-Operational.evtx", "PowerShell execution") +
         li("Sysmon-Operational.evtx", "Sysmon events, if installed")))),
}

REPL["11-shellcode-and-loaders.md"] = {
 1: D("Staged payload", flow([
      ("Loader", "your code", False),
      ("Stager", "~4 KB &middot; downloads the beacon from C2", False),
      ("Full Beacon", "~300 KB &middot; full C2 client", True)])),
 2: D("Stageless payload", flow([
      ("Loader", "your code", False),
      ("Full Beacon", "~300 KB &middot; embedded in the loader", True)])),
}

REPL["16-call-stack-spoofing.md"] = {
 1: D("Walking the stack with frame pointers (RBP)",
      memstack("High addresses", "Low addresses", [
        ("Caller's RBP", "saved frame pointer", False),
        ("Return address", "return into function B", False),
        ("Function B locals", "", False),
        ("Current RBP", "&rarr; points to caller's saved RBP", True),
        ("Return address", "return into function C", False),
        ("Function C locals", "", False),
        ("RSP (current)", "", False)]) +
      '<ol style="font-size:13.5px;color:var(--body);margin:10px 0 0 1.2em"><li>Read <code>[RBP]</code> &rarr; previous RBP</li><li>Read <code>[RBP + 8]</code> &rarr; return address</li><li>Follow the chain upward</li></ol>'),
}

REPL["19-c2-frameworks.md"] = {
 1: D("C2 server fanning out to beacons",
      tree(li("C2 Server", "attacker's control",
             li("Team server") + li("Listener(s)") + li("Operator GUI / CLI"))) +
      flow([("Beacon", "host 1", False), ("Beacon", "host 2", False),
            ("Beacon", "host 3", False), ("Beacon", "host 4", False)]) +
      '<p style="font-size:12px;color:var(--faint);font-family:var(--mono);margin-top:6px">channels: HTTPS / DNS / SMB / …</p>'),
 2: D("Beacon lifecycle",
      '<ol style="font-size:14px;color:var(--body);margin:0 0 0 1.2em;line-height:1.6">'
      '<li>Initial execution (loader, phishing, exploit)</li>'
      '<li>Connect to C2 and register (hostname, user, OS, PID)</li>'
      '<li>Enter the sleep loop:</li></ol>' +
      code('<span class="k">while</span> (true) {\n    sleep(interval + jitter);\n    check_in_to_c2();\n    <span class="k">if</span> (tasks_available) {\n        task   = receive_task();\n        result = execute(task);\n        send_result(result);\n    }\n}') +
      '<ol start="4" style="font-size:14px;color:var(--body);margin:10px 0 0 1.2em;line-height:1.6">'
      '<li>Operator queues commands in the C2 GUI</li>'
      '<li>Beacon picks them up on the next check-in</li>'
      '<li>Executes and returns output</li></ol>'),
 3: D("SMB pivoting — beacons chained over named pipes", flow([
      ("Internet", "", False),
      ("Edge Beacon", "HTTP/S to C2", True),
      ("SMB named pipe", "", False),
      ("Internal Beacon 1 &middot; 2 &middot; 3", "no direct internet", False)], down=True)),
 4: D("Cobalt Strike architecture",
      tree(li("Team Server (Linux)", "",
             li("Listeners", "HTTP, HTTPS, DNS, SMB, TCP") +
             li("Beacon payloads", "EXE, DLL, shellcode, PowerShell") +
             li("Post-exploitation modules") + li("Logging &amp; reporting"))) +
      tree(li("Cobalt Strike Client (Java GUI)", "",
             li("Interact with beacons") + li("Visualise sessions") +
             li("Aggressor Script console") + li("Multiple operators &rarr; one team server")))),
 5: D("Mythic architecture", tree(
      li("Mythic Server", "Docker containers",
         li("Main server", "Python") + li("Database", "PostgreSQL") + li("Message broker", "RabbitMQ") +
         li("Agents", "separate containers",
            li("Apollo", "C#, Windows") + li("Athena", "C#, cross-platform") +
            li("Merlin", "Go, cross-platform") + li("Poseidon", "Go, macOS/Linux") + li("… community agents")) +
         li("C2 Profiles", "separate containers",
            li("HTTP") + li("WebSocket") + li("… custom"))))),
 6: D("Redirectors hide the real C2", flow([
      ("Victim", "", False), ("Redirector", "disposable proxy", True), ("C2 Server", "", False)]) +
      '<p style="font-size:13px;color:var(--muted);margin-top:8px">If the IR team traces the IP, they reach the redirector, not the C2. Burn it and spin up a new one.</p>'),
 7: D("Separate infrastructure by function", tree(
      li("Short-haul C2 (HTTPS)", "interactive ops &middot; higher discovery risk &middot; expendable") +
      li("Long-haul C2 (DNS)", "low-and-slow persistence &middot; survives IR of the HTTP C2") +
      li("Staging server", "hosts initial payloads &middot; separate from C2") +
      li("Redirectors", "one per channel (HTTP, DNS) &middot; burned and replaced as needed"))),
}

REPL["20-initial-access.md"] = {
 1: D("Typical ISO payload", tree(
      li("Invoice.iso", "mounted as D:\\",
         li("Invoice.lnk", "visible, disguised with a PDF icon", hl=True) +
         li("payload.dll", "hidden") +
         li("legitimate.pdf", "decoy, opens after the payload runs"))) +
      '<p style="font-size:12.5px;color:var(--muted);margin-top:8px">.lnk target: <code>rundll32.exe payload.dll,DllMain</code></p>'),
 2: D("DLL sideloading via a signed app",
      tree(li("Delivery package", "",
             li("legitimate_app.exe", "signed by Microsoft / Adobe / …") +
             li("malicious.dll", "named to match what the app looks for", hl=True) +
             li("config / data files", "if the app needs them"))) +
      '<ol style="font-size:14px;color:var(--body);margin:10px 0 0 1.2em;line-height:1.6">'
      '<li>App runs; loader processes the import table</li>'
      '<li>App needs <code>helper.dll</code> &rarr; checks its own directory first</li>'
      '<li>Finds the planted <code>malicious.dll</code> (as <code>helper.dll</code>) and loads it</li>'
      '<li><code>DllMain</code> executes &rarr; payload runs</li></ol>'),
 3: D("OneNote lure (.one)", tree(
      li("malicious.one", "",
         li("Visible", "\"Click here to view document\" button graphic") +
         li("Hidden behind it", "embedded .hta or .bat", hl=True))) +
      '<p style="font-size:13px;color:var(--muted);margin-top:8px">The user clicks the \u201cbutton\u201d and actually clicks the embedded file, which executes.</p>'),
}

REPL["22-exploit-dev-foundations.md"] = {
 1: D("Stack layout around a vulnerable buffer", memstack("High addresses", "Low addresses &larr; RSP", [
      ("Return address", "where the function jumps back to", False),
      ("Saved RBP", "saved frame pointer", False),
      ("buffer[63..0]", "64-byte buffer", False),
      ("(other locals)", "", False)])),
 2: D("The overflow — input \"A\"&times;64 + \"BBBBBBBB\" + \"CCCCCCCC\"",
      memstack("High addresses", "Low addresses", [
        ("0x4343434343434343", "return address &larr; \"CCCCCCCC\"", True),
        ("0x4242424242424242", "saved RBP &larr; \"BBBBBBBB\"", True),
        ("AAAAAAAAAAAAAAAA…", "buffer filled with \"A\"s", False)]) +
      code("pop rbp  <span class=\"c\">; RBP = 0x4242424242424242 (garbage)</span>\nret      <span class=\"c\">; RIP = 0x4343434343434343 (attacker-controlled!)</span>")),
 3: D("Stack canary blocks the overwrite", memstack("High addresses", "Low addresses", [
      ("Return address", "", False),
      ("Saved RBP", "", False),
      ("Stack canary", "random, checked before return", True),
      ("buffer[63..0]", "overflow this", False)]) +
      code('<span class="k">if</span> (canary != original_canary)\n    __stack_chk_fail();  <span class="c">// crash instead of returning</span>')),
 4: D("SEH records sit on the stack", memstack("High addresses", "Low addresses", [
      ("Return address", "", False),
      ("Saved RBP", "", False),
      ("Canary", "", False),
      ("SEH handler addr", "pointer to the exception handler", True),
      ("Next SEH record", "pointer to the next record in the chain", True),
      ("buffer[63..0]", "", False)])),
 5: D("A ROP chain laid out on the stack",
      memstack("return address &rarr;", "", [
        ("gadget 1: pop rdi; ret", "", True),
        ("value for RDI", "e.g. pointer to \"cmd.exe\"", False),
        ("gadget 2: pop rsi; ret", "", True),
        ("value for RSI", "e.g. address of WinExec", False),
        ("gadget 3: mov rcx, rdi; call rsi", "", True),
        ("…", "", False)]) +
      '<p style="font-size:13px;color:var(--muted);margin-top:8px">Flow: RET &rarr; gadget 1 (pop RDI) &rarr; RET &rarr; gadget 2 (pop RSI) &rarr; RET &rarr; gadget 3 &rarr; <code>WinExec("cmd.exe")</code>.</p>'),
}

# ---- apply --------------------------------------------------------------
def box_blocks(lines):
    """yield (start, end) line indices of fenced blocks containing box chars."""
    i = 0
    while i < len(lines):
        if lines[i].strip().startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith("```"):
                j += 1
            block = lines[i:j+1]
            if any(any(c in BOX for c in ln) for ln in block):
                yield (i, j)
            i = j + 1
        else:
            i += 1

def main():
    done = 0
    for fname, repls in REPL.items():
        path = os.path.join(ROOT, fname)
        src = open(path, encoding="utf-8").read()
        lines = src.split("\n")
        spans = list(box_blocks(lines))
        if len(spans) != len(repls):
            print(f"  WARN {fname}: {len(spans)} box blocks found, {len(repls)} replacements defined")
        # replace from the bottom so indices stay valid
        for idx in range(len(spans), 0, -1):
            if idx not in repls:
                continue
            s, e = spans[idx-1]
            lines[s:e+1] = [repls[idx]]
            done += 1
        open(path, "w", encoding="utf-8").write("\n".join(lines))
        print(f"  {fname}: replaced {len(repls)} diagram(s)")
    print(f"Done. {done} diagrams converted to HTML.")

if __name__ == "__main__":
    main()
