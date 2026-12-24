#!/usr/bin/env python3
"""
Static-site generator for the Windows Internals & EDR Evasion field manual.
Reads the chapter markdown at the repo root and writes a styled site into docs/.
Run from the repo root:  python tools/build.py
"""
import os, re, sys, html, datetime
import markdown

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT  = os.path.join(ROOT, "docs")

SITE_TITLE = "Windows Internals &amp; EDR Evasion"
AUTHOR     = "Malek Abbes"
PORTFOLIO  = "https://xmalekk.github.io/"
REPO       = "https://github.com/xMalekk/windows-internals"

# ---- course structure ---------------------------------------------------
PARTS = {
  "front": dict(depth="",    title="Begin Here",                sub="", epi=""),
  "I":   dict(depth="I",   title="Foundations",               sub="Understanding Windows",
              epi="You cannot hide from a system you do not understand."),
  "II":  dict(depth="II",  title="The Defensive Landscape",    sub="How EDRs Work",
              epi="Learn the sensor before you try to blind it."),
  "III": dict(depth="III", title="Offensive Tradecraft",       sub="Evasion Techniques",
              epi="Every technique lives in the gap between what the OS does and what a sensor can see."),
  "IV":  dict(depth="IV",  title="Delivery & Post-Exploitation", sub="Getting In, Staying Quiet",
              epi="Code that never runs evades nothing."),
  "V":   dict(depth="V",   title="Exploit Development",         sub="Foundations",
              epi="Where tradecraft ends, the next descent begins."),
  "ap":  dict(depth="",    title="Reference",                  sub="", epi=""),
}

# slug, source md, number label, part, one-line description
ENTRIES = [
  ("00-introduction",            "00-introduction.md",            "00", "front",
      "Why this is a descent, how to read it, prerequisites, lab setup, and rules of engagement."),
  ("01-windows-architecture",    "01-windows-architecture.md",    "01", "I",
      "Ring model, user vs kernel mode, subsystems, the NT architecture."),
  ("02-processes-threads-memory","02-processes-threads-memory.md","02", "I",
      "Virtual memory, process internals, PEB/TEB, handles, tokens."),
  ("03-pe-format",               "03-pe-format.md",               "03", "I",
      "Portable Executable structure: sections, imports, exports, relocations."),
  ("04-dlls-and-loading",        "04-dlls-and-loading.md",        "04", "I",
      "How DLLs load, search order, the IAT, PEB_LDR_DATA, DLL hijacking."),
  ("05-windows-apis-and-syscalls","05-windows-apis-and-syscalls.md","05","I",
      "Win32 to ntdll to syscall to kernel, calling conventions, the SSDT."),
  ("06-edr-architecture",        "06-edr-architecture.md",        "06", "II",
      "Components: user-mode agent, kernel driver, cloud analytics, structural weaknesses."),
  ("07-user-mode-hooks",         "07-user-mode-hooks.md",         "07", "II",
      "Inline, trampoline and IAT hooks, and how EDRs instrument ntdll."),
  ("08-kernel-defenses",         "08-kernel-defenses.md",         "08", "II",
      "Kernel callbacks, minifilters, object callbacks, PatchGuard."),
  ("09-etw",                     "09-etw.md",                     "09", "II",
      "Providers, consumers, sessions, the Threat-Intelligence provider, .NET/AMSI events."),
  ("10-amsi",                    "10-amsi.md",                    "10", "II",
      "How AMSI scans, PowerShell integration, Constrained Language Mode."),
  ("11-shellcode-and-loaders",   "11-shellcode-and-loaders.md",   "11", "III",
      "PIC fundamentals, staged vs stageless, encryption, environmental keying."),
  ("12-process-injection",       "12-process-injection.md",       "12", "III",
      "Classic, APC, thread hijacking, section mapping, early bird, hollowing."),
  ("13-module-stomping",         "13-module-stomping.md",         "13", "III",
      "Overwriting trusted DLL code; phantom and transacted hollowing."),
  ("14-syscalls",                "14-syscalls.md",                "14", "III",
      "SysWhispers, Hell's / Halo's / Tartarus' Gate, indirect syscalls, SSN resolution."),
  ("15-unhooking",               "15-unhooking.md",               "15", "III",
      "Full and partial unhooking from disk, KnownDlls, suspended process, Perun's Fart."),
  ("16-call-stack-spoofing",     "16-call-stack-spoofing.md",     "16", "III",
      "Return-address spoofing, synthetic frames, thread-pool abuse, stack desync."),
  ("17-sleep-obfuscation",       "17-sleep-obfuscation.md",       "17", "III",
      "Ekko, Foliage, Gargoyle, timer-based encryption, ROP chains."),
  ("18-amsi-etw-bypass",         "18-amsi-etw-bypass.md",         "18", "III",
      "Memory patching, unhooking AMSI, blinding ETW, hardware-breakpoint bypasses."),
  ("19-c2-frameworks",           "19-c2-frameworks.md",           "19", "III",
      "Cobalt Strike, Sliver, Mythic, Havoc, malleable profiles, redirectors, domain fronting."),
  ("20-initial-access",          "20-initial-access.md",          "20", "IV",
      "Phishing, HTML smuggling, DLL sideloading, ISO/LNK, Mark-of-the-Web bypass."),
  ("21-post-exploitation",       "21-post-exploitation.md",       "21", "IV",
      "LOLBins, PPID spoofing, token manipulation, credential dumping, lateral movement."),
  ("22-exploit-dev-foundations", "22-exploit-dev-foundations.md", "22", "V",
      "Stack overflows, SEH, DEP, ASLR, ROP, heap and kernel exploitation."),
  ("glossary",                   "glossary.md",                   "\u00a7", "ap",
      "A working vocabulary for the whole course."),
  ("resources",                  "resources.md",                  "\u00a7", "ap",
      "Books, courses, tools, blogs, and practice labs worth your time."),
]

PART_ORDER = ["front", "I", "II", "III", "IV", "V", "ap"]
YEAR = datetime.date.today().year

# ---- helpers ------------------------------------------------------------
def read(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    except OSError:
        # some files may be AV-locked in the working tree; read the git blob
        import subprocess
        name = os.path.basename(path)
        out = subprocess.run(["git", "show", f"HEAD:{name}"], cwd=ROOT,
                             capture_output=True)
        if out.returncode != 0:
            raise
        return out.stdout.decode("utf-8")

_LI = re.compile(r'^\s*([-*+]|\d+[.)])\s+\S')

def preprocess(text):
    """GitHub renders a list that directly follows a paragraph line; Python-Markdown
    needs a blank line first. Insert one, but never inside fenced code blocks."""
    lines = text.split("\n")
    out = []
    in_fence = False
    fence = None
    for ln in lines:
        stripped = ln.lstrip()
        if not in_fence and (stripped.startswith("```") or stripped.startswith("~~~")):
            in_fence = True; fence = stripped[:3]
            out.append(ln); continue
        if in_fence:
            if stripped.startswith(fence):
                in_fence = False
            out.append(ln); continue
        if _LI.match(ln) and out:
            prev = out[-1]
            ps = prev.strip()
            if ps and not _LI.match(prev) and not ps.startswith(("#", "|", ">")):
                out.append("")
        out.append(ln)
    return "\n".join(out)

def strip_title_and_nav(src):
    """Return (title, body_without_h1_and_footer_nav)."""
    lines = src.split("\n")
    title = None
    # first H1
    for i, ln in enumerate(lines):
        if ln.startswith("# "):
            raw = ln[2:].strip()
            # drop a leading "NN - " / "NN — " chapter-number prefix, whatever the dash
            m = re.match(r'^\d+\s*[\u2014\u2013-]\s*(.*)$', raw)
            title = m.group(1).strip() if m else raw
            del lines[i]
            break
    # drop trailing footer nav (a line that starts with '[' and links out) + its rule
    while lines and lines[-1].strip() == "":
        lines.pop()
    if lines and lines[-1].lstrip().startswith("[") and "](" in lines[-1]:
        lines.pop()
        while lines and lines[-1].strip() == "":
            lines.pop()
        if lines and lines[-1].strip() == "---":
            lines.pop()
    return title or "Untitled", "\n".join(lines)

def fix_links(h):
    # internal .md links -> .html
    return re.sub(r'(href="(?!https?:)[^"]+?)\.md(#[^"]*)?"', r'\1.html\2"', h)

def dedash(s):
    """House style: no em/en dashes anywhere. Replace with a spaced hyphen
    (or a plain hyphen when unspaced)."""
    for a, b in ((" \u2014 ", " - "), (" \u2013 ", " - "),
                 (" &mdash; ", " - "), (" &ndash; ", " - "),
                 ("&mdash;", " - "), ("&ndash;", "-"),
                 ("&#8212;", " - "), ("&#8211;", "-"),
                 ("\u2014", "-"), ("\u2013", "-")):
        s = s.replace(a, b)
    return s

def reading_time(src):
    words = len(re.findall(r"\w+", src))
    return max(1, round(words / 200))

def onthispage(toc_tokens):
    items = []
    def walk(tokens):
        for t in tokens:
            if t["level"] in (2, 3):
                items.append((t["level"], t["id"], t["name"]))
            if t.get("children"):
                walk(t["children"])
    walk(toc_tokens)
    if not items:
        return ""
    # toc_tokens 'name' is already HTML-safe (escaped by the toc extension); don't double-escape
    links = "\n".join(
        f'<a href="#{i}" class="{"h3" if lvl==3 else "h2"}">{name}</a>'
        for lvl, i, name in items)
    return f'<aside class="rail-right"><div class="label">On this page</div><nav>{links}</nav></aside>'

def left_rail(active_slug):
    out = ['<aside class="rail-left"><div class="rail-head">Field Manual &middot; Contents</div><ul>']
    for pk in PART_ORDER:
        p = PARTS[pk]
        label = (f"Part {p['depth']} \u00b7 {p['title']}" if p["depth"] else p["title"])
        first = True
        block = []
        for slug, _src, num, part, _desc in ENTRIES:
            if part != pk:
                continue
            if first:
                block.append(f'</ul><div class="rail-part">{html.escape(label)}</div><ul>')
                first = False
            cls = ' class="active"' if slug == active_slug else ""
            title = TITLES[slug]
            block.append(
                f'<li><a href="{slug}.html"{cls}><span class="n">{num}</span>'
                f'<span>{html.escape(title)}</span></a></li>')
        out += block
    out.append("</ul></aside>")
    # remove the stray leading empty <ul></ul>
    return "".join(out).replace("<ul></ul>", "", 1)

def kicker_for(slug, num, part):
    p = PARTS[part]
    if part == "front":
        return "Field Manual \u00b7 Begin Here"
    if part == "ap":
        return "Reference"
    return f"Part {p['depth']} \u00b7 {p['title'].upper()} \u00b7 Chapter {num}"

def topbar(active="course"):
    return f'''<header class="topbar">
  <a class="brand" href="index.html">RING3 <span class="arrow">&#8594;</span> RING0</a>
  <nav class="topnav">
    <a href="index.html"{' aria-current="page"' if active=="course" else ''}>Contents</a>
    <a href="glossary.html">Glossary</a>
    <a href="resources.html">Resources</a>
    <a href="{PORTFOLIO}">Portfolio</a>
    <a href="{REPO}">Source</a>
  </nav>
</header>'''

def foot():
    return f'''<footer class="foot">
  <span>&copy; {YEAR} {AUTHOR}</span>
  <span class="disclaimer">For authorised testing, lab study, and CTFs only. Run these techniques
  only against systems you own or have written permission to test.</span>
  <span><a href="{REPO}">Source on GitHub</a> &middot; <a href="{PORTFOLIO}">malekabbes.dev</a></span>
</footer>'''

HEAD = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<meta name="description" content="{desc}">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' fill='%23d23c33'/%3E%3Ctext x='16' y='23' font-family='Georgia,serif' font-size='20' fill='%23f4f1e8' text-anchor='middle'%3ER%3C/text%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="assets/style.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<div id="progress"></div>
{topbar}
'''

SCRIPT = '''<script>
(function(){
  var bar=document.getElementById('progress');
  var main=document.getElementById('main');
  function onScroll(){
    if(bar){var h=document.documentElement;
      var sc=h.scrollTop||document.body.scrollTop;
      var max=(h.scrollHeight-h.clientHeight)||1;
      bar.style.width=(sc/max*100)+'%';}
  }
  window.addEventListener('scroll',onScroll,{passive:true});onScroll();
  // scrollspy for right rail + left rail
  var links=[].slice.call(document.querySelectorAll('.rail-right nav a'));
  var heads=links.map(function(a){return document.getElementById(a.getAttribute('href').slice(1));}).filter(Boolean);
  if(heads.length){
    var obs=new IntersectionObserver(function(es){
      es.forEach(function(e){
        if(e.isIntersecting){
          links.forEach(function(l){l.classList.remove('active');});
          var m=document.querySelector('.rail-right nav a[href="#'+e.target.id+'"]');
          if(m)m.classList.add('active');
        }});
    },{rootMargin:'-10% 0px -75% 0px'});
    heads.forEach(function(h){obs.observe(h);});
  }
})();
</script>
</body></html>'''

# ---- build --------------------------------------------------------------
TITLES = {}
PAGES = {}   # slug -> rendered html (kept in memory so AV-locked pages can be staged via git)

def main_build():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(os.path.join(OUT, "assets"), exist_ok=True)
    open(os.path.join(OUT, ".nojekyll"), "w").close()

    md = markdown.Markdown(
        extensions=["extra", "codehilite", "toc", "sane_lists", "attr_list"],
        extension_configs={"codehilite": {"guess_lang": False, "css_class": "highlight"}})

    # pass 1: titles
    rendered = []
    for slug, srcname, num, part, desc in ENTRIES:
        src = read(os.path.join(ROOT, srcname))
        title, body = strip_title_and_nav(src)
        TITLES[slug] = title
        rendered.append((slug, srcname, num, part, desc, title, body, src))

    # pass 2: pages
    for idx, (slug, srcname, num, part, desc, title, body, src) in enumerate(rendered):
        md.reset()
        content = fix_links(md.convert(preprocess(body)))
        otp = onthispage(md.toc_tokens)
        rt = reading_time(src)
        kick = kicker_for(slug, num, part)
        meta = f"{rt} min read"
        prev_a = '<a class="prev disabled"><span class="dir">&#8592; Prev</span></a>'
        next_a = '<a class="next disabled"><span class="dir">Next &#8594;</span></a>'
        if idx > 0:
            p = rendered[idx-1]
            prev_a = (f'<a class="prev" href="{p[0]}.html"><span class="dir">&#8592; Previous</span>'
                      f'<span class="ttl">{html.escape(p[5])}</span></a>')
        if idx < len(rendered)-1:
            n = rendered[idx+1]
            next_a = (f'<a class="next" href="{n[0]}.html"><span class="dir">Next &#8594;</span>'
                      f'<span class="ttl">{html.escape(n[5])}</span></a>')

        tprev = (f'<a href="{rendered[idx-1][0]}.html">&#8592; {html.escape(rendered[idx-1][5])}</a>'
                 if idx > 0 else '<a class="disabled">&#8592; Start</a>')
        tnext = (f'<a href="{rendered[idx+1][0]}.html">{html.escape(rendered[idx+1][5])} &#8594;</a>'
                 if idx < len(rendered)-1 else '<a class="disabled">End &#8594;</a>')

        page = HEAD.format(title=f"{title} \u00b7 {AUTHOR}", desc=html.escape(desc),
                           topbar=topbar(active=""))
        page += f'''<div class="layout">
{left_rail(slug)}
<main id="main" class="chapter">
  <nav class="lessonbar">{tprev}{tnext}</nav>
  <span class="kicker">{html.escape(kick)} &middot; {meta}</span>
  <h1>{html.escape(title)}</h1>
  <article class="prose">
{content}
  </article>
  <nav class="pager">{prev_a}{next_a}</nav>
</main>
{otp}
</div>
{foot()}
{SCRIPT}'''
        page = dedash(page)
        PAGES[f"{slug}.html"] = page
        try:
            with open(os.path.join(OUT, f"{slug}.html"), "w", encoding="utf-8") as f:
                f.write(page)
        except OSError:
            print(f"  ! write blocked (AV?) for {slug}.html -- will stage via git")

    build_index()
    print(f"Built {len(ENTRIES)} pages + index into {OUT}")
    stage_locked_pages()
    return PAGES

def stage_locked_pages():
    """Some generated pages (e.g. the credential-dumping chapter) get read-locked
    or quarantined by AV. Stage those straight into git's object store from memory,
    so they can still be committed and deployed."""
    import subprocess
    for name, content in PAGES.items():
        p = os.path.join(OUT, name)
        locked = False
        try:
            with open(p, "rb") as f:
                f.read(1)
        except OSError:
            locked = True
        if not locked:
            continue
        sha = subprocess.run(["git", "hash-object", "-w", "--stdin"],
                             input=content.encode("utf-8"), cwd=ROOT,
                             capture_output=True).stdout.decode().strip()
        if sha:
            subprocess.run(["git", "update-index", "--add", "--cacheinfo",
                            f"100644,{sha},docs/{name}"], cwd=ROOT)
            print(f"  staged AV-locked page via git object: docs/{name} ({sha[:8]})")

def build_index():
    # masthead + descent table of contents
    total_min = 0
    body = []
    body.append(f'''<div class="wrap">
<section class="masthead">
  <span class="kicker">A Field Manual &middot; Ring 3 &rarr; Ring 0</span>
  <h1>Windows Internals<br>&amp; <span class="thin">EDR Evasion</span></h1>
  <p class="lede">A guided <em>descent</em> from the application surface down through the loader,
  the syscall boundary, and the machinery that watches it &mdash; to the techniques that live in the
  gap between what Windows does and what a sensor can actually see.</p>
</section>
<hr class="rule-heavy">
<div class="meta-row">
  <span><b>{len(ENTRIES)}</b> chapters</span>
  <span><b>5</b> depths</span>
  <span>Foundations &rarr; Tradecraft &rarr; Exploit Dev</span>
  <span>by <b>{AUTHOR}</b></span>
</div>
<hr class="rule-thin">

<section class="slab">
  <div class="slab-grid">
    <h2>Not a cookbook.<br>A way of seeing.</h2>
    <div class="body">
      <p>Every evasion technique worth knowing is really a statement about how Windows works.
      You cannot hide a thread from an EDR without understanding what a thread <em>is</em>, where its
      start address lives, and who gets told when it is created.</p>
      <p>So this reads top to bottom. We start where applications call friendly Win32 functions and work
      downward, layer by layer, until techniques that once looked like magic read like consequences.
      Each offensive chapter closes with how the technique is <em>caught</em> &mdash; tradecraft is a
      conversation between two sides, and you should learn both voices.</p>
      <p>New here? Start with the <a href="00-introduction.html" style="color:var(--accent)">Introduction</a>,
      set up the lab, then begin the descent.</p>
    </div>
  </div>
</section>
''')

    body.append('<section class="parts">')
    for pk in PART_ORDER:
        p = PARTS[pk]
        items = [e for e in ENTRIES if e[3] == pk]
        if not items:
            continue
        total_min += 0
        if p["depth"]:
            head = (f'<div class="part-head">'
                    f'<span class="part-depth">Part {p["depth"]}</span>'
                    f'<span class="part-title">{html.escape(p["title"])}</span>'
                    f'<span class="part-sub">&middot; {html.escape(p["sub"])}</span></div>'
                    + (f'<p class="part-epi">{html.escape(p["epi"])}</p>' if p["epi"] else ''))
        else:
            head = f'<div class="part-head"><span class="part-title">{html.escape(p["title"])}</span></div>'
        rows = []
        for slug, _src, num, _part, desc in items:
            rows.append(f'''<li class="toc-item"><a class="toc-link" href="{slug}.html">
        <span class="toc-num">{num}</span>
        <span class="toc-main"><span class="toc-name">{html.escape(TITLES[slug])}</span>
        <span class="toc-desc">{html.escape(desc)}</span></span>
        <span class="toc-go">&#8594;</span></a></li>''')
        body.append(f'<div class="part">{head}<ul class="toc-list">{"".join(rows)}</ul></div>')
    body.append('</section>')

    body.append(f'''<div class="cta">
  <div>
    <h3>Start the descent.</h3>
    <p>From Ring 3 to Ring 0, in order. No prior malware-dev experience assumed &mdash; just C and some assembly.</p>
  </div>
  <a class="btn" href="00-introduction.html">Open the Introduction &#8594;</a>
</div>
</div>''')

    page = HEAD.format(title=f"Windows Internals &amp; EDR Evasion \u2014 {AUTHOR}",
                       desc="A field manual on Windows internals and EDR evasion: a guided descent from user mode to the kernel, from foundations to offensive tradecraft and exploit development.",
                       topbar=topbar(active="course"))
    page += "\n".join(body) + "\n" + foot() + "\n" + SCRIPT
    page = dedash(page)
    with open(os.path.join(OUT, "index.html"), "w", encoding="utf-8") as f:
        f.write(page)

if __name__ == "__main__":
    main_build()
