import os, re
from pathlib import Path

root = Path(".")
print("=== 1. STRUKTUR FOLDER WEBKITTY ===")
for base in ["webkittyjb", "webkittyjb/include", "webkittyjb/include/js", "webkittyjb/include/payloads"]:
    p = root / base
    if p.exists():
        items = sorted(x.name + ("/" if x.is_dir() else "") for x in p.iterdir())
        print(f"{base}: {items}")
    else:
        print(f"{base}: [TIADA]")

print("\n=== 2. SEMAK RUJUKAN ./includes/ (SALAH EJA?) ===")
for ext in ("*.html", "*.js"):
    for f in root.rglob(ext):
        if "node_modules" in f.parts:
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        hits = re.findall(r"""['"](\./)?includes/[^'"]+['"]""", txt)
        if hits or "includes/" in txt:
            lines = [
                (i + 1, line.strip())
                for i, line in enumerate(txt.splitlines())
                if "includes/" in line
            ]
            if lines:
                print(f"\n[{f}]")
                for ln, content in lines[:15]:
                    print(f"  L{ln}: {content}")

print("\n=== 3. SEMAK PATH PAYLOAD DALAM payloadsList.js ===")
pl = root / "webkittyjb/include/js/payloadsList.js"
if pl.exists():
    txt = pl.read_text(encoding="utf-8", errors="ignore")
    for m in re.findall(r"""['"](\./include[^'"]+\.(?:bin|elf))['"]""", txt, re.I):
        target = root / "webkittyjb" / m[2:]
        if not target.exists():
            print(f"  [MISSING] {m} -> {target}")