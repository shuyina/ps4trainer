import os
import re
import json
import xml.etree.ElementTree as ET
from datetime import datetime

CHEATS_DIR = "cheats"
MANIFEST_PATH = os.path.join(CHEATS_DIR, "manifest.json")
APPCACHE_PATH = "trainer.appcache"

def norm_ver(v: str) -> str:
    v = (v or "01.00").strip().lstrip("vV")
    if re.match(r"^\d\.\d+$", v):
        v = "0" + v
    return v

def decode_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16", "utf-16-le", "latin-1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return ""

def parse_meta(filepath: str, rel_path: str):
    ext = os.path.splitext(filepath)[1].lstrip(".").upper()
    m = re.search(r"((?:CUSA|PPSA)\d{5})[_-]v?([0-9.]+)", os.path.basename(filepath), re.I)
    cid = m.group(1).upper() if m else "CUSA00000"
    ver = norm_ver(m.group(2)) if m else "01.00"
    name, credits, process = cid, "", "eboot.bin"

    try:
        with open(filepath, "rb") as f:
            text = decode_bytes(f.read()).strip()

        if ext == "JSON" or text.startswith("{"):
            data = json.loads(text)
            cid = (data.get("id") or cid).upper()
            ver = norm_ver(data.get("version") or ver)
            name = data.get("name") or name
            process = data.get("process") or process
            cr = data.get("credits") or ""
            credits = ", ".join(cr) if isinstance(cr, list) else str(cr)

        elif text.startswith("<"):
            root = ET.fromstring(text)
            cid = (root.attrib.get("Cusa") or cid).upper()
            ver = norm_ver(root.attrib.get("Version") or ver)
            name = root.attrib.get("Game") or name
            process = root.attrib.get("Process") or process
            credits = root.attrib.get("Moder") or ""
    except Exception as e:
        print(f"[WARN] Metadata fallback untuk {rel_path}: {e}")

    return {
        "path": rel_path.replace("\\", "/"),
        "id": cid,
        "name": name,
        "version": ver,
        "process": process,
        "format": ext,
        "credits": credits
    }

def main():
    os.makedirs(CHEATS_DIR, exist_ok=True)
    entries = []

    for root_dir, _, files in os.walk(CHEATS_DIR):
        for fname in sorted(files):
            if not fname.lower().endswith((".json", ".shn", ".mc4")):
                continue
            full = os.path.join(root_dir, fname)
            rel = os.path.relpath(full, CHEATS_DIR)
            entries.append(parse_meta(full, rel))

    today = datetime.now().strftime("%d.%m.%Y")
    manifest = {"updated": today, "count": len(entries), "files": entries}

    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    # Jana trainer.appcache sekali untuk keserasian browser dalaman PS4 (HTTP host)
    with open(APPCACHE_PATH, "w", encoding="utf-8") as f:
        f.write(f"CACHE MANIFEST\n# Updated {today} ({len(entries)} files)\n\nCACHE:\nindex.html\ncheats/manifest.json\n")
        for item in entries:
            f.write(f"cheats/{item['path']}\n")
        f.write("\nNETWORK:\n*\n")

    print(f"Siap! {len(entries)} fail diindeks ke {MANIFEST_PATH} dan {APPCACHE_PATH}.")

if __name__ == "__main__":
    main()