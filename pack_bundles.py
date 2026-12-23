import os
import re
import json
import base64
import xml.etree.ElementTree as ET
from datetime import datetime

CHEATS_DIR = "cheats"
BUNDLES_DIR = "bundles"
PAYLOADS_DIR = "payloads"
MANIFEST_PATH = os.path.join(CHEATS_DIR, "manifest.json")
APPCACHE_PATH = "trainer.appcache"
NUM_SHARDS = 10


def norm_ver(v: str) -> str:
    v = str(v or "01.00").strip().lstrip("vV")
    if re.match(r"^\d\.\d+$", v):
        v = "0" + v
    return v


def decode_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if len(raw) >= 4 and raw[1] == 0 and raw[3] == 0:
        return raw.decode("utf-16-le", errors="replace")
    if len(raw) >= 4 and raw[0] == 0 and raw[2] == 0:
        return raw.decode("utf-16-be", errors="replace")
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return ""


def clean_xml(s: str) -> str:
    s = re.sub(r"<\?xml[^>]*\?>", "", s, flags=re.I).strip()
    end_idx = s.rfind("</Trainer>")
    if end_idx != -1:
        s = s[: end_idx + len("</Trainer>")]
    s = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", s)
    return s


def clean_hex(val: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", str(val or ""))


def parse_full_cheat(filepath: str, known_names: dict):
    fname = os.path.basename(filepath)
    ext = os.path.splitext(fname)[1].lstrip(".").upper()
    m = re.search(r"((?:CUSA|PPSA)\d{5})[_-]v?([0-9.]+)", fname, re.I)
    fb_id = m.group(1).upper() if m else "CUSA00000"
    fb_ver = norm_ver(m.group(2)) if m else "01.00"

    with open(filepath, "rb") as f:
        raw = f.read()
    text = decode_bytes(raw).strip()

    # 1. JSON (GoldHEN / PS4Trainer)
    if ext == "JSON" or text.startswith("{"):
        clean_j = re.sub(r",\s*([\]}])", r"\1", text)
        data = json.loads(clean_j)
        cid = str(data.get("id") or fb_id).upper()
        ver = norm_ver(data.get("version") or fb_ver)
        cr = data.get("credits") or ""
        credits = ", ".join(str(x) for x in cr) if isinstance(cr, list) else str(cr)

        mods = []
        for mod in data.get("mods") or []:
            mem_list = []
            for mem in mod.get("memory") or []:
                try:
                    sec = int(mem.get("section") or 0)
                except Exception:
                    sec = 0
                off = re.sub(r"^0x", "", str(mem.get("offset") or "0").strip(), flags=re.I)
                mem_list.append({
                    "section": sec,
                    "offset": off,
                    "on": clean_hex(mem.get("on")),
                    "off": clean_hex(mem.get("off")),
                })
            mods.append({
                "name": str(mod.get("name") or "Unnamed Cheat"),
                "type": str(mod.get("type") or "checkbox"),
                "memory": mem_list,
            })

        name = data.get("name") or known_names.get(cid) or cid
        return {
            "key": f"{cid}_{ver}_JSON",
            "id": cid,
            "name": name,
            "version": ver,
            "process": str(data.get("process") or "eboot.bin"),
            "format": "JSON",
            "encryptedMc4": False,
            "credits": credits or "Unknown",
            "mods": mods,
        }

    # 2. SHN (XML) atau MC4 Base64-XML
    xml_candidate = text
    if not xml_candidate.lstrip().startswith("<"):
        try:
            b64_try = base64.b64decode(re.sub(r"\s+", "", text))
            dec_try = decode_bytes(b64_try).strip()
            if dec_try.startswith("<"):
                xml_candidate = dec_try
        except Exception:
            pass

    if xml_candidate.lstrip().startswith("<"):
        root = ET.fromstring(clean_xml(xml_candidate))
        cid = str(root.attrib.get("Cusa") or fb_id).upper()
        ver = norm_ver(root.attrib.get("Version") or fb_ver)
        name = root.attrib.get("Game") or known_names.get(cid) or cid
        process = root.attrib.get("Process") or "eboot.bin"
        credits = root.attrib.get("Moder") or "Unknown"

        mods = []
        for ch in root.findall("Cheat"):
            mem_list = []
            for cl in ch.findall("Cheatline"):
                try:
                    sec = int((cl.findtext("Section") or "0").strip())
                except Exception:
                    sec = 0
                off = re.sub(r"^0x", "", (cl.findtext("Offset") or "0").strip(), flags=re.I)
                mem_list.append({
                    "section": sec,
                    "offset": off,
                    "on": clean_hex(cl.findtext("ValueOn")),
                    "off": clean_hex(cl.findtext("ValueOff")),
                })
            mods.append({
                "name": ch.attrib.get("Text") or "Unnamed Cheat",
                "type": "checkbox",
                "memory": mem_list,
            })

        return {
            "key": f"{cid}_{ver}_{ext}",
            "id": cid,
            "name": name,
            "version": ver,
            "process": process,
            "format": ext,
            "encryptedMc4": False,
            "credits": credits,
            "mods": mods,
        }

    # 3. Binary AES Encrypted MC4
    return {
        "key": f"{fb_id}_{fb_ver}_MC4",
        "id": fb_id,
        "name": known_names.get(fb_id) or fb_id,
        "version": fb_ver,
        "process": "eboot.bin",
        "format": "MC4",
        "encryptedMc4": True,
        "credits": "MC4 Binary",
        "mods": [],
    }


def main():
    os.makedirs(BUNDLES_DIR, exist_ok=True)

    # Guna semula nama rasmi Sony TMDB2 daripada manifest.json sedia ada
    known_names = {}
    if os.path.exists(MANIFEST_PATH):
        try:
            with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
                mf = json.load(f)
            for item in mf.get("files") or []:
                if item.get("id") and item.get("name") and item["name"] != item["id"]:
                    known_names[item["id"]] = item["name"]
        except Exception:
            pass

    print(f"[1/3] Membaca & memproses semua fail dalam '{CHEATS_DIR}/' ...")
    parsed_entries = []
    skipped = 0

    for root_dir, _, files in os.walk(CHEATS_DIR):
        for fname in sorted(files):
            if fname.lower() == "manifest.json":
                continue
            if not fname.lower().endswith((".json", ".shn", ".mc4")):
                continue
            full = os.path.join(root_dir, fname)
            try:
                entry = parse_full_cheat(full, known_names)
                if entry["id"] != "CUSA00000":
                    parsed_entries.append(entry)
            except Exception:
                skipped += 1

    # Kumpulkan mengikut Title ID & tetapkan shard 0..9
    all_ids = sorted({e["id"] for e in parsed_entries})
    id_to_shard = {cid: (idx % NUM_SHARDS) for idx, cid in enumerate(all_ids)}

    shards = [{} for _ in range(NUM_SHARDS)]
    games_index = {}

    for entry in parsed_entries:
        cid = entry["id"]
        ver = entry["version"]
        fmt = entry["format"]
        shard_idx = id_to_shard[cid]

        shards[shard_idx][entry["key"]] = entry

        if cid not in games_index:
            games_index[cid] = {
                "id": cid,
                "name": entry["name"],
                "shard": shard_idx,
                "versions": {},
            }
        if entry["name"] != cid and games_index[cid]["name"] == cid:
            games_index[cid]["name"] = entry["name"]

        v_map = games_index[cid]["versions"]
        if ver not in v_map:
            v_map[ver] = {"formats": [], "credits": entry["credits"]}
        if fmt not in v_map[ver]["formats"]:
            v_map[ver]["formats"].append(fmt)
        if entry["credits"] and entry["credits"] not in ("Unknown", "MC4 Binary"):
            v_map[ver]["credits"] = entry["credits"]

    print(f"[2/3] Menulis {NUM_SHARDS} fail shard ke dalam '{BUNDLES_DIR}/' ...")
    for i in range(NUM_SHARDS):
        shard_file = os.path.join(BUNDLES_DIR, f"cheats_{i:02d}.json")
        with open(shard_file, "w", encoding="utf-8") as f:
            json.dump(shards[i], f, ensure_ascii=False, separators=(",", ":"))

    today = datetime.now().strftime("%d.%m.%Y")
    meta = {
        "updated": today,
        "shards": NUM_SHARDS,
        "total_files": len(parsed_entries),
        "games": [games_index[cid] for cid in all_ids],
    }
    meta_path = os.path.join(BUNDLES_DIR, "index_meta.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, separators=(",", ":"))

    print("[3/3] Mengemas kini trainer.appcache supaya ringan & pantas untuk PS4 ...")
    appcache_lines = [
        "CACHE MANIFEST",
        f"# PS4 Cyber Trainer Bundled Cache - {today} ({len(parsed_entries)} cheats)",
        "",
        "CACHE:",
        "index.html",
        "sw.js",
        "bundles/index_meta.json",
    ]
    for i in range(NUM_SHARDS):
        appcache_lines.append(f"bundles/cheats_{i:02d}.json")

    if os.path.exists(PAYLOADS_DIR):
        for fname in sorted(os.listdir(PAYLOADS_DIR)):
            if fname.endswith(".bin"):
                appcache_lines.append(f"payloads/{fname}")

    appcache_lines.extend(["", "NETWORK:", "*", ""])
    with open(APPCACHE_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(appcache_lines))

    print("\nSIAP BUNDLE!")
    print(f" - Game Diindeks : {len(all_ids)} Title ID")
    print(f" - Fail Diproses : {len(parsed_entries)} cheat (Skip rosak: {skipped})")
    print(f" - AppCache Baru : {len(appcache_lines)} baris sahaja (daripada 11,689 baris!)")


if __name__ == "__main__":
    main()