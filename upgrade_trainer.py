import os
import re
import json
import base64
import shutil
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

CHEATS_DIR = "cheats"
COVERS_DIR = "covers"
BUNDLES_DIR = "bundles"
PAYLOADS_DIR = "payloads"
MANIFEST_PATH = os.path.join(CHEATS_DIR, "manifest.json")
APPCACHE_PATH = "trainer.appcache"
NUM_SHARDS = 10

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}


def norm_ver(v: str) -> str:
    v = str(v or "01.00").strip().lstrip("vV")
    if re.match(r"^\d\.\d+$", v):
        v = "0" + v
    return v


def clean_title_search(name: str) -> str:
    s = re.sub(r"[™®©]", "", name or "")
    s = re.sub(r"\s*\((?:PS4|PS5|PlayStation.*?)\)\s*", " ", s, flags=re.I)
    return re.sub(r"\s+", " ", s).strip()


def norm_title_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", clean_title_search(name).lower())


def is_valid_image(path: str) -> bool:
    if not os.path.exists(path) or os.path.getsize(path) < 1500:
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(12)
        return (
            head.startswith(b"\xff\xd8\xff")
            or head.startswith(b"\x89PNG")
            or b"WEBP" in head
        )
    except Exception:
        return False


def is_valid_img_bytes(data: bytes) -> bool:
    if not data or len(data) < 1500:
        return False
    return (
        data.startswith(b"\xff\xd8\xff")
        or data.startswith(b"\x89PNG")
        or b"WEBP" in data[:16]
    )


def http_get(url: str, timeout: int = 10) -> bytes:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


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
    s = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&", s)
    return s


def clean_hex(val: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", str(val or ""))


def parse_full_cheat(filepath: str, seq_idx: int, known_names: dict):
    fname = os.path.basename(filepath)
    ext = os.path.splitext(fname)[1].lstrip(".").upper()
    m = re.search(r"((?:CUSA|PPSA)\d{5})[_-]v?([0-9.]+)", fname, re.I)
    fb_id = m.group(1).upper() if m else "CUSA00000"
    fb_ver = norm_ver(m.group(2)) if m else "01.00"

    with open(filepath, "rb") as f:
        raw = f.read()
    text = decode_bytes(raw).strip()

    # 1. JSON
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
            "key": f"{cid}_{ver}_JSON_{seq_idx}",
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
            "key": f"{cid}_{ver}_{ext}_{seq_idx}",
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
        "key": f"{fb_id}_{fb_ver}_MC4_{seq_idx}",
        "id": fb_id,
        "name": known_names.get(fb_id) or fb_id,
        "version": fb_ver,
        "process": "eboot.bin",
        "format": "MC4",
        "encryptedMc4": True,
        "credits": "MC4 Binary",
        "mods": [],
    }


def fetch_missing_cover_and_name(cid: str, current_name: str):
    """Multi-source fallback untuk PPSA (PS5) dan CUSA3xxxx+ yang tiada di TMDB2 lama."""
    cover_path = os.path.join(COVERS_DIR, f"{cid}.jpg")
    resolved_name = current_name if (current_name and current_name != cid) else None

    # A. Cuba SerialStation API untuk dapatkan tajuk rasmi jika fail .mc4 tiada nama game
    if not resolved_name and len(cid) == 9:
        hyphen_id = f"{cid[:4]}-{cid[4:]}"
        try:
            raw = http_get(f"https://api.serialstation.com/v1/title-ids/{hyphen_id}", timeout=7)
            info = json.loads(raw.decode("utf-8", errors="ignore"))
            resolved_name = info.get("name") or (info.get("game") or {}).get("name")
        except Exception:
            pass

    if is_valid_image(cover_path):
        return cid, resolved_name, True

    # B. Cuba ps4trainer mirror (untuk CUSA lama yang terlepas)
    if cid.startswith("CUSA"):
        try:
            img = http_get(f"http://ps4trainer.com/Trainer/img/{cid}.jpg", timeout=6)
            if is_valid_img_bytes(img):
                with open(cover_path, "wb") as f:
                    f.write(img)
                return cid, resolved_name, True
        except Exception:
            pass

    search_term = clean_title_search(resolved_name or "")
    if not search_term or search_term.upper() == cid:
        return cid, resolved_name, False

    # C. Cuba carian PlayStation Store rasmi (image.api.playstation.com/vulcan/...)
    try:
        q = urllib.parse.quote(search_term)
        html = http_get(f"https://store.playstation.com/en-us/search/{q}", timeout=9).decode("utf-8", errors="ignore")
        vulcan_urls = re.findall(
            r"https://image\.api\.playstation\.com/vulcan/[^\s\"'<>]+?\.(?:png|jpg|jpeg)",
            html,
            flags=re.I,
        )
        if vulcan_urls:
            # Pilih ikon/master art pertama dan minta saiz kompak 320px supaya ringan
            img_url = vulcan_urls[0] + "?w=320&thumb=false"
            img = http_get(img_url, timeout=9)
            if is_valid_img_bytes(img):
                with open(cover_path, "wb") as f:
                    f.write(img)
                return cid, resolved_name, True
    except Exception:
        pass

    # D. Cuba Steam Store Search API (tanpa API key, poster menegak 600x900)
    try:
        q = urllib.parse.quote(search_term)
        s_raw = http_get(
            f"https://store.steampowered.com/api/storesearch/?term={q}&l=english&cc=US",
            timeout=8,
        )
        s_data = json.loads(s_raw.decode("utf-8", errors="ignore"))
        items = s_data.get("items") or []
        if items:
            appid = items[0].get("id")
            if appid:
                for art_name in ("library_600x900.jpg", "header.jpg"):
                    try:
                        img = http_get(
                            f"https://cdn.cloudflare.steamstatic.com/steam/apps/{appid}/{art_name}",
                            timeout=7,
                        )
                        if is_valid_img_bytes(img):
                            with open(cover_path, "wb") as f:
                                f.write(img)
                            return cid, resolved_name, True
                    except Exception:
                        continue
    except Exception:
        pass

    return cid, resolved_name, False


def main():
    os.makedirs(COVERS_DIR, exist_ok=True)
    os.makedirs(BUNDLES_DIR, exist_ok=True)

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

    print(f"[1/4] Mengimbas semua fail cheat dalam '{CHEATS_DIR}/' (tanpa menimpa fail berbilang creator) ...")
    parsed_entries = []
    skipped = 0
    seq = 0

    for root_dir, _, files in os.walk(CHEATS_DIR):
        for fname in sorted(files):
            if fname.lower() == "manifest.json":
                continue
            if not fname.lower().endswith((".json", ".shn", ".mc4")):
                continue
            full = os.path.join(root_dir, fname)
            try:
                entry = parse_full_cheat(full, seq, known_names)
                if entry["id"] != "CUSA00000":
                    parsed_entries.append(entry)
                    seq += 1
                    if entry["name"] != entry["id"]:
                        known_names[entry["id"]] = entry["name"]
            except Exception:
                skipped += 1

    all_ids = sorted({e["id"] for e in parsed_entries})

    # Lapisan 1: Kongsi cover tempatan antara CUSA & PPSA yang mempunyai tajuk game yang sama
    title_to_existing_cover = {}
    for cid in all_ids:
        cpath = os.path.join(COVERS_DIR, f"{cid}.jpg")
        tname = known_names.get(cid, "")
        tkey = norm_title_key(tname)
        if tkey and tname != cid and is_valid_image(cpath):
            title_to_existing_cover[tkey] = cpath

    copied_local = 0
    still_missing = []
    for cid in all_ids:
        cpath = os.path.join(COVERS_DIR, f"{cid}.jpg")
        if is_valid_image(cpath):
            continue
        tname = known_names.get(cid, "")
        tkey = norm_title_key(tname)
        if tkey and tkey in title_to_existing_cover:
            shutil.copyfile(title_to_existing_cover[tkey], cpath)
            copied_local += 1
        else:
            still_missing.append(cid)

    print(f"      -> Cover disalin terus daripada ID kembar bertajuk sama: {copied_local}")
    print(f"[2/4] Mencari baki {len(still_missing)} cover (PS5 PPSA & CUSA baru) via SerialStation / PS Store / Steam ...")

    fetched_online = 0
    if still_missing:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {
                pool.submit(fetch_missing_cover_and_name, cid, known_names.get(cid, cid)): cid
                for cid in still_missing
            }
            for idx, fut in enumerate(as_completed(futs), 1):
                cid, new_title, got_cover = fut.result()
                if new_title and new_title != cid:
                    known_names[cid] = new_title
                if got_cover:
                    fetched_online += 1
                if idx % 40 == 0 or idx == len(still_missing):
                    print(f"      -> Progress Baki Cover: {idx}/{len(still_missing)} (Berjaya tarik baru: {fetched_online})")

    # Kedua: jalankan sekali lagi padanan tajuk tempatan selepas nama baru diperoleh dari SerialStation
    for cid in all_ids:
        cpath = os.path.join(COVERS_DIR, f"{cid}.jpg")
        tname = known_names.get(cid, "")
        tkey = norm_title_key(tname)
        if tkey and tname != cid and is_valid_image(cpath):
            title_to_existing_cover[tkey] = cpath

    for cid in all_ids:
        cpath = os.path.join(COVERS_DIR, f"{cid}.jpg")
        if not is_valid_image(cpath):
            tkey = norm_title_key(known_names.get(cid, ""))
            if tkey and tkey in title_to_existing_cover:
                shutil.copyfile(title_to_existing_cover[tkey], cpath)

    # Kemas kini nama game yang baru ditemui ke dalam entri cheat
    for e in parsed_entries:
        if e["name"] == e["id"] and e["id"] in known_names:
            e["name"] = known_names[e["id"]]

    # Kira statistik terperinci mengikut format, platform, dan jumlah cheat individu
    print(f"[3/4] Membina semula {NUM_SHARDS} shard bundle lengkap dengan telemetri format & cheat ...")
    id_to_shard = {cid: (idx % NUM_SHARDS) for idx, cid in enumerate(all_ids)}
    shards = [{} for _ in range(NUM_SHARDS)]
    games_index = {}

    fmt_stats = {
        "JSON": {"files": 0, "titles": set(), "cheats": 0},
        "SHN":  {"files": 0, "titles": set(), "cheats": 0},
        "MC4":  {"files": 0, "titles": set(), "cheats": 0, "readable": 0, "encrypted": 0},
    }

    total_individual_cheats = 0

    for entry in parsed_entries:
        cid = entry["id"]
        ver = entry["version"]
        fmt = entry["format"]
        mod_count = len(entry["mods"])
        total_individual_cheats += mod_count

        if fmt in fmt_stats:
            fmt_stats[fmt]["files"] += 1
            fmt_stats[fmt]["titles"].add(cid)
            fmt_stats[fmt]["cheats"] += mod_count
            if fmt == "MC4":
                if entry["encryptedMc4"]:
                    fmt_stats["MC4"]["encrypted"] += 1
                else:
                    fmt_stats["MC4"]["readable"] += 1

        shard_idx = id_to_shard[cid]
        shards[shard_idx][entry["key"]] = entry

        if cid not in games_index:
            has_cov = 1 if is_valid_image(os.path.join(COVERS_DIR, f"{cid}.jpg")) else 0
            games_index[cid] = {
                "id": cid,
                "name": entry["name"],
                "platform": "PS5" if cid.startswith("PPSA") else "PS4",
                "shard": shard_idx,
                "cover": has_cov,
                "versions": {},
            }
        if entry["name"] != cid and games_index[cid]["name"] == cid:
            games_index[cid]["name"] = entry["name"]

        v_map = games_index[cid]["versions"]
        if ver not in v_map:
            v_map[ver] = []
        v_map[ver].append({
            "k": entry["key"],
            "f": fmt,
            "c": entry["credits"],
            "m": mod_count,
            "e": 1 if entry["encryptedMc4"] else 0,
        })

    for i in range(NUM_SHARDS):
        shard_file = os.path.join(BUNDLES_DIR, f"cheats_{i:02d}.json")
        with open(shard_file, "w", encoding="utf-8") as f:
            json.dump(shards[i], f, ensure_ascii=False, separators=(",", ":"))

    ps4_count = sum(1 for g in games_index.values() if g["platform"] == "PS4")
    ps5_count = sum(1 for g in games_index.values() if g["platform"] == "PS5")
    cover_ready_count = sum(1 for g in games_index.values() if g["cover"] == 1)
    total_versions = sum(len(g["versions"]) for g in games_index.values())

    for k in fmt_stats:
        fmt_stats[k]["titles"] = len(fmt_stats[k]["titles"])

    today = datetime.now().strftime("%d.%m.%Y")
    stats_summary = {
        "games": len(all_ids),
        "ps4_games": ps4_count,
        "ps5_games": ps5_count,
        "covers": cover_ready_count,
        "versions": total_versions,
        "files": len(parsed_entries),
        "cheats": total_individual_cheats,
        "formats": fmt_stats,
    }

    meta = {
        "updated": today,
        "shards": NUM_SHARDS,
        "total_files": len(parsed_entries),
        "stats": stats_summary,
        "games": [games_index[cid] for cid in all_ids],
    }

    with open(os.path.join(BUNDLES_DIR, "index_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, separators=(",", ":"))

    print("[4/4] Mengemas kini trainer.appcache ...")
    appcache_lines = [
        "CACHE MANIFEST",
        f"# PS4 Cyber Trainer v2 - {today} ({len(parsed_entries)} files / {total_individual_cheats} cheats)",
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

    print("\n" + "=" * 58)
    print("LAPORAN PENUH KOLEKSI CHEAT KAU:")
    print("=" * 58)
    print(f" Jumlah Game (Title ID) : {len(all_ids):,}  (PS4 CUSA: {ps4_count:,} | PS5 PPSA: {ps5_count:,})")
    print(f" Gambar Cover Sedia     : {cover_ready_count:,} / {len(all_ids):,} ({cover_ready_count * 100 // max(1, len(all_ids))}%)")
    print(f" Jumlah Versi Unik      : {total_versions:,}")
    print(f" Jumlah Fail Cheat      : {len(parsed_entries):,}  (Rosak/Skip: {skipped})")
    print(f" Jumlah Kod Cheat (Mod) : {total_individual_cheats:,} pilihan cheat individu!")
    print("-" * 58)
    print(f" [JSON] -> {fmt_stats['JSON']['files']:,} fail | {fmt_stats['JSON']['titles']:,} game | {fmt_stats['JSON']['cheats']:,} kod cheat")
    print(f" [SHN]  -> {fmt_stats['SHN']['files']:,} fail | {fmt_stats['SHN']['titles']:,} game | {fmt_stats['SHN']['cheats']:,} kod cheat")
    print(
        f" [MC4]  -> {fmt_stats['MC4']['files']:,} fail | {fmt_stats['MC4']['titles']:,} game | "
        f"XML Terbuka: {fmt_stats['MC4']['readable']:,}, AES Encrypted: {fmt_stats['MC4']['encrypted']:,}"
    )
    print("=" * 58)


if __name__ == "__main__":
    main()