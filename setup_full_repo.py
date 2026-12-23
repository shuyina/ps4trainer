import os
import re
import hmac
import json
import shutil
import hashlib
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

CHEATS_DIR = "cheats"
COVERS_DIR = "covers"
PAYLOADS_DIR = "payloads"
MANIFEST_PATH = os.path.join(CHEATS_DIR, "manifest.json")
APPCACHE_PATH = "trainer.appcache"

# Set True jika mahu masukkan semua gambar cover ke dalam trainer.appcache.
# Nota: Browser WebKit PS4 mempunyai had saiz AppCache sekitar ~50-100MB.
# Jika koleksi kau melebihi ~1,500 gambar cover, kekalkan False supaya WebKit PS4 tak gagal cache cheat.
INCLUDE_COVERS_IN_APPCACHE = False

# URL rasmi Open-Source WebRTE (menyokong FW 5.05, 6.72, 7.00-11.00, 13.00)
WEBRTE_RELEASE_URL = "https://github.com/ap0calypse21/WebRTE/releases/latest/download/webrte.bin"
FW_LIST = ["505", "672", "702", "755", "900", "1100"]

# Kunci rasmi HMAC-SHA1 Sony PlayStation TMDB2 untuk metadata & cover CUSA
TMDB_KEY = bytes.fromhex(
    "F5DE66D2680E255B2DF79E74F890EBF349262F618BCAE2A9ACCDEE5156CE8DF2"
    "CDF2D48C71173CDC2594465B87405D197CF1AED3B7E9671EEB56CA6753C2E6B0"
)

HEADERS = {"User-Agent": "Mozilla/5.0 (PS4 Cyber Trainer Builder)"}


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


def http_get_bytes(url: str, timeout: int = 12) -> bytes:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def ensure_webrte_payloads():
    os.makedirs(PAYLOADS_DIR, exist_ok=True)
    master_bin = os.path.join(PAYLOADS_DIR, "webrte.bin")

    if not os.path.exists(master_bin):
        print(f"[1/4] Memuat turun WebRTE payload dari {WEBRTE_RELEASE_URL} ...")
        try:
            data = http_get_bytes(WEBRTE_RELEASE_URL, timeout=25)
            with open(master_bin, "wb") as f:
                f.write(data)
            print(f"      -> Berjaya simpan {master_bin} ({len(data)} bytes)")
        except Exception as e:
            print(f"      [!] Gagal muat turun webrte.bin automatik: {e}")
            print("          Sila letak fail webrte_900.bin / webrte_1100.bin secara manual dalam folder payloads/.")
            return

    # Salin ke setiap slot FW jika pengguna belum letak binari spesifik FW sendiri
    for fw in FW_LIST:
        target = os.path.join(PAYLOADS_DIR, f"webrte_{fw}.bin")
        if not os.path.exists(target):
            shutil.copyfile(master_bin, target)
    print("      -> Semua fail payloads/webrte_*.bin sedia.")


def fetch_sony_tmdb_cover_and_title(cusa: str):
    """Tarik gambar cover rasmi & nama rasmi game dari Sony TMDB2 untuk ID CUSA."""
    os.makedirs(COVERS_DIR, exist_ok=True)
    cover_path = os.path.join(COVERS_DIR, f"{cusa}.jpg")

    if not cusa.startswith("CUSA"):
        return cusa, None, os.path.exists(cover_path)

    title_id = f"{cusa}_00"
    digest = hmac.new(TMDB_KEY, title_id.encode("utf-8"), hashlib.sha1).hexdigest().upper()
    tmdb_url = f"https://tmdb.np.dl.playstation.net/tmdb2/{title_id}_{digest}/{title_id}.json"

    official_name = None
    try:
        raw_json = http_get_bytes(tmdb_url, timeout=10)
        info = json.loads(raw_json.decode("utf-8"))

        names = info.get("names") or []
        if names and isinstance(names, list):
            official_name = names[0].get("name")

        if not os.path.exists(cover_path):
            icons = info.get("icons") or []
            if icons and icons[0].get("icon"):
                img_bytes = http_get_bytes(icons[0]["icon"], timeout=12)
                with open(cover_path, "wb") as img_f:
                    img_f.write(img_bytes)
        return cusa, official_name, os.path.exists(cover_path)
    except Exception:
        return cusa, official_name, os.path.exists(cover_path)


def parse_cheat_meta(filepath: str, rel_path: str):
    ext = os.path.splitext(filepath)[1].lstrip(".").upper()
    m = re.search(r"((?:CUSA|PPSA)\d{5})[_-]v?([0-9.]+)", os.path.basename(filepath), re.I)
    cid = m.group(1).upper() if m else "CUSA00000"
    ver = norm_ver(m.group(2)) if m else "01.00"
    name, credits, process = cid, "", "eboot.bin"

    try:
        with open(filepath, "rb") as f:
            raw = f.read()
        text = decode_bytes(raw).strip()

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
    except Exception:
        pass

    return {
        "path": rel_path.replace("\\", "/"),
        "id": cid,
        "name": name,
        "version": ver,
        "process": process,
        "format": ext,
        "credits": credits,
    }


def main():
    os.makedirs(CHEATS_DIR, exist_ok=True)
    os.makedirs(COVERS_DIR, exist_ok=True)

    # 1. Sediakan WebRTE Payloads
    ensure_webrte_payloads()

    # 2. Imbas semua fail cheat (.json / .shn / .mc4)
    print(f"[2/4] Mengimbas fail cheat dalam folder '{CHEATS_DIR}/' ...")
    entries = []
    for root_dir, _, files in os.walk(CHEATS_DIR):
        for fname in sorted(files):
            if fname.lower() == "manifest.json":
                continue
            if not fname.lower().endswith((".json", ".shn", ".mc4")):
                continue
            full = os.path.join(root_dir, fname)
            rel = os.path.relpath(full, CHEATS_DIR)
            entries.append(parse_cheat_meta(full, rel))

    unique_ids = sorted({e["id"] for e in entries if e["id"] != "CUSA00000"})
    print(f"      -> Dijumpai {len(entries)} fail cheat merangkumi {len(unique_ids)} Title ID.")

    # 3. Auto-download gambar cover rasmi & nama game dari Sony TMDB2 (16 threads)
    print(f"[3/4] Memuat turun cover rasmi Sony TMDB2 ke '{COVERS_DIR}/' ...")
    tmdb_titles = {}
    ok_covers = 0
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [pool.submit(fetch_sony_tmdb_cover_and_title, cid) for cid in unique_ids]
        for idx, fut in enumerate(as_completed(futures), 1):
            cid, title, has_cover = fut.result()
            if title:
                tmdb_titles[cid] = title
            if has_cover:
                ok_covers += 1
            if idx % 50 == 0 or idx == len(unique_ids):
                print(f"      -> Progress Cover: {idx}/{len(unique_ids)} (Berjaya: {ok_covers})")

    # Lengkapkan nama game jika fail asal (cth: binari .mc4) tiada tajuk dalam metadata
    for e in entries:
        if (e["name"] == e["id"] or not e["name"]) and e["id"] in tmdb_titles:
            e["name"] = tmdb_titles[e["id"]]

    # 4. Bina cheats/manifest.json & trainer.appcache
    print("[4/4] Menjana cheats/manifest.json dan trainer.appcache ...")
    today = datetime.now().strftime("%d.%m.%Y")
    manifest = {"updated": today, "count": len(entries), "files": entries}

    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    cache_lines = [
        "CACHE MANIFEST",
        f"# Auto-generated {today} | Files: {len(entries)}",
        "",
        "CACHE:",
        "index.html",
    ]
    if os.path.exists("sw.js"):
        cache_lines.append("sw.js")
    cache_lines.append("cheats/manifest.json")

    # Masukkan hanya fail payload yang benar-benar wujud supaya tiada ralat 404 AppCache
    for fname in sorted(os.listdir(PAYLOADS_DIR)):
        if fname.endswith(".bin"):
            cache_lines.append(f"payloads/{fname}")

    # Masukkan semua fail cheat
    for item in entries:
        cache_lines.append(f"cheats/{item['path']}")

    # Pilihan: masukkan gambar cover jika koleksi kecil
    if INCLUDE_COVERS_IN_APPCACHE:
        for fname in sorted(os.listdir(COVERS_DIR)):
            if fname.lower().endswith((".jpg", ".png")):
                cache_lines.append(f"covers/{fname}")

    cache_lines.extend(["", "NETWORK:", "*", ""])

    with open(APPCACHE_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(cache_lines))

    print(f"\nSIAP SEPENUHNYA!")
    print(f" - Manifest : {MANIFEST_PATH} ({len(entries)} cheat)")
    print(f" - AppCache : {APPCACHE_PATH} ({len(cache_lines)} baris)")
    print(f" - Covers   : {ok_covers} gambar dalam '{COVERS_DIR}/'")
    print(f" - Payloads : tersedia dalam '{PAYLOADS_DIR}/'")


if __name__ == "__main__":
    main()