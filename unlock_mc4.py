import os
import re
import json
import base64
import shutil
import hashlib
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return dec.update(data) + dec.finalize()

    def aes_ecb_decrypt_block(block16: bytes, key: bytes) -> bytes:
        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return dec.update(block16) + dec.finalize()

except ImportError:
    try:
        from Crypto.Cipher import AES

        def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
            return AES.new(key, AES.MODE_CBC, iv).decrypt(data)

        def aes_ecb_decrypt_block(block16: bytes, key: bytes) -> bytes:
            return AES.new(key, AES.MODE_ECB).decrypt(block16)

    except ImportError:
        raise SystemExit(
            "Sila pasang modul AES dahulu dengan arahan:\n"
            "  pip install cryptography"
        )

CHEATS_DIR = "cheats"
COVERS_DIR = "covers"
BUNDLES_DIR = "bundles"
PAYLOADS_DIR = "payloads"
MANIFEST_PATH = os.path.join(CHEATS_DIR, "manifest.json")
META_PATH = os.path.join(BUNDLES_DIR, "index_meta.json")
APPCACHE_PATH = "trainer.appcache"
NUM_SHARDS = 10

HEADERS = {"User-Agent": "Mozilla/5.0 (PS4 Cyber Trainer MC4 Unlocker)"}

GITHUB_API_DIRS = [
    "https://api.github.com/repos/bucanero/save-decrypters/contents/mc4-cheat-decrypter",
    "https://api.github.com/repos/bucanero/save-decrypters/contents/mc4-cheat-decrypter/web",
    "https://api.github.com/repos/bucanero/save-decrypters/contents/common/web",
    "https://api.github.com/repos/ReverseTelnet/ps4_ps5_aio_cheat_converter/contents",
    "https://api.github.com/repos/notmaj0r/CheatRunner/contents/src/third_party/mc4",
]


def http_get_text(url: str, timeout: int = 12) -> str:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def norm_ver(v: str) -> str:
    v = str(v or "01.00").strip().lstrip("vV")
    if re.match(r"^\d\.\d+$", v):
        v = "0" + v
    return v


def norm_title_key(name: str) -> str:
    s = re.sub(r"[™®©]", "", name or "")
    s = re.sub(r"\s*\((?:PS4|PS5|PlayStation.*?)\)\s*", " ", s, flags=re.I)
    return re.sub(r"[^a-z0-9]", "", s.lower())


def is_valid_image(path: str) -> bool:
    return os.path.exists(path) and os.path.getsize(path) >= 1500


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
    start_idx = s.find("<Trainer")
    if start_idx > 0:
        s = s[start_idx:]
    end_idx = s.rfind("</Trainer>")
    if end_idx != -1:
        s = s[: end_idx + len("</Trainer>")]
    s = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", s)
    return s


def clean_hex(val: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", str(val or ""))


def parse_c_hex_escapes(s: str):
    if "\\x" not in s:
        return None
    try:
        out = bytearray()
        i = 0
        while i < len(s):
            if s[i : i + 2] == "\\x" and i + 4 <= len(s):
                out.append(int(s[i + 2 : i + 4], 16))
                i += 4
            else:
                out.extend(s[i].encode("latin-1"))
                i += 1
        return bytes(out)
    except Exception:
        return None


def fetch_source_candidates():
    print("[1/4] Menarik parameter AES-256-CBC .MC4 daripada repositori rasmi GitHub ...")
    sources = []
    for api_url in GITHUB_API_DIRS:
        try:
            items = json.loads(http_get_text(api_url))
            if not isinstance(items, list):
                continue
            for it in items:
                name = str(it.get("name") or "")
                dl = it.get("download_url")
                if dl and name.lower().endswith((".c", ".h", ".py", ".js", ".html", ".ts")):
                    try:
                        sources.append(http_get_text(dl))
                    except Exception:
                        pass
        except Exception:
            pass

    keys_32, keys_16, ivs_16 = set(), set(), {b"\x00" * 16}
    short_strings = []

    for txt in sources:
        # Gabungkan literal rentetan bersebelahan dalam C/Python
        merged = re.sub(r'"\s*\r?\n\s*"', "", txt)

        # 1. Tatasusunan nombor C / JS / Python: { 0x12, ... } atau [ 48, ... ]
        for arr in re.findall(r"[\{\[]([\s0-9a-fA-FxX,]+)[\}\]]", merged):
            toks = [t.strip() for t in arr.split(",") if t.strip()]
            if len(toks) not in (16, 32):
                continue
            vals = []
            ok = True
            for t in toks:
                try:
                    vals.append(int(t, 16) if t.lower().startswith("0x") else int(t, 10))
                except Exception:
                    ok = False
                    break
            if ok and all(0 <= v <= 255 for v in vals):
                b = bytes(vals)
                if len(b) == 32:
                    keys_32.add(b)
                elif len(b) == 16:
                    ivs_16.add(b)
                    keys_16.add(b)

        # 2. Tatasusunan aksara C: {'a', 'b', ...}
        for carr in re.findall(r"\{((?:\s*'[^']'\s*,?){16,32})\}", merged):
            chars = re.findall(r"'(.)'", carr)
            if len(chars) == 32:
                keys_32.add("".join(chars).encode("latin-1"))
            elif len(chars) == 16:
                b = "".join(chars).encode("latin-1")
                ivs_16.add(b)
                keys_16.add(b)

        # 3. Rentetan Hex (64 aksara = 32B, 32 aksara = 16B atau 32B ASCII)
        for h64 in re.findall(r"['\"]([0-9a-fA-F]{64})['\"]", merged):
            keys_32.add(bytes.fromhex(h64))
        for h32 in re.findall(r"['\"]([0-9a-fA-F]{32})['\"]", merged):
            b16 = bytes.fromhex(h32)
            ivs_16.add(b16)
            keys_16.add(b16)
            keys_32.add(h32.encode("utf-8"))

        # 4. Rentetan petikan (ASCII 32/16, \xHH escape, Base64, & Hash/PBKDF2)
        for q in re.findall(r"b?['\"]([^'\"\r\n]{4,160})['\"]", merged):
            esc = parse_c_hex_escapes(q)
            if esc:
                if len(esc) == 32:
                    keys_32.add(esc)
                elif len(esc) == 16:
                    ivs_16.add(esc)
                    keys_16.add(esc)

            qb = q.encode("utf-8")
            if len(qb) == 32:
                keys_32.add(qb)
            elif len(qb) == 16:
                ivs_16.add(qb)
                keys_16.add(qb)
            elif 4 <= len(qb) <= 64 and " " not in q and "/" not in q:
                short_strings.append(qb)
                keys_32.add(hashlib.sha256(qb).digest())
                ivs_16.add(hashlib.md5(qb).digest())

            try:
                b64_b = base64.b64decode(q, validate=True)
                if len(b64_b) == 32:
                    keys_32.add(b64_b)
                elif len(b64_b) == 16:
                    ivs_16.add(b64_b)
                    keys_16.add(b64_b)
            except Exception:
                pass

    # Cuba juga terbitan PBKDF2-SHA1 (.NET Rfc2898DeriveBytes default 1000 iter) jika ada pasangan kata laluan+salt
    uniq_short = list(dict.fromkeys(short_strings))[:25]
    for p in uniq_short:
        for s in uniq_short:
            if len(s) >= 8:
                dk = hashlib.pbkdf2_hmac("sha1", p, s, 1000, 48)
                keys_32.add(dk[:32])
                ivs_16.add(dk[32:48])

    all_keys = list(keys_32) + list(keys_16)
    print(f"      -> Diperoleh {len(sources)} fail rujukan ({len(all_keys)} calon kunci, {len(ivs_16)} calon IV).")
    return all_keys, list(ivs_16)


def extract_mc4_ciphertext(raw_bytes: bytes):
    cleaned = raw_bytes.lstrip(b"\xef\xbb\xbf")
    b64_body = re.sub(rb"\s+", b"", cleaned)
    pad_len = (-len(b64_body)) % 4
    if pad_len:
        b64_body += b"=" * pad_len
    try:
        ct = base64.b64decode(b64_body)
        if len(ct) >= 32 and len(ct) % 16 == 0:
            return ct
    except Exception:
        pass
    if len(cleaned) >= 32 and len(cleaned) % 16 == 0:
        return cleaned
    return None


def verify_key_and_iv(mc4_samples, candidate_keys, candidate_ivs):
    zero_iv = b"\x00" * 16
    for sample_path in mc4_samples:
        with open(sample_path, "rb") as f:
            ct = extract_mc4_ciphertext(f.read())
        if not ct or len(ct) < 64:
            continue

        probe = ct[: min(len(ct), 320)]
        winning_key = None

        # Peringkat 1: Cari Kunci AES pada Blok CBC 1..N (bebas sepenuhnya daripada nilai IV)
        for k in candidate_keys:
            pt = aes_cbc_decrypt(probe, k, zero_iv)
            tail = pt[16:]
            for enc in ("utf-8", "utf-16-le", "latin-1"):
                s = tail.decode(enc, errors="ignore")
                if any(tok in s for tok in ("Trainer", "encoding=", "xmlns", "<Cheat", "Cusa=", "ValueOn")):
                    winning_key = k
                    break
            if winning_key:
                break

        if not winning_key:
            continue

        # Peringkat 2: Sahkan IV tepat menggunakan Blok 0
        for iv in candidate_ivs:
            pt0 = aes_cbc_decrypt(ct[:64], winning_key, iv)
            txt0 = decode_bytes(pt0).lstrip("\x00 \t\r\n")
            if txt0.startswith("<?xml") or txt0.startswith("<Trainer"):
                return winning_key, iv

        # Peringkat 2b: Terbitkan IV tepat daripada header XML standard jika perlu
        dk_c0 = aes_ecb_decrypt_block(ct[:16], winning_key)
        for header16 in (
            b'<?xml version="1',
            b"\xef\xbb\xbf<?xml version",
            b"\xff\xfe<\x00?\x00x\x00m\x00l\x00 \x00v\x00",
            b"<Trainer xmlns:x",
        ):
            if len(header16) == 16:
                derived_iv = bytes(a ^ b for a, b in zip(dk_c0, header16))
                pt_test = decode_bytes(aes_cbc_decrypt(ct[:64], winning_key, derived_iv)).lstrip("\x00 \t\r\n")
                if pt_test.startswith("<?xml") or pt_test.startswith("<Trainer"):
                    return winning_key, derived_iv

    return None, None


def decrypt_mc4_to_xml(raw_bytes: bytes, key: bytes, iv: bytes):
    ct = extract_mc4_ciphertext(raw_bytes)
    if not ct:
        return None
    pt = aes_cbc_decrypt(ct, key, iv)
    if pt and 1 <= pt[-1] <= 16 and pt.endswith(bytes([pt[-1]]) * pt[-1]):
        pt = pt[: -pt[-1]]
    txt = decode_bytes(pt).strip("\x00 \t\r\n")
    if "<Trainer" in txt:
        return txt
    return None


def parse_xml_trainer(xml_text: str, fb_id: str, fb_ver: str, fmt: str, seq_idx: int, known_names: dict):
    root = ET.fromstring(clean_xml(xml_text))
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
        "key": f"{cid}_{ver}_{fmt}_{seq_idx}",
        "id": cid,
        "name": name,
        "version": ver,
        "process": process,
        "format": fmt,
        "encryptedMc4": False,
        "credits": credits,
        "mods": mods,
    }


def main():
    os.makedirs(BUNDLES_DIR, exist_ok=True)
    os.makedirs(COVERS_DIR, exist_ok=True)

    # Kumpul sampel .mc4 untuk pengesahan kunci
    mc4_samples = []
    for root_dir, _, files in os.walk(CHEATS_DIR):
        for fname in sorted(files):
            if fname.lower().endswith(".mc4"):
                mc4_samples.append(os.path.join(root_dir, fname))
                if len(mc4_samples) >= 8:
                    break
        if len(mc4_samples) >= 8:
            break

    if not mc4_samples:
        raise SystemExit("Tiada fail .mc4 dijumpai dalam folder cheats/.")

    cand_keys, cand_ivs = fetch_source_candidates()
    mc4_key, mc4_iv = verify_key_and_iv(mc4_samples, cand_keys, cand_ivs)

    if not mc4_key:
        raise SystemExit(
            "Gagal mengesahkan kunci AES .mc4 secara automatik daripada GitHub API (mungkin had rate-limit).\n"
            "Cuba semula selepas beberapa minit."
        )

    print(f"      -> Kunci AES-{len(mc4_key)*8}-CBC DISAHKAN! Semua .mc4 sedia dinyahsulit.")

    # Muat semula nama game yang telah dikumpul sebelum ini
    known_names = {}
    for path in (META_PATH, MANIFEST_PATH):
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                for item in (d.get("games") or d.get("files") or []):
                    if item.get("id") and item.get("name") and item["name"] != item["id"]:
                        known_names[item["id"]] = item["name"]
            except Exception:
                pass

    print(f"[2/4] Memproses & menyahsulit kesemua fail JSON / SHN / MC4 dalam '{CHEATS_DIR}/' ...")
    parsed_entries = []
    skipped = 0
    seq = 0

    for root_dir, _, files in os.walk(CHEATS_DIR):
        for fname in sorted(files):
            if fname.lower() == "manifest.json" or not fname.lower().endswith((".json", ".shn", ".mc4")):
                continue
            full = os.path.join(root_dir, fname)
            ext = os.path.splitext(fname)[1].lstrip(".").upper()
            m = re.search(r"((?:CUSA|PPSA)\d{5})[_-]v?([0-9.]+)", fname, re.I)
            fb_id = m.group(1).upper() if m else "CUSA00000"
            fb_ver = norm_ver(m.group(2)) if m else "01.00"

            try:
                with open(full, "rb") as f:
                    raw = f.read()

                if ext == "MC4":
                    dec_xml = decrypt_mc4_to_xml(raw, mc4_key, mc4_iv)
                    if dec_xml:
                        entry = parse_xml_trainer(dec_xml, fb_id, fb_ver, "MC4", seq, known_names)
                    else:
                        text = decode_bytes(raw).strip()
                        if text.startswith("<"):
                            entry = parse_xml_trainer(text, fb_id, fb_ver, "MC4", seq, known_names)
                        else:
                            entry = {
                                "key": f"{fb_id}_{fb_ver}_MC4_{seq}",
                                "id": fb_id,
                                "name": known_names.get(fb_id) or fb_id,
                                "version": fb_ver,
                                "process": "eboot.bin",
                                "format": "MC4",
                                "encryptedMc4": True,
                                "credits": "MC4 Binary",
                                "mods": [],
                            }
                else:
                    text = decode_bytes(raw).strip()
                    if ext == "JSON" or text.startswith("{"):
                        data = json.loads(re.sub(r",\s*([\]}])", r"\1", text))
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
                        entry = {
                            "key": f"{cid}_{ver}_JSON_{seq}",
                            "id": cid,
                            "name": data.get("name") or known_names.get(cid) or cid,
                            "version": ver,
                            "process": str(data.get("process") or "eboot.bin"),
                            "format": "JSON",
                            "encryptedMc4": False,
                            "credits": credits or "Unknown",
                            "mods": mods,
                        }
                    else:
                        entry = parse_xml_trainer(text, fb_id, fb_ver, ext, seq, known_names)

                if entry["id"] != "CUSA00000":
                    parsed_entries.append(entry)
                    seq += 1
                    if entry["name"] != entry["id"]:
                        known_names[entry["id"]] = entry["name"]
            except Exception:
                skipped += 1

    all_ids = sorted({e["id"] for e in parsed_entries})

    # Padankan cover tempatan tambahan bagi ID yang baru dapat nama penuh hasil nyahsulit .mc4
    title_to_cover = {}
    for cid in all_ids:
        cpath = os.path.join(COVERS_DIR, f"{cid}.jpg")
        tkey = norm_title_key(known_names.get(cid, ""))
        if tkey and is_valid_image(cpath):
            title_to_cover[tkey] = cpath

    extra_covers = 0
    for cid in all_ids:
        cpath = os.path.join(COVERS_DIR, f"{cid}.jpg")
        if not is_valid_image(cpath):
            tkey = norm_title_key(known_names.get(cid, ""))
            if tkey and tkey in title_to_cover:
                shutil.copyfile(title_to_cover[tkey], cpath)
                extra_covers += 1

    for e in parsed_entries:
        if e["name"] == e["id"] and e["id"] in known_names:
            e["name"] = known_names[e["id"]]

    print(f"[3/4] Menulis semula {NUM_SHARDS} shard bundle dengan semua kod cheat .MC4 yang telah dibuka ...")
    id_to_shard = {cid: (idx % NUM_SHARDS) for idx, cid in enumerate(all_ids)}
    shards = [{} for _ in range(NUM_SHARDS)]
    games_index = {}

    fmt_stats = {
        "JSON": {"files": 0, "titles": set(), "cheats": 0},
        "SHN":  {"files": 0, "titles": set(), "cheats": 0},
        "MC4":  {"files": 0, "titles": set(), "cheats": 0, "readable": 0, "encrypted": 0},
    }
    total_cheats = 0

    for entry in parsed_entries:
        cid, ver, fmt = entry["id"], entry["version"], entry["format"]
        mod_count = len(entry["mods"])
        total_cheats += mod_count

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
            games_index[cid] = {
                "id": cid,
                "name": entry["name"],
                "platform": "PS5" if cid.startswith("PPSA") else "PS4",
                "shard": shard_idx,
                "cover": 1 if is_valid_image(os.path.join(COVERS_DIR, f"{cid}.jpg")) else 0,
                "versions": {},
            }
        if entry["name"] != cid and games_index[cid]["name"] == cid:
            games_index[cid]["name"] = entry["name"]

        games_index[cid]["versions"].setdefault(ver, []).append({
            "k": entry["key"],
            "f": fmt,
            "c": entry["credits"],
            "m": mod_count,
            "e": 1 if entry["encryptedMc4"] else 0,
        })

    for i in range(NUM_SHARDS):
        with open(os.path.join(BUNDLES_DIR, f"cheats_{i:02d}.json"), "w", encoding="utf-8") as f:
            json.dump(shards[i], f, ensure_ascii=False, separators=(",", ":"))

    for k in fmt_stats:
        fmt_stats[k]["titles"] = len(fmt_stats[k]["titles"])

    ps4_count = sum(1 for g in games_index.values() if g["platform"] == "PS4")
    ps5_count = sum(1 for g in games_index.values() if g["platform"] == "PS5")
    cover_count = sum(1 for g in games_index.values() if g["cover"] == 1)
    total_versions = sum(len(g["versions"]) for g in games_index.values())
    today = datetime.now().strftime("%d.%m.%Y")

    meta = {
        "updated": today,
        "shards": NUM_SHARDS,
        "total_files": len(parsed_entries),
        "stats": {
            "games": len(all_ids),
            "ps4_games": ps4_count,
            "ps5_games": ps5_count,
            "covers": cover_count,
            "versions": total_versions,
            "files": len(parsed_entries),
            "cheats": total_cheats,
            "formats": fmt_stats,
        },
        "games": [games_index[cid] for cid in all_ids],
    }

    with open(META_PATH, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, separators=(",", ":"))

    print("[4/4] Mengemas kini trainer.appcache ...")
    with open(APPCACHE_PATH, "w", encoding="utf-8") as f:
        lines = [
            "CACHE MANIFEST",
            f"# PS4 Cyber Trainer Full Unlocked - {today} ({total_cheats} cheats)",
            "",
            "CACHE:",
            "index.html",
            "sw.js",
            "bundles/index_meta.json",
            *[f"bundles/cheats_{i:02d}.json" for i in range(NUM_SHARDS)],
        ]
        if os.path.exists(PAYLOADS_DIR):
            lines.extend(f"payloads/{fn}" for fn in sorted(os.listdir(PAYLOADS_DIR)) if fn.endswith(".bin"))
        lines.extend(["", "NETWORK:", "*", ""])
        f.write("\n".join(lines))

    print("\n" + "=" * 60)
    print("LAPORAN SELEPAS NYAHSULIT .MC4:")
    print("=" * 60)
    print(f" Jumlah Game (Title ID) : {len(all_ids):,}  (Cover Sedia: {cover_count:,} [+{extra_covers} baru])")
    print(f" Jumlah Fail Cheat      : {len(parsed_entries):,}  (Skip: {skipped})")
    print(f" Jumlah Kod Cheat (Mod) : {total_cheats:,} pilihan cheat individu!")
    print("-" * 60)
    print(f" [JSON] -> {fmt_stats['JSON']['files']:,} fail | {fmt_stats['JSON']['cheats']:,} kod cheat")
    print(f" [SHN]  -> {fmt_stats['SHN']['files']:,} fail | {fmt_stats['SHN']['cheats']:,} kod cheat")
    print(
        f" [MC4]  -> {fmt_stats['MC4']['files']:,} fail | {fmt_stats['MC4']['cheats']:,} kod cheat "
        f"(XML Terbuka: {fmt_stats['MC4']['readable']:,} | AES Tinggal: {fmt_stats['MC4']['encrypted']:,})"
    )
    print("=" * 60)


if __name__ == "__main__":
    main()