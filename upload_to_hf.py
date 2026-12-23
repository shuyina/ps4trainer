import os
from huggingface_hub import HfApi

HF_TOKEN = os.environ.get("HF_TOKEN", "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")
HF_USERNAME = "shuyina"
SPACE_NAME = "ps4trainer"

README_CONTENT = """---
title: PS4 Cyber WebRTE Trainer
emoji: ⚡
colorFrom: pink
colorTo: blue
sdk: static
app_file: index.html
pinned: false
---

# HEN Cheats x Night King PS4 Trainer
PS4 WebRTE Port 771 Injector & Bundled Offline Cache Hub.
"""

with open("README.md", "w", encoding="utf-8") as f:
    f.write(README_CONTENT)

if not os.path.exists("bundles/index_meta.json"):
    raise SystemExit("RALAT: bundles/index_meta.json tak dijumpai! Jalankan pack_bundles.py dahulu.")

repo_id = f"{HF_USERNAME}/{SPACE_NAME}"
api = HfApi(token=HF_TOKEN)

api.create_repo(
    repo_id=repo_id,
    repo_type="space",
    space_sdk="static",
    private=False,
    exist_ok=True,
)

api.upload_folder(
    folder_path=".",
    repo_id=repo_id,
    repo_type="space",
    allow_patterns=[
        "index.html",
        "sw.js",
        "trainer.appcache",
        "README.md",
        "bundles/*",
        "covers/*",
        "payloads/*",
        "webkittyjb/**",
    ],
)

print("SIAP DEPLOY:", f"https://{HF_USERNAME}-{SPACE_NAME}.static.hf.space/")