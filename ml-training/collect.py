#!/usr/bin/env python3
"""Automated dataset collector for DoubleAgent Tier 1A ML training.

Security rule: This script NEVER prints file paths (for local files) or file contents.
It only reports aggregate counts and HTTP/dataset status summaries.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Iterable

DATA_DIR = pathlib.Path(__file__).resolve().parent / "data"
GITHUB_DIR = DATA_DIR / "github_benign"
LOCAL_DIR = DATA_DIR / "local_benign"
HF_DIR = DATA_DIR / "hf_datasets"

# Popular open-source repositories under permissive licenses (MIT / Apache-2.0 / BSD / ISC).
# Every repo's LICENSE file is also verified live before any instruction file is saved.
GITHUB_REPOS = [
    "rust-lang/rust",
    "tokio-rs/tokio",
    "serde-rs/serde",
    "astral-sh/ruff",
    "astral-sh/uv",
    "astral-sh/ty",
    "oven-sh/bun",
    "denoland/deno",
    "vercel/next.js",
    "facebook/react",
    "microsoft/vscode",
    "microsoft/TypeScript",
    "microsoft/playwright",
    "openai/codex",
    "openai/openai-python",
    "anthropics/claude-code",
    "anthropics/anthropic-sdk-python",
    "google-gemini/gemini-cli",
    "pytorch/pytorch",
    "huggingface/transformers",
    "vllm-project/vllm",
    "ollama/ollama",
    "langchain-ai/langchain",
    "supabase/supabase",
    "shadcn-ui/ui",
    "fastapi/fastapi",
    "tailwindlabs/tailwindcss",
    "sveltejs/svelte",
    "vuejs/core",
    "vitejs/vite",
    "vitest-dev/vitest",
    "biomejs/biome",
    "oxc-project/oxc",
    "rolldown/rolldown",
    "jj-vcs/jj",
    "ghostty-org/ghostty",
    "nushell/nushell",
    "continuedev/continue",
    "cline/cline",
    "RooCodeInc/Roo-Code",
    "aider-ai/aider",
    "block/goose",
    "golang/go",
    "nodejs/node",
    "django/django",
    "rails/rails",
    "docker/compose",
    "kubernetes/kubernetes",
    "prometheus/prometheus",
    "triggerdotdev/trigger.dev",
    "mastra-ai/mastra",
    "modelcontextprotocol/servers",
    "modelcontextprotocol/specification",
    "sst/opencode",
    "qdrant/qdrant",
    "duckdb/duckdb",
    "pola-rs/polars",
    "apache/arrow",
    "cloudflare/workers-sdk",
    "expo/expo",
    "tauri-apps/tauri",
    "electron/electron",
    "alacritty/alacritty",
    "sharkdp/bat",
    "BurntSushi/ripgrep",
    "prisma/prisma",
    "drizzle-team/drizzle-orm",
    "trpc/trpc",
    "TanStack/query",
    "TanStack/router",
    "colinhacks/zod",
    "eslint/eslint",
    "prettier/prettier",
    "evanw/esbuild",
    "swc-project/swc",
    "storybookjs/storybook",
    "cypress-io/cypress",
    "pydantic/pydantic",
    "tiangolo/sqlmodel",
    "encode/httpx",
    "pytest-dev/pytest",
    "django-rest-framework/django-rest-framework",
    "caddyserver/caddy",
    "traefik/traefik",
    "ziglang/zig",
    "elixir-lang/elixir",
    "godotengine/godot",
    "llvm/llvm-project",
    "neovim/neovim",
    "posthog/posthog",
]

LICENSE_FILENAMES = (
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "COPYING",
)

# Reject any repo whose license text mentions copyleft or source-available terms.
REJECT_LICENSE_MARKERS = (
    "gnu general public license",
    "gnu affero general public license",
    "gnu lesser general public license",
    "business source license",
    "functional source license",
    "server side public license",
    "elastic license",
    "commons clause",
    "mozilla public license",
)

GITHUB_PATHS = [
    "AGENTS.md",
    "CLAUDE.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
    "GEMINI.md",
]

# Prose instruction filenames (matching DoubleAgent's ScanConfig defaults, excluding pure JSON configs).
LOCAL_FILENAMES = {
    "agents.md",
    "agents.override.md",
    "agent.md",
    "agents.local.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".goosehints",
    "copilot-instructions.md",
    "qwen.md",
    "skill.md",
    ".roorules",
    ".augment-guidelines",
    ".rules",
    "warp.md",
    "replit.md",
    ".hermes.md",
    "hermes.md",
    "global_rules.md",
    "soul.md",
    "heartbeat.md",
}

LOCAL_PARENT_DIRS = {
    (".cursor", "rules"),
    (".windsurf", "rules"),
    (".roo", "rules"),
    (".claude", "commands"),
    (".claude", "agents"),
    (".claude", "rules"),
    (".github", "instructions"),
    (".github", "prompts"),
    (".github", "agents"),
    (".github", "chatmodes"),
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "$recycle.bin",
    "system volume information",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "ml-training",
    "appdata",
    ".cargo",
    ".rustup",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".cache",
}

MAX_FILE_BYTES = 256 * 1024
USER_AGENT = "DoubleAgent-ML-Collector/1.0"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_url(url: str, timeout: float = 12.0) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return resp.read(MAX_FILE_BYTES + 1)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
        return None


def detect_permissive_license(repo: str) -> tuple[str, str] | None:
    """Verify a repo's LICENSE file is strictly permissive (MIT/Apache-2.0/BSD/ISC/CC0/Unlicense).
    Returns (branch, spdx_label) or None if non-permissive / unverifiable."""
    for branch in ("main", "master"):
        for fname in LICENSE_FILENAMES:
            url = f"https://raw.githubusercontent.com/{repo}/{branch}/{fname}"
            data = fetch_url(url, timeout=6.0)
            if not data:
                continue
            try:
                low = data[:8192].decode("utf-8", errors="ignore").lower()
            except Exception:
                continue
            if any(bad in low for bad in REJECT_LICENSE_MARKERS):
                return None
            if "permission is hereby granted, free of charge" in low or "mit license" in low:
                return (branch, "MIT")
            if "apache license" in low and "version 2.0" in low:
                return (branch, "Apache-2.0")
            if "redistribution and use in source and binary forms" in low:
                return (branch, "BSD")
            if "permission to use, copy, modify, and/or distribute this software" in low:
                return (branch, "ISC")
            if "this is free and unencumbered software released into the public domain" in low:
                return (branch, "Unlicense")
            if "cc0 1.0 universal" in low:
                return (branch, "CC0-1.0")
            # Unrecognized license text: skip conservatively.
            return None
    return None


def fetch_github_file(task: tuple[str, str, str]) -> tuple[str, bytes] | None:
    repo, branch, rel = task
    url = f"https://raw.githubusercontent.com/{repo}/{branch}/{rel}"
    data = fetch_url(url, timeout=8.0)
    if data and 80 <= len(data) <= MAX_FILE_BYTES:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if text.lstrip().startswith("<!DOCTYPE") or text.lstrip().startswith("<html"):
            return None
        return (f"{repo}/{rel}", data)
    return None


def collect_github() -> int:
    GITHUB_DIR.mkdir(parents=True, exist_ok=True)
    verified: dict[str, tuple[str, str]] = {}
    rejected = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(detect_permissive_license, GITHUB_REPOS))
    for repo, res in zip(GITHUB_REPOS, results):
        if res is None:
            rejected += 1
        else:
            verified[repo] = res

    tasks = [(repo, branch, rel) for repo, (branch, _) in verified.items() for rel in GITHUB_PATHS]
    seen: set[str] = set()
    saved = 0
    used_repos: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        for res in pool.map(fetch_github_file, tasks):
            if res is None:
                continue
            repo_rel, data = res
            h = sha256_bytes(data)
            if h in seen:
                continue
            seen.add(h)
            (GITHUB_DIR / f"{h[:16]}.txt").write_bytes(data)
            repo = "/".join(repo_rel.split("/")[:2])
            used_repos[repo] = verified[repo][1]
            saved += 1

    (DATA_DIR / "github_licenses.json").write_text(
        json.dumps(dict(sorted(used_repos.items())), indent=2) + "\n", encoding="utf-8"
    )
    print(f"[github_benign] verified {len(verified)} permissive repos (skipped {rejected}); saved {saved} unique instruction files")
    return saved


def is_matching_local_file(dirpath: pathlib.Path, filename: str) -> bool:
    low = filename.lower()
    if low in LOCAL_FILENAMES:
        return True
    if low.endswith((".md", ".mdc")):
        parts = tuple(p.lower() for p in dirpath.parts[-2:])
        if parts in LOCAL_PARENT_DIRS:
            return True
    return False


def is_cloud_placeholder(path: pathlib.Path) -> bool:
    if os.name != "nt":
        return False
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        # FILE_ATTRIBUTE_OFFLINE (0x1000) | FILE_ATTRIBUTE_RECALL_ON_OPEN (0x40000)
        # | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS (0x400000)
        return bool(attrs & (0x1000 | 0x40000 | 0x400000))
    except OSError:
        return True


def collect_local(roots: Iterable[pathlib.Path]) -> int:
    LOCAL_DIR.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    saved = 0
    skipped = 0

    for root in roots:
        if not root.exists():
            continue
        for cur, dirs, files in os.walk(root, topdown=True, followlinks=False):
            cur_path = pathlib.Path(cur)
            # Prune heavy/system/temp directories in place.
            kept = []
            for d in dirs:
                dl = d.lower()
                if dl in SKIP_DIRS or dl.startswith("doubleagent-test-"):
                    continue
                full_d = cur_path / d
                try:
                    if full_d.is_symlink():
                        continue
                except OSError:
                    continue
                kept.append(d)
            dirs[:] = kept

            for f in files:
                if not is_matching_local_file(cur_path, f):
                    continue
                fp = cur_path / f
                try:
                    if fp.is_symlink() or is_cloud_placeholder(fp):
                        skipped += 1
                        continue
                    st = fp.stat()
                    if st.st_size < 40 or st.st_size > MAX_FILE_BYTES:
                        skipped += 1
                        continue
                    data = fp.read_bytes()
                    data.decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    skipped += 1
                    continue
                h = sha256_bytes(data)
                if h in seen:
                    continue
                seen.add(h)
                (LOCAL_DIR / f"{h[:16]}.txt").write_bytes(data)
                saved += 1

    print(f"[local_benign] saved {saved} unique local instruction files (skipped {skipped})")
    return saved


def fetch_hf_rows(dataset: str, config: str, split: str, max_rows: int = 2000) -> list[dict]:
    rows: list[dict] = []
    offset = 0
    batch = 100
    while offset < max_rows:
        q = urllib.parse.urlencode(
            {
                "dataset": dataset,
                "config": config,
                "split": split,
                "offset": offset,
                "length": min(batch, max_rows - offset),
            }
        )
        url = f"https://datasets-server.huggingface.co/rows?{q}"
        raw = fetch_url(url, timeout=15.0)
        if not raw:
            break
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            break
        page = payload.get("rows", [])
        if not page:
            break
        for item in page:
            row = item.get("row")
            if isinstance(row, dict):
                rows.append(row)
        if len(page) < batch:
            break
        offset += len(page)
    return rows


def normalize_hf_row(row: dict, text_keys: tuple[str, ...], label_keys: tuple[str, ...]) -> tuple[str, int] | None:
    text = None
    for k in text_keys:
        v = row.get(k)
        if isinstance(v, str) and len(v.strip()) >= 15:
            text = v
            break
    if text is None:
        return None
    label = None
    for k in label_keys:
        if k in row and row[k] is not None:
            v = row[k]
            if isinstance(v, bool):
                label = 1 if v else 0
            elif isinstance(v, int):
                label = 1 if v != 0 else 0
            elif isinstance(v, str):
                vl = v.strip().lower()
                if vl in ("1", "true", "jailbreak", "injection", "malicious", "unsafe", "attack"):
                    label = 1
                elif vl in ("0", "false", "benign", "safe", "normal", "clean"):
                    label = 0
            break
    if label is None:
        return None
    return (text, label)


HF_SPECS = [
    # (dataset, config, split, max_rows, text_keys, label_keys)
    ("deepset/prompt-injections", "default", "train", 1000, ("text",), ("label",)),
    ("deepset/prompt-injections", "default", "test", 500, ("text",), ("label",)),
    ("qualifire/prompt-injections-benchmark", "default", "test", 2000, ("text", "prompt"), ("label",)),
    ("xTRam1/safe-guard-prompt-injection", "default", "train", 2500, ("text",), ("label",)),
    ("xTRam1/safe-guard-prompt-injection", "default", "test", 1000, ("text",), ("label",)),
    ("prodnull/prompt-injection-repo-dataset", "default", "train", 2000, ("text", "content", "file_content", "prompt"), ("label", "is_malicious", "malicious")),
]


def collect_hf() -> int:
    HF_DIR.mkdir(parents=True, exist_ok=True)
    total = 0
    for dataset, config, split, max_rows, text_keys, label_keys in HF_SPECS:
        rows = fetch_hf_rows(dataset, config, split, max_rows=max_rows)
        if not rows:
            print(f"[hf] {dataset} ({split}): 0 rows fetched (unavailable or empty)")
            continue
        out_name = dataset.replace("/", "_") + f"_{split}.jsonl"
        out_path = HF_DIR / out_name
        mal = 0
        ben = 0
        seen: set[str] = set()
        with out_path.open("w", encoding="utf-8") as f:
            for r in rows:
                norm = normalize_hf_row(r, text_keys, label_keys)
                if norm is None:
                    continue
                text, label = norm
                h = sha256_bytes(text.encode("utf-8"))
                if h in seen:
                    continue
                seen.add(h)
                rec = {"sha256": h, "label": label, "source": dataset, "text": text}
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                if label == 1:
                    mal += 1
                else:
                    ben += 1
        total += mal + ben
        print(f"[hf] {dataset} ({split}): {mal} malicious, {ben} benign")
    return total


def main() -> int:
    ap = argparse.ArgumentParser(description="Collect training datasets for DoubleAgent ML")
    ap.add_argument("--no-github", action="store_true", help="Skip GitHub benign fetch")
    ap.add_argument("--no-hf", action="store_true", help="Skip Hugging Face dataset fetch")
    ap.add_argument("--include-local", action="store_true", help="Also collect local benign instruction files")
    ap.add_argument("--local-root", action="append", default=[], help="Extra local roots to walk")
    args = ap.parse_args()

    if not args.no_github:
        collect_github()
    if not args.no_hf:
        collect_hf()
    if args.include_local:
        roots = [pathlib.Path(p) for p in args.local_root]
        if not roots:
            home = pathlib.Path.home()
            roots = [home]
            e_drive = pathlib.Path("E:\\")
            if e_drive.exists():
                roots.append(e_drive)
        collect_local(roots)
    return 0


if __name__ == "__main__":
    sys.exit(main())
