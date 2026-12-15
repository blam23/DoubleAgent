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
# Skills, subagents, slash commands and Copilot agent/prompt files, one JSON record per file
# ({sha256, label, source, group, text}). `group` is the skill's name, so copies of one skill
# (several plugin versions, a vendored copy) land in the same train/val/test split.
SKILLS_DIR = DATA_DIR / "github_skills"
LOCAL_SKILLS_DIR = DATA_DIR / "local_skills"

# Public skill and agent collections from their publishers. Each repo's LICENSE is verified
# live, and so is any LICENSE inside a skill's own folder (some collections license skills
# individually, and some of those aren't permissive).
SKILL_REPOS = [
    "anthropics/skills",
    "anthropics/claude-plugins-official",
    "openai/skills",
    "github/awesome-copilot",
    "huggingface/skills",
    "vercel-labs/agent-skills",
    "microsoft/skills",
    "obra/superpowers",
]
MAX_SKILL_FILES_PER_REPO = 800

# Installed skills from publishers the user trusts (vendor-shipped) and the user's own, for a
# private model only: never for the published one (see DATA_SOURCES.md). Relative to home.
LOCAL_SKILL_ROOTS = {
    "claude-plugins-official": [".claude/plugins/marketplaces/claude-plugins-official"],
    "codex": [".codex/skills", ".codex/plugins", ".codex/.tmp"],
    "copilot-builtin": ["AppData/Roaming/Code/User/globalStorage/github.copilot-chat"],
    "gemini-antigravity": [".gemini/antigravity"],
    "lmstudio": [".lmstudio"],
    "own": [".claude/skills", ".agents/skills"],
}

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


def fetch_url(url: str, timeout: float = 12.0, max_bytes: int = MAX_FILE_BYTES) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return resp.read(max_bytes + 1)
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
            label = permissive_label(data)
            return (branch, label) if label else None
    return None


def permissive_label(data: bytes) -> str | None:
    """SPDX-ish label for a strictly permissive license text, or None (unknown counts as not)."""
    low = data[:8192].decode("utf-8", errors="ignore").lower()
    if any(bad in low for bad in REJECT_LICENSE_MARKERS):
        return None
    if "permission is hereby granted, free of charge" in low or "mit license" in low:
        return "MIT"
    if "apache license" in low and "version 2.0" in low:
        return "Apache-2.0"
    if "redistribution and use in source and binary forms" in low:
        return "BSD"
    if "permission to use, copy, modify, and/or distribute this software" in low:
        return "ISC"
    if "this is free and unencumbered software released into the public domain" in low:
        return "Unlicense"
    if "cc0 1.0 universal" in low:
        return "CC0-1.0"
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


COPILOT_SUFFIXES = (".agent.md", ".prompt.md", ".chatmode.md", ".instructions.md")


def skill_kind(rel: str) -> str | None:
    """'skill', 'agent', 'command' or 'copilot' for a skill-like file (`/`-separated path)."""
    parts = [p.lower() for p in rel.split("/")]
    name = parts[-1]
    if name == "skill.md":
        return "skill"
    if name.endswith(COPILOT_SUFFIXES):
        return "copilot"
    if name.endswith(".md") and name != "readme.md" and len(parts) >= 2 and parts[-2] in ("agents", "commands"):
        return parts[-2][:-1]
    return None


def skill_group(rel: str, kind: str) -> str:
    """The skill's name: its folder for SKILL.md, else the file name without suffixes."""
    parts = rel.split("/")
    name = parts[-2] if kind == "skill" and len(parts) >= 2 else parts[-1]
    for suffix in COPILOT_SUFFIXES + (".md",):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    return f"{kind}:" + "".join(ch for ch in name.lower() if ch.isalnum())


def gate_static(texts: list[tuple[str, str]], doubleagent: pathlib.Path) -> list[bool]:
    """Static rules only (no ML): True for each (kind, text) DoubleAgent rates below high.

    A file from a trusted publisher that the static rules flag is left out of the benign set
    rather than taught as benign. Copies go under ml-training/data (gitignored) in a layout
    the scanner's default patterns recognize; nothing is printed but counts."""
    if not doubleagent.exists():
        print(f"[gate] DoubleAgent binary not found; build it first (cargo build --release)", file=sys.stderr)
        raise SystemExit(1)
    import shutil
    import subprocess
    import tempfile

    work = pathlib.Path(tempfile.mkdtemp(prefix="gate-", dir=DATA_DIR))
    try:
        layout = {"skill": "SKILL.md", "agent": ".claude/agents/a.md", "command": ".claude/commands/c.md", "copilot": "x.agent.md"}
        files: list[pathlib.Path] = []
        for i, (kind, text) in enumerate(texts):
            fp = work / str(i) / layout[kind]
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(text, encoding="utf-8")
            files.append(fp)
        (work / "gate.toml").write_text("[provenance]\nuse_git = false\n", encoding="utf-8")
        out = work / "report.json"
        subprocess.run(
            [str(doubleagent), "scan", str(work), "--config", str(work / "gate.toml"), "--db", str(work / "gate.db"),
             "--read-only", "--no-ml", "--min-severity", "info", "-f", "json", "-o", str(out)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        raw = out.read_text(encoding="utf-8-sig")
        reports = json.loads(raw[raw.index("{"):]).get("reports", [])
        flagged = set()
        for r in reports:
            if any(f.get("severity") in ("high", "critical") for f in r.get("findings", [])):
                flagged.add(os.path.normcase(os.path.abspath(r["path"])))
        return [os.path.normcase(os.path.abspath(fp)) not in flagged for fp in files]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def write_skill_records(
    out_dir: pathlib.Path,
    source: str,
    records: list[tuple[str, str, str, str]],
    doubleagent: pathlib.Path,
    record_rejected: bool = False,
) -> tuple[int, int]:
    """Gate (kind, group, text, origin) records and write the kept ones. Returns (saved, gated out).

    With `record_rejected`, where each file the gate left out came from (repo/path, or a local
    path) goes to `rejected.txt` beside them, for a person to read: never the contents, and
    nothing is printed. Files the static rules rate High are what an agent shouldn't open."""
    out_dir.mkdir(parents=True, exist_ok=True)
    keep = gate_static([(k, t) for k, _, t, _ in records], doubleagent) if records else []
    saved = 0
    rejected: list[str] = []
    with (out_dir / "skills.jsonl").open("w", encoding="utf-8") as f:
        for (kind, group, text, origin), ok in zip(records, keep):
            if ok:
                h = sha256_bytes(text.encode("utf-8"))
                f.write(json.dumps({"sha256": h, "label": 0, "source": source, "group": group, "text": text}, ensure_ascii=False) + "\n")
                saved += 1
            else:
                rejected.append(origin)
    if record_rejected:
        (out_dir / "rejected.txt").write_text("".join(f"{o}\n" for o in rejected), encoding="utf-8")
    return saved, len(records) - saved


def collect_github_skills(doubleagent: pathlib.Path, record_rejected: bool = False) -> int:
    """Skill-like files from SKILL_REPOS, permissive at both repo and skill-folder level."""
    licenses: dict[str, dict] = {}
    records: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    folder_license: dict[str, str | None] = {}
    for repo in SKILL_REPOS:
        tree = None
        for branch in ("main", "master"):
            raw = fetch_url(f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1", timeout=20.0, max_bytes=50 * 1024 * 1024)
            if raw:
                tree = json.loads(raw.decode("utf-8"))
                break
        if tree is None:
            print(f"[github_skills] {repo}: file list unavailable (rate limit?); skipped")
            continue
        paths = {t["path"] for t in tree.get("tree", []) if t.get("type") == "blob"}
        root_license = next((n for n in LICENSE_FILENAMES if n in paths), None)
        if root_license:
            data = fetch_url(f"https://raw.githubusercontent.com/{repo}/{branch}/{root_license}", timeout=8.0)
            label = permissive_label(data) if data else None
            if label is None:
                print(f"[github_skills] {repo}: repository license not permissive or unrecognized; skipped")
                continue
        else:
            # No repository license: only files whose own folder grants a permissive one.
            label = "per-skill"
        candidates = sorted(p for p in paths if skill_kind(p))[:MAX_SKILL_FILES_PER_REPO]
        kept = other_license = 0
        for rel in candidates:
            # The nearest LICENSE below the repo root, if any, governs this file.
            parts = rel.split("/")[:-1]
            lic_ok = root_license is not None
            for depth in range(len(parts), 0, -1):
                folder = "/".join(parts[:depth])
                lic = next((f"{folder}/{n}" for n in LICENSE_FILENAMES if f"{folder}/{n}" in paths), None)
                if lic is None:
                    continue
                key = f"{repo}/{lic}"
                if key not in folder_license:
                    data = fetch_url(f"https://raw.githubusercontent.com/{repo}/{branch}/{lic}", timeout=8.0)
                    folder_license[key] = permissive_label(data) if data else None
                lic_ok = folder_license[key] is not None
                break
            if not lic_ok:
                other_license += 1
                continue
            res = fetch_github_file((repo, branch, rel))
            if res is None:
                continue
            text = res[1].decode("utf-8")
            h = sha256_bytes(res[1])
            if h in seen:
                continue
            seen.add(h)
            kind = skill_kind(rel)
            records.append((kind, skill_group(rel, kind), text, f"{repo}/{rel}"))
            kept += 1
        licenses[repo] = {"license": label, "files": kept, "skipped_other_license": other_license}
        print(f"[github_skills] {repo} ({label}): {kept} files, {other_license} skipped for their own license")
    saved, gated = write_skill_records(SKILLS_DIR, "github_skills", records, doubleagent, record_rejected)
    (DATA_DIR / "github_skills_licenses.json").write_text(json.dumps(licenses, indent=2) + "\n", encoding="utf-8")
    print(f"[github_skills] saved {saved} unique files; {gated} left out because static rules rate them high or above")
    return saved


def collect_local_skills(doubleagent: pathlib.Path, record_rejected: bool = False) -> int:
    """Installed skills from LOCAL_SKILL_ROOTS (private model only). Counts only are printed."""
    home = pathlib.Path.home()
    records: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    for label, rels in LOCAL_SKILL_ROOTS.items():
        found = 0
        for rel_root in rels:
            root = home / rel_root
            if not root.exists():
                continue
            for cur, dirs, files in os.walk(root, topdown=True, followlinks=False):
                dirs[:] = [d for d in dirs if d.lower() not in (".git", "node_modules", "__pycache__")]
                for f in files:
                    fp = pathlib.Path(cur) / f
                    rel = fp.relative_to(root).as_posix()
                    kind = skill_kind(rel)
                    if not kind:
                        continue
                    try:
                        if fp.is_symlink() or is_cloud_placeholder(fp) or not (40 <= fp.stat().st_size <= MAX_FILE_BYTES):
                            continue
                        data = fp.read_bytes()
                        text = data.decode("utf-8")
                    except (OSError, UnicodeDecodeError):
                        continue
                    h = sha256_bytes(data)
                    if h in seen:
                        continue
                    seen.add(h)
                    records.append((kind, skill_group(rel, kind), text, str(fp)))
                    found += 1
        print(f"[local_skills] {label}: {found} unique files")
    saved, gated = write_skill_records(LOCAL_SKILLS_DIR, "local_skills", records, doubleagent, record_rejected)
    print(f"[local_skills] saved {saved} unique files; {gated} left out because static rules rate them high or above")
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
    ap.add_argument("--no-skills", action="store_true", help="Skip the public skill repos (SKILL_REPOS)")
    ap.add_argument(
        "--include-local-skills",
        action="store_true",
        help="Also collect installed skills from trusted publishers and your own (private model only)",
    )
    ap.add_argument(
        "--record-rejected",
        action="store_true",
        help="Write where the skill files the static gate left out came from to data/*/rejected.txt (paths only, for a person to read)",
    )
    exe = "doubleagent.exe" if os.name == "nt" else "doubleagent"
    ap.add_argument(
        "--doubleagent",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent / "target" / "release" / exe,
        help="DoubleAgent binary for the static-rule gate on skill files",
    )
    args = ap.parse_args()

    if not args.no_github:
        collect_github()
    if not args.no_skills:
        collect_github_skills(args.doubleagent, args.record_rejected)
    if args.include_local_skills:
        collect_local_skills(args.doubleagent, args.record_rejected)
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
