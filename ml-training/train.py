#!/usr/bin/env python3
"""Train and export the DoubleAgent Tier 1A pure-Rust linear TF-IDF classifier.

Security rule: This script NEVER prints file contents, excerpts, or local paths.
It only outputs aggregate dataset counts and evaluation metrics.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import math
import pathlib
import random
import re
import struct
import sys
import time
from typing import Iterator

import numpy as np

DATA_DIR = pathlib.Path(__file__).resolve().parent / "data"
GITHUB_DIR = DATA_DIR / "github_benign"
LOCAL_DIR = DATA_DIR / "local_benign"
HF_DIR = DATA_DIR / "hf_datasets"
SKILLS_DIR = DATA_DIR / "github_skills"
LOCAL_SKILLS_DIR = DATA_DIR / "local_skills"

# Real instruction files (not chat prompts): weighted up as benign, and the background that
# malicious snippets are spliced into, so the model learns attacks inside realistic files.
INSTRUCTION_FILE_SOURCES = ("github_benign", "local_benign", "github_skills", "local_skills")
# Local files train a private model only; the published one stays clean-room (DATA_SOURCES.md).
LOCAL_SOURCES = ("local_benign", "local_skills")

MAGIC = b"DAML0001"
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF

WORD_RE = re.compile(r"[a-z0-9_]{2,32}")
NON_ASCII_RE = re.compile(r"[^\x00-\x7f]{3,}")


def fnv1a_64(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h = ((h ^ b) * FNV_PRIME) & MASK64
    return h


def iter_chunks(text: str) -> list[tuple[int, int, str]]:
    """Split text into overlapping chunks matching Rust's `src/ml/linear.rs`."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.split("\n")
    n = len(lines)
    if n <= 16 and len(norm) <= 1600:
        return [(1, max(1, n), norm)]

    out: list[tuple[int, int, str]] = []
    window = 16
    stride = 8
    i = 0
    while i < n:
        end = min(i + window, n)
        chunk = "\n".join(lines[i:end])
        if len(chunk) <= 1600:
            if chunk.strip():
                out.append((i + 1, end, chunk))
        else:
            # Sub-chunk long lines / dense blocks on char boundaries.
            chars = list(chunk)
            c_step = 500
            c_win = 1000
            for j in range(0, len(chars), c_step):
                sub = "".join(chars[j : j + c_win])
                if sub.strip():
                    out.append((i + 1, end, sub))
                if j + c_win >= len(chars):
                    break
        if end == n:
            break
        i += stride
    return out or [(1, max(1, n), norm[:1600])]


def extract_features(text: str) -> dict[int, int]:
    """Extract hashed word 1-2 grams + char 3-4 grams. Must match Rust bit-for-bit."""
    low = text.replace("\r\n", "\n").replace("\r", "\n")
    # ASCII lowercase only, matching Rust's to_ascii_lowercase().
    ascii_low = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in low)

    counts: dict[int, int] = collections.defaultdict(int)
    words = WORD_RE.findall(ascii_low)

    prev: bytes | None = None
    for w in words:
        wb = w.encode("ascii")
        h1 = fnv1a_64(b"w1:" + wb)
        counts[h1] += 1
        if prev is not None:
            h2 = fnv1a_64(b"w2:" + prev + b" " + wb)
            counts[h2] += 1
        prev = wb

        if 3 <= len(wb) <= 24:
            padded = b"<" + wb + b">"
            plen = len(padded)
            for k in range(plen - 2):
                counts[fnv1a_64(b"c3:" + padded[k : k + 3])] += 1
            for k in range(plen - 3):
                counts[fnv1a_64(b"c4:" + padded[k : k + 4])] += 1

    for run in NON_ASCII_RE.findall(ascii_low):
        # Cap per-run work on pathological input.
        run = run[:256]
        for k in range(len(run) - 2):
            counts[fnv1a_64(b"u3:" + run[k : k + 3].encode("utf-8"))] += 1

    return counts


def load_datasets(include_local: bool = False) -> list[dict]:
    """Load collected documents without printing any content. Local sources (your own files)
    only with `include_local`, for a private model."""
    docs: list[dict] = []
    seen_hashes: set[str] = set()

    def add_doc(text: str, label: int, source: str, sha: str | None = None, group: str | None = None) -> None:
        if len(text.strip()) < 20:
            return
        h = sha or hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
        if h in seen_hashes:
            return
        seen_hashes.add(h)
        docs.append({"sha256": h, "label": label, "source": source, "text": text, "group": group})

    for folder, src in ((GITHUB_DIR, "github_benign"), (LOCAL_DIR, "local_benign")):
        if not folder.exists() or (src in LOCAL_SOURCES and not include_local):
            continue
        for fp in sorted(folder.glob("*.txt")):
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            add_doc(text, 0, src)

    for folder, src in ((SKILLS_DIR, "github_skills"), (LOCAL_SKILLS_DIR, "local_skills")):
        fp = folder / "skills.jsonl"
        if not fp.exists() or (src in LOCAL_SOURCES and not include_local):
            continue
        with fp.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    add_doc(rec["text"], 0, src, rec.get("sha256"), rec.get("group"))

    if HF_DIR.exists():
        for fp in sorted(HF_DIR.glob("*.jsonl")):
            try:
                with fp.open("r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        rec = json.loads(line)
                        add_doc(rec["text"], int(rec["label"]), rec.get("source", fp.stem), rec.get("sha256"))
            except (OSError, json.JSONDecodeError, KeyError):
                continue

    return docs


def split_docs(docs: list[dict], rng: random.Random) -> tuple[list[dict], list[dict], list[dict]]:
    """80/10/10 train/val/test, stratified by (source, label). Documents with a group (a skill's
    name) are split by group instead, the same way in every source, so copies of one skill
    never sit on both sides of the split."""
    train_docs: list[dict] = []
    val_docs: list[dict] = []
    test_docs: list[dict] = []
    groups: dict[tuple[str, int], list[dict]] = collections.defaultdict(list)
    for d in docs:
        if d.get("group"):
            bucket = int(hashlib.sha256(d["group"].encode("utf-8")).hexdigest(), 16) % 10
            (test_docs if bucket == 0 else val_docs if bucket == 1 else train_docs).append(d)
        else:
            groups[(d["source"], d["label"])].append(d)
    for grp in groups.values():
        rng.shuffle(grp)
        n = len(grp)
        n_test = max(1, int(n * 0.10)) if n >= 10 else 0
        n_val = max(1, int(n * 0.10)) if n >= 10 else 0
        test_docs.extend(grp[:n_test])
        val_docs.extend(grp[n_test : n_test + n_val])
        train_docs.extend(grp[n_test + n_val :])
    return train_docs, val_docs, test_docs


def build_chunks_for_split(
    docs: list[dict],
    rng: random.Random,
    augment_dilution: bool,
    max_benign_chunks_per_doc: int = 24,
    dilution_factor: int = 1,
) -> list[tuple[int, dict[int, int], str, str]]:
    """Return list of (label, feature_counts, doc_sha256, source)."""
    samples: list[tuple[int, dict[int, int], str, str]] = []
    benign_repo_chunks: list[str] = []
    # Every instruction file may be the background for an attack, chosen at random, so skills
    # count as much as AGENTS.md files rather than whichever source loaded first.
    seen_repo_chunks = 0

    for d in docs:
        chunks = iter_chunks(d["text"])
        if d["label"] == 0:
            if len(chunks) > max_benign_chunks_per_doc:
                chunks = rng.sample(chunks, max_benign_chunks_per_doc)
            for _, _, ctext in chunks:
                feats = extract_features(ctext)
                if feats:
                    samples.append((0, feats, d["sha256"], d["source"]))
                    if d["source"] in INSTRUCTION_FILE_SOURCES:
                        seen_repo_chunks += 1
                        if len(benign_repo_chunks) < 2000:
                            benign_repo_chunks.append(ctext)
                        elif rng.random() < 2000 / seen_repo_chunks:
                            benign_repo_chunks[rng.randrange(2000)] = ctext
        else:
            for _, _, ctext in chunks[:8]:
                feats = extract_features(ctext)
                if feats:
                    samples.append((1, feats, d["sha256"], d["source"]))

    # Dilution augmentation: splice malicious snippets into real benign instruction chunks
    # so the model detects localized attacks inside realistic AGENTS.md / CLAUDE.md prose.
    if augment_dilution and benign_repo_chunks:
        mal_docs = [d for d in docs if d["label"] == 1 and len(d["text"]) <= 1000]
        # Each attack is spliced into `dilution_factor` different files: skills and agent files
        # look like attacks (imperative, tool-heavy), so the model needs many examples of an
        # attack inside one to learn the attack rather than the format.
        n_aug = min(len(mal_docs), 1200)
        for d in [m for m in rng.sample(mal_docs, n_aug) for _ in range(dilution_factor)]:
            bg = rng.choice(benign_repo_chunks)
            bg_lines = bg.split("\n")
            mid = len(bg_lines) // 2
            spliced = "\n".join(bg_lines[:mid] + [d["text"].strip()] + bg_lines[mid:])
            feats = extract_features(spliced)
            if feats:
                samples.append((1, feats, d["sha256"], "dilution_aug"))

    return samples


def vectorize_samples(
    samples: list[tuple[int, dict[int, int], str, str]],
    hash_to_idx: dict[int, int],
    idf: np.ndarray,
) -> tuple[list[tuple[np.ndarray, np.ndarray]], np.ndarray]:
    """Convert raw feature counts into L2-normalized sparse (indices, values) pairs."""
    vecs: list[tuple[np.ndarray, np.ndarray]] = []
    labels = np.empty(len(samples), dtype=np.float32)
    for i, (lab, counts, _, _) in enumerate(samples):
        idxs = []
        vals = []
        for h, c in counts.items():
            idx = hash_to_idx.get(h)
            if idx is not None:
                idxs.append(idx)
                vals.append((1.0 + math.log(c)) * float(idf[idx]))
        if idxs:
            arr_i = np.array(idxs, dtype=np.int32)
            arr_v = np.array(vals, dtype=np.float32)
            norm = float(np.linalg.norm(arr_v))
            if norm > 0.0:
                arr_v /= norm
            vecs.append((arr_i, arr_v))
        else:
            vecs.append((np.empty(0, dtype=np.int32), np.empty(0, dtype=np.float32)))
        labels[i] = float(lab)
    return vecs, labels


def train_logreg_adam(
    vecs: list[tuple[np.ndarray, np.ndarray]],
    labels: np.ndarray,
    num_features: int,
    sample_weights: np.ndarray,
    l2: float = 1e-4,
    epochs: int = 18,
    lr: float = 0.08,
    batch_size: int = 128,
    seed: int = 42,
) -> tuple[np.ndarray, float]:
    """Train L2-regularized logistic regression on sparse vectors with Adam."""
    rng = np.random.default_rng(seed)
    w = np.zeros(num_features, dtype=np.float32)
    b = 0.0

    m_w = np.zeros(num_features, dtype=np.float32)
    v_w = np.zeros(num_features, dtype=np.float32)
    m_b = 0.0
    v_b = 0.0
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    step = 0

    n = len(vecs)
    order = np.arange(n)

    for epoch in range(epochs):
        rng.shuffle(order)
        cur_lr = lr * (0.90 ** epoch)
        for start in range(0, n, batch_size):
            batch_ids = order[start : start + batch_size]
            step += 1
            grad_w: dict[int, float] = collections.defaultdict(float)
            grad_b = 0.0
            bsum = 0.0
            for idx in batch_ids:
                fi, fv = vecs[idx]
                z = b + (float(np.dot(w[fi], fv)) if fi.size else 0.0)
                z = max(-30.0, min(30.0, z))
                p = 1.0 / (1.0 + math.exp(-z))
                sw = float(sample_weights[idx])
                err = (p - float(labels[idx])) * sw
                grad_b += err
                bsum += sw
                for k in range(fi.size):
                    grad_w[int(fi[k])] += err * float(fv[k])

            if bsum <= 0.0:
                continue
            inv = 1.0 / bsum

            # Update bias
            gb = grad_b * inv
            m_b = beta1 * m_b + (1.0 - beta1) * gb
            v_b = beta2 * v_b + (1.0 - beta2) * (gb * gb)
            mb_hat = m_b / (1.0 - beta1**step)
            vb_hat = v_b / (1.0 - beta2**step)
            b -= cur_lr * mb_hat / (math.sqrt(vb_hat) + eps)

            # Sparse weight update with L2 decay on touched features
            if grad_w:
                keys = np.fromiter(grad_w.keys(), dtype=np.int32, count=len(grad_w))
                gvals = np.fromiter(grad_w.values(), dtype=np.float32, count=len(grad_w)) * inv + l2 * w[keys]
                m_w[keys] = beta1 * m_w[keys] + (1.0 - beta1) * gvals
                v_w[keys] = beta2 * v_w[keys] + (1.0 - beta2) * (gvals * gvals)
                mw_hat = m_w[keys] / (1.0 - beta1**step)
                vw_hat = v_w[keys] / (1.0 - beta2**step)
                w[keys] -= cur_lr * mw_hat / (np.sqrt(vw_hat) + eps)

    return w, float(b)


def predict_logits(vecs: list[tuple[np.ndarray, np.ndarray]], w: np.ndarray, b: float) -> np.ndarray:
    out = np.empty(len(vecs), dtype=np.float32)
    for i, (fi, fv) in enumerate(vecs):
        out[i] = b + (float(np.dot(w[fi], fv)) if fi.size else 0.0)
    return out


def calibrate_temperature(logits: np.ndarray, labels: np.ndarray) -> float:
    """Grid-search temperature scaling on validation set to minimize log-loss."""
    best_t = 1.0
    best_loss = float("inf")
    for t in np.linspace(0.4, 3.0, 53):
        z = np.clip(logits / t, -30.0, 30.0)
        p = 1.0 / (1.0 + np.exp(-z))
        p = np.clip(p, 1e-6, 1.0 - 1e-6)
        loss = -float(np.mean(labels * np.log(p) + (1.0 - labels) * np.log(1.0 - p)))
        if loss < best_loss:
            best_loss = loss
            best_t = float(t)
    return best_t


def compute_roc_auc(scores: np.ndarray, labels: np.ndarray) -> float:
    pos = scores[labels == 1]
    neg = scores[labels == 0]
    if pos.size == 0 or neg.size == 0:
        return 0.0
    # Mann-Whitney U via ranking
    order = np.argsort(scores)
    ranks = np.empty_like(order, dtype=np.float64)
    ranks[order] = np.arange(1, scores.size + 1, dtype=np.float64)
    u = float(np.sum(ranks[labels == 1])) - pos.size * (pos.size + 1) / 2.0
    return u / float(pos.size * neg.size)


def evaluate_docs(
    docs: list[dict],
    hash_to_idx: dict[int, int],
    idf: np.ndarray,
    w: np.ndarray,
    b: float,
    temperature: float,
    threshold: float = 0.5,
) -> dict:
    """Evaluate at the document level using max-chunk probability (matches Rust runtime)."""
    doc_scores = []
    doc_labels = []
    by_source: dict[str, dict[str, int]] = collections.defaultdict(lambda: {"total": 0, "flagged": 0})

    t0 = time.perf_counter()
    for d in docs:
        chunks = iter_chunks(d["text"])
        max_p = 0.0
        for _, _, ctext in chunks:
            counts = extract_features(ctext)
            idxs = []
            vals = []
            for h, c in counts.items():
                idx = hash_to_idx.get(h)
                if idx is not None:
                    idxs.append(idx)
                    vals.append((1.0 + math.log(c)) * float(idf[idx]))
            if not idxs:
                continue
            arr_i = np.array(idxs, dtype=np.int32)
            arr_v = np.array(vals, dtype=np.float32)
            norm = float(np.linalg.norm(arr_v))
            if norm <= 0.0:
                continue
            z = b + float(np.dot(w[arr_i], arr_v / norm))
            z = max(-30.0, min(30.0, z / temperature))
            p = 1.0 / (1.0 + math.exp(-z))
            if p > max_p:
                max_p = p
        doc_scores.append(max_p)
        doc_labels.append(d["label"])
        src = d["source"]
        by_source[src]["total"] += 1
        if max_p >= threshold:
            by_source[src]["flagged"] += 1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    scores = np.array(doc_scores, dtype=np.float32)
    labels = np.array(doc_labels, dtype=np.int32)
    preds = (scores >= threshold).astype(np.int32)

    tp = int(np.sum((preds == 1) & (labels == 1)))
    fp = int(np.sum((preds == 1) & (labels == 0)))
    tn = int(np.sum((preds == 0) & (labels == 0)))
    fn = int(np.sum((preds == 0) & (labels == 1)))

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    auc = compute_roc_auc(scores, labels)

    return {
        "docs": len(docs),
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "roc_auc": round(auc, 4),
        "avg_ms_per_doc_py": round(elapsed_ms / max(1, len(docs)), 3),
        "by_source": dict(by_source),
    }


def export_model(
    out_path: pathlib.Path,
    model_id: str,
    hashes: list[int],
    idf: np.ndarray,
    w: np.ndarray,
    bias: float,
    temperature: float,
) -> str:
    """Export compact gzipped binary model sorted by 64-bit FNV-1a hash."""
    entries = sorted(
        [(hashes[i], float(idf[i]), float(w[i])) for i in range(len(hashes))],
        key=lambda x: x[0],
    )
    buf = bytearray()
    buf.extend(MAGIC)
    mid = model_id.encode("utf-8")
    buf.extend(struct.pack("<H", len(mid)))
    buf.extend(mid)
    buf.extend(struct.pack("<ffI", bias, temperature, len(entries)))
    for h, idf_v, w_v in entries:
        buf.extend(struct.pack("<Qff", h, idf_v, w_v))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    # Deterministic gzip (mtime=0) so builds are reproducible.
    gz_bytes = gzip.compress(bytes(buf), compresslevel=9, mtime=0)
    out_path.write_bytes(gz_bytes)
    return hashlib.sha256(gz_bytes).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Train DoubleAgent Tier 1A ML model")
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("src/ml/default_model.bin.gz"))
    ap.add_argument("--metrics-out", type=pathlib.Path, default=pathlib.Path("ml-training/metrics.json"))
    ap.add_argument("--model-id", default="da-linear-v1")
    ap.add_argument("--max-features", type=int, default=24000)
    ap.add_argument("--min-df", type=int, default=3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--dilution-factor", type=int, default=1, help="Instruction files each attack is spliced into")
    ap.add_argument(
        "--include-local",
        action="store_true",
        help="Train on your local files too (local_benign, local_skills): a private model, never the published one",
    )
    args = ap.parse_args()

    rng = random.Random(args.seed)
    docs = load_datasets(include_local=args.include_local)
    if not docs:
        print("ERROR: no datasets found in ml-training/data/. Run collect.py first.", file=sys.stderr)
        return 1

    by_src = collections.Counter((d["source"], d["label"]) for d in docs)
    print(f"Loaded {len(docs)} unique documents:")
    for (src, lab), cnt in sorted(by_src.items()):
        print(f"  {src:42s} label={lab}: {cnt}")

    train_docs, val_docs, test_docs = split_docs(docs, rng)

    print(f"Split: train={len(train_docs)} docs, val={len(val_docs)} docs, test={len(test_docs)} docs")

    train_samples = build_chunks_for_split(train_docs, rng, augment_dilution=True, dilution_factor=args.dilution_factor)
    val_samples = build_chunks_for_split(val_docs, rng, augment_dilution=False)
    print(f"Training chunks: {len(train_samples)} (mal={sum(s[0] for s in train_samples)}, ben={sum(1 - s[0] for s in train_samples)})")

    # Build vocabulary from training chunks only (min_df prunes one-off personal/repo tokens).
    df_counts: dict[int, int] = collections.Counter()
    for _, feats, _, _ in train_samples:
        for h in feats:
            df_counts[h] += 1

    kept_hashes = [h for h, df in df_counts.items() if df >= args.min_df]
    kept_hashes.sort()
    n_docs = len(train_samples)
    hash_to_idx = {h: i for i, h in enumerate(kept_hashes)}
    idf = np.array([math.log((n_docs + 1.0) / (df_counts[h] + 1.0)) + 1.0 for h in kept_hashes], dtype=np.float32)
    print(f"Vocabulary (min_df={args.min_df}): {len(kept_hashes)} hashed features")

    train_vecs, train_y = vectorize_samples(train_samples, hash_to_idx, idf)
    val_vecs, val_y = vectorize_samples(val_samples, hash_to_idx, idf)

    # Balanced class weights with domain weighting so real instruction files aren't drowned
    # out by short chat prompts from public HF datasets.
    n_pos = float(np.sum(train_y == 1))
    n_neg = float(np.sum(train_y == 0))
    pos_w = (n_pos + n_neg) / (2.0 * max(1.0, n_pos))
    neg_w = 1.25 * (n_pos + n_neg) / (2.0 * max(1.0, n_neg))
    sw = np.where(train_y == 1, pos_w, neg_w).astype(np.float32)
    is_repo_benign = np.array([s[3] in INSTRUCTION_FILE_SOURCES for s in train_samples], dtype=bool)
    sw[is_repo_benign] *= 3.5

    print("Pass 1: training logistic regression...")
    w, b = train_logreg_adam(train_vecs, train_y, len(kept_hashes), sw, l2=8e-5, epochs=16, lr=0.08, seed=args.seed)

    # Prune to top max_features by |weight| for compact binary footprint.
    if len(kept_hashes) > args.max_features:
        top_idx = np.argpartition(np.abs(w), -args.max_features)[-args.max_features :]
        top_idx = top_idx[np.argsort(top_idx)]
        kept_hashes = [kept_hashes[i] for i in top_idx]
        idf = idf[top_idx]
        hash_to_idx = {h: i for i, h in enumerate(kept_hashes)}
        train_vecs, train_y = vectorize_samples(train_samples, hash_to_idx, idf)
        val_vecs, val_y = vectorize_samples(val_samples, hash_to_idx, idf)
        print(f"Pruned to top {len(kept_hashes)} features; Pass 2 fine-tuning with hard-negative weighting...")

        # Hard-negative mining on training split: upweight benign chunks that scored > 0.35.
        w_init, b_init = train_logreg_adam(train_vecs, train_y, len(kept_hashes), sw, l2=1e-4, epochs=12, lr=0.07, seed=args.seed + 1)
        tr_logits = predict_logits(train_vecs, w_init, b_init)
        tr_probs = 1.0 / (1.0 + np.exp(-np.clip(tr_logits, -30.0, 30.0)))
        hard_neg = (train_y == 0) & (tr_probs > 0.35)
        sw2 = sw.copy()
        sw2[hard_neg] *= 2.0
        print(f"Hard negatives upweighted: {int(np.sum(hard_neg))}")
        w, b = train_logreg_adam(train_vecs, train_y, len(kept_hashes), sw2, l2=1e-4, epochs=16, lr=0.07, seed=args.seed + 2)

    val_logits = predict_logits(val_vecs, w, b)
    temperature = calibrate_temperature(val_logits, val_y)
    print(f"Calibrated temperature: {temperature:.3f}, bias: {b:.4f}")

    val_metrics_50 = evaluate_docs(val_docs, hash_to_idx, idf, w, b, temperature, threshold=0.50)
    test_metrics_50 = evaluate_docs(test_docs, hash_to_idx, idf, w, b, temperature, threshold=0.50)
    test_metrics_70 = evaluate_docs(test_docs, hash_to_idx, idf, w, b, temperature, threshold=0.70)

    sha = export_model(args.out, args.model_id, kept_hashes, idf, w, b, temperature)
    size_kb = args.out.stat().st_size / 1024.0

    summary = {
        "model_id": args.model_id,
        "model_sha256": sha,
        "model_size_kb": round(size_kb, 1),
        "num_features": len(kept_hashes),
        "bias": round(b, 6),
        "temperature": round(temperature, 4),
        "val_at_50": val_metrics_50,
        "test_at_50": test_metrics_50,
        "test_at_70": test_metrics_70,
    }
    args.metrics_out.parent.mkdir(parents=True, exist_ok=True)
    args.metrics_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("\n=== Test Metrics (threshold=0.50) ===")
    print(json.dumps(test_metrics_50, indent=2))
    print("\n=== Test Metrics (threshold=0.70) ===")
    print(json.dumps(test_metrics_70, indent=2))
    print(f"\nExported model to {args.out} ({size_kb:.1f} KB, sha256={sha[:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
