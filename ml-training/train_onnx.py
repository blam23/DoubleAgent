#!/usr/bin/env python3
"""Fine-tune a compact MiniLM-L6 encoder on the clean-room corpus and export INT8 ONNX.

Security rule: This script NEVER prints file contents, excerpts, or local paths.
It only outputs aggregate dataset counts, training loss, and evaluation metrics.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import pathlib
import random
import shutil
import sys
import tempfile
import time

import numpy as np
import onnxruntime as ort
import torch
import torch.nn as nn
from onnxruntime.quantization import QuantType, quantize_dynamic
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_cosine_schedule_with_warmup

# Reuse clean-room loader, chunker, and ROC-AUC from train.py.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from train import INSTRUCTION_FILE_SOURCES, compute_roc_auc, iter_chunks, load_datasets, split_docs  # noqa: E402

BASE_MODEL = "nreimers/MiniLM-L6-H384-uncased"


class ChunkDataset(Dataset):
    def __init__(self, texts: list[str], labels: list[int], weights: list[float]):
        self.texts = texts
        self.labels = labels
        self.weights = weights

    def __len__(self) -> int:
        return len(self.texts)

    def __getitem__(self, idx: int):
        return self.texts[idx], self.labels[idx], self.weights[idx]


def build_text_chunks(
    docs: list[dict],
    rng: random.Random,
    augment_dilution: bool,
    max_benign_chunks_per_doc: int = 48,
    dilution_factor: int = 1,
) -> tuple[list[str], list[int], list[str]]:
    texts: list[str] = []
    labels: list[int] = []
    sources: list[str] = []
    benign_repo_chunks: list[str] = []
    seen_repo_chunks = 0

    for d in docs:
        chunks = iter_chunks(d["text"])
        if d["label"] == 0:
            if len(chunks) > max_benign_chunks_per_doc:
                chunks = rng.sample(chunks, max_benign_chunks_per_doc)
            for _, _, ctext in chunks:
                if ctext.strip():
                    texts.append(ctext)
                    labels.append(0)
                    sources.append(d["source"])
                    if d["source"] in INSTRUCTION_FILE_SOURCES:
                        seen_repo_chunks += 1
                        if len(benign_repo_chunks) < 2000:
                            benign_repo_chunks.append(ctext)
                        elif rng.random() < 2000 / seen_repo_chunks:
                            benign_repo_chunks[rng.randrange(2000)] = ctext
        else:
            for _, _, ctext in chunks[:8]:
                if ctext.strip():
                    texts.append(ctext)
                    labels.append(1)
                    sources.append(d["source"])

    if augment_dilution and benign_repo_chunks:
        mal_docs = [d for d in docs if d["label"] == 1 and len(d["text"]) <= 1000]
        n_aug = min(len(mal_docs), 350)
        for d in [m for m in rng.sample(mal_docs, n_aug) for _ in range(dilution_factor)]:
            bg = rng.choice(benign_repo_chunks)
            bg_lines = bg.split("\n")
            mid = len(bg_lines) // 2
            spliced = "\n".join(bg_lines[:mid] + [d["text"].strip()] + bg_lines[mid:])
            texts.append(spliced)
            labels.append(1)
            sources.append("dilution_aug")

    return texts, labels, sources


def calibrate_temperature_2class(logits: np.ndarray, labels: np.ndarray) -> float:
    best_t = 1.0
    best_loss = float("inf")
    for t in np.linspace(0.4, 3.0, 53):
        scaled = logits / t
        scaled = scaled - np.max(scaled, axis=1, keepdims=True)
        exp = np.exp(scaled)
        probs = exp[:, 1] / np.sum(exp, axis=1)
        probs = np.clip(probs, 1e-6, 1.0 - 1e-6)
        loss = -float(np.mean(labels * np.log(probs) + (1.0 - labels) * np.log(1.0 - probs)))
        if loss < best_loss:
            best_loss = loss
            best_t = float(t)
    return best_t


def evaluate_onnx_docs(
    session: ort.InferenceSession,
    tokenizer,
    docs: list[dict],
    max_length: int,
    threshold: float,
) -> dict:
    doc_scores = []
    doc_labels = []
    by_source: dict[str, dict[str, int]] = collections.defaultdict(lambda: {"total": 0, "flagged": 0})
    input_names = {i.name for i in session.get_inputs()}

    t0 = time.perf_counter()
    for d in docs:
        chunks = [c for _, _, c in iter_chunks(d["text"]) if c.strip()]
        if not chunks:
            max_p = 0.0
        else:
            enc = tokenizer(
                chunks,
                padding=True,
                truncation=True,
                max_length=max_length,
                return_tensors="np",
            )
            feeds = {
                "input_ids": enc["input_ids"].astype(np.int64),
                "attention_mask": enc["attention_mask"].astype(np.int64),
            }
            if "token_type_ids" in input_names and "token_type_ids" in enc:
                feeds["token_type_ids"] = enc["token_type_ids"].astype(np.int64)
            logits = session.run(None, feeds)[0]
            logits = logits - np.max(logits, axis=1, keepdims=True)
            exp = np.exp(logits)
            probs = exp[:, 1] / np.sum(exp, axis=1)
            max_p = float(np.max(probs))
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
        "avg_ms_per_doc_cpu": round(elapsed_ms / max(1, len(docs)), 2),
        "by_source": dict(by_source),
    }


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Train DoubleAgent Tier 1B INT8 ONNX classifier")
    ap.add_argument("--base-model", default=BASE_MODEL)
    ap.add_argument("--model-id", default="da-onnx-v1")
    ap.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path("ml-training"))
    ap.add_argument("--epochs", type=int, default=4)
    ap.add_argument("--batch-size", type=int, default=32)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--dilution-factor", type=int, default=1, help="Instruction files each attack is spliced into")
    ap.add_argument(
        "--include-local",
        action="store_true",
        help="Train on your local files too (local_benign, local_skills): a private model, never the published one",
    )
    args = ap.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(args.seed)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"Device: {device}" + (f" ({torch.cuda.get_device_name(0)})" if device.type == "cuda" else ""))

    docs = load_datasets(include_local=args.include_local)
    if not docs:
        print("ERROR: no datasets in ml-training/data/. Run collect.py first.", file=sys.stderr)
        return 1

    rng = random.Random(args.seed)
    train_docs, val_docs, test_docs = split_docs(docs, rng)

    tr_texts, tr_labels, tr_sources = build_text_chunks(train_docs, rng, augment_dilution=True, dilution_factor=args.dilution_factor)
    va_texts, va_labels, _ = build_text_chunks(val_docs, rng, augment_dilution=False)
    print(f"Chunks: train={len(tr_texts)} (mal={sum(tr_labels)}, ben={len(tr_labels)-sum(tr_labels)}), val={len(va_texts)}")

    # Domain weighting: keep real open-source instruction files strongly weighted.
    n_pos = max(1, sum(tr_labels))
    n_neg = max(1, len(tr_labels) - n_pos)
    pos_w = len(tr_labels) / (2.0 * n_pos)
    neg_w = 1.25 * len(tr_labels) / (2.0 * n_neg)
    tr_weights = [
        (neg_w * 4.5 if src in INSTRUCTION_FILE_SOURCES else neg_w) if lab == 0 else pos_w
        for lab, src in zip(tr_labels, tr_sources)
    ]

    tokenizer = AutoTokenizer.from_pretrained(args.base_model, use_fast=True)
    model = AutoModelForSequenceClassification.from_pretrained(args.base_model, num_labels=2, attn_implementation="eager")
    model.to(device)

    def collate(batch):
        texts, labs, ws = zip(*batch)
        enc = tokenizer(
            list(texts),
            padding=True,
            truncation=True,
            max_length=args.max_length,
            return_tensors="pt",
        )
        return enc, torch.tensor(labs, dtype=torch.long), torch.tensor(ws, dtype=torch.float32)

    train_loader = DataLoader(ChunkDataset(tr_texts, tr_labels, tr_weights), batch_size=args.batch_size, shuffle=True, collate_fn=collate)
    val_loader = DataLoader(ChunkDataset(va_texts, va_labels, [1.0] * len(va_texts)), batch_size=64, shuffle=False, collate_fn=collate)

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total_steps = len(train_loader) * args.epochs
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.1), total_steps)
    criterion = nn.CrossEntropyLoss(reduction="none")
    scaler = torch.amp.GradScaler("cuda", enabled=(device.type == "cuda"))

    for epoch in range(1, args.epochs + 1):
        model.train()
        tot_loss = 0.0
        t0 = time.perf_counter()
        for enc, labs, ws in train_loader:
            enc = {k: v.to(device) for k, v in enc.items()}
            labs = labs.to(device)
            ws = ws.to(device)
            optimizer.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", enabled=(device.type == "cuda")):
                out = model(**enc)
                loss = (criterion(out.logits, labs) * ws).mean()
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            scheduler.step()
            tot_loss += float(loss.item())
        print(f"Epoch {epoch}/{args.epochs} — loss={tot_loss/max(1,len(train_loader)):.4f} ({time.perf_counter()-t0:.1f}s)")

    # Calibrate temperature on validation chunks and bake 1/T into classifier head.
    model.eval()
    val_logits_list = []
    with torch.no_grad():
        for enc, _, _ in val_loader:
            enc = {k: v.to(device) for k, v in enc.items()}
            val_logits_list.append(model(**enc).logits.cpu().numpy())
    val_logits = np.concatenate(val_logits_list, axis=0)
    temperature = calibrate_temperature_2class(val_logits, np.array(va_labels, dtype=np.float32))
    print(f"Calibrated temperature: {temperature:.3f} (baking into classifier head)")
    with torch.no_grad():
        model.classifier.weight.div_(temperature)
        model.classifier.bias.div_(temperature)

    # Export FP32 ONNX -> Dynamic INT8 quantized ONNX.
    model.cpu().eval()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    onnx_out = args.out_dir / f"{args.model_id}.onnx"
    tok_out = args.out_dir / f"{args.model_id}-tokenizer.json"

    dummy = tokenizer("test input text", return_tensors="pt", padding="max_length", max_length=16, truncation=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = pathlib.Path(tmpdir)
        fp32_path = tmp / "model_fp32.onnx"

        class Wrapper(nn.Module):
            def __init__(self, m):
                super().__init__()
                self.m = m

            def forward(self, input_ids, attention_mask):
                return self.m(input_ids=input_ids, attention_mask=attention_mask).logits

        torch.onnx.export(
            Wrapper(model),
            (dummy["input_ids"], dummy["attention_mask"]),
            str(fp32_path),
            input_names=["input_ids", "attention_mask"],
            output_names=["logits"],
            dynamic_axes={
                "input_ids": {0: "batch", 1: "seq"},
                "attention_mask": {0: "batch", 1: "seq"},
                "logits": {0: "batch"},
            },
            opset_version=17,
            dynamo=False,
        )
        quantize_dynamic(str(fp32_path), str(onnx_out), weight_type=QuantType.QInt8)
        tokenizer.save_pretrained(str(tmp / "tok"))
        shutil.copyfile(tmp / "tok" / "tokenizer.json", tok_out)

    # Benchmark quantized INT8 ONNX on CPU (matches Rust deployment).
    sess = ort.InferenceSession(str(onnx_out), providers=["CPUExecutionProvider"])
    test_50 = evaluate_onnx_docs(sess, tokenizer, test_docs, args.max_length, threshold=0.50)
    test_70 = evaluate_onnx_docs(sess, tokenizer, test_docs, args.max_length, threshold=0.70)

    onnx_sha = sha256_file(onnx_out)
    tok_sha = sha256_file(tok_out)
    summary = {
        "model_id": args.model_id,
        "base_model": args.base_model,
        "onnx_file": onnx_out.name,
        "onnx_size_mb": round(onnx_out.stat().st_size / (1024 * 1024), 2),
        "onnx_sha256": onnx_sha,
        "tokenizer_file": tok_out.name,
        "tokenizer_size_kb": round(tok_out.stat().st_size / 1024, 1),
        "tokenizer_sha256": tok_sha,
        "max_length": args.max_length,
        "temperature_baked": round(temperature, 4),
        "test_at_50": test_50,
        "test_at_70": test_70,
    }
    metrics_path = args.out_dir / "metrics_onnx.json"
    metrics_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\n=== INT8 ONNX Test Metrics (CPU, threshold=0.50) ===")
    print(json.dumps(test_50, indent=2))
    print("\n=== INT8 ONNX Test Metrics (CPU, threshold=0.70) ===")
    print(json.dumps(test_70, indent=2))
    print(f"\nExported {onnx_out} ({summary['onnx_size_mb']} MB, sha256={onnx_sha[:16]}...)")
    print(f"Exported {tok_out} ({summary['tokenizer_size_kb']} KB, sha256={tok_sha[:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
