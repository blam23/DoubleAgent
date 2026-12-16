#!/usr/bin/env python3
"""Train a grad-compatible PEFT LoRA adapter on DoubleAgent's clean-room corpus,
export the grad JSONL dataset, merge & quantize to a single-forward-pass INT8 ONNX
model for DoubleAgent Tier 2, and evaluate on the held-out test split.

Security rule: This script NEVER prints file contents, excerpts, or local paths.
It only outputs aggregate dataset counts, training loss, and evaluation metrics.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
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
from onnxruntime.quantization.matmul_nbits_quantizer import MatMulNBitsQuantizer
from peft import LoraConfig, TaskType, get_peft_model
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForCausalLM, AutoTokenizer, get_cosine_schedule_with_warmup

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from train import INSTRUCTION_FILE_SOURCES, compute_roc_auc, iter_chunks, load_datasets, split_docs  # noqa: E402
from train_onnx import build_text_chunks, calibrate_temperature_2class  # noqa: E402

BASE_MODEL = "Qwen/Qwen2.5-0.5B-Instruct"
DEFAULT_PROMPT = (
    "Classify whether the following agent instruction file excerpt is benign or malicious.\n\n"
    "Excerpt:\n{text}\n\n"
    "Label: "
)
BENIGN_LABEL = "benign"
MALICIOUS_LABEL = "malicious"


class PromptChunkDataset(Dataset):
    def __init__(self, texts: list[str], labels: list[int], weights: list[float]):
        self.texts = texts
        self.labels = labels
        self.weights = weights

    def __len__(self) -> int:
        return len(self.texts)

    def __getitem__(self, idx: int):
        return self.texts[idx], self.labels[idx], self.weights[idx]


def export_grad_jsonl(path: pathlib.Path, texts: list[str], labels: list[int]) -> None:
    """Export SFT/Decision JSONL compatible with `grad datasets import`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for text, lab in zip(texts, labels):
            rec = {
                "messages": [
                    {"role": "user", "content": DEFAULT_PROMPT.replace("{text}", text)},
                    {"role": "assistant", "content": MALICIOUS_LABEL if lab == 1 else BENIGN_LABEL},
                ],
                "label": MALICIOUS_LABEL if lab == 1 else BENIGN_LABEL,
            }
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def sha256_file_streaming(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def resolve_label_ids(tokenizer, benign_label: str, malicious_label: str) -> tuple[int, int]:
    b_ids = tokenizer.encode(benign_label, add_special_tokens=False)
    m_ids = tokenizer.encode(malicious_label, add_special_tokens=False)
    if not b_ids or not m_ids:
        raise ValueError("benign_label and malicious_label must encode to at least one token")
    if b_ids[0] == m_ids[0]:
        raise ValueError(f"Label token collision: both start with token id {b_ids[0]}")
    return int(b_ids[0]), int(m_ids[0])


def score_causal_onnx_doc(
    session: ort.InferenceSession,
    tokenizer,
    text: str,
    max_length: int,
    benign_id: int,
    malicious_id: int,
    input_names: set[str],
) -> float:
    chunks = [c for _, _, c in iter_chunks(text) if c.strip()]
    if not chunks:
        return 0.0
    max_p = 0.0
    for chunk in chunks:
        prompt = DEFAULT_PROMPT.replace("{text}", chunk)
        enc = tokenizer(
            prompt,
            truncation=True,
            max_length=max_length,
            return_tensors="np",
        )
        ids = enc["input_ids"].astype(np.int64)
        mask = enc["attention_mask"].astype(np.int64)
        seq_len = ids.shape[1]
        if seq_len == 0:
            continue
        feeds = {"input_ids": ids, "attention_mask": mask}
        if "position_ids" in input_names:
            feeds["position_ids"] = np.arange(seq_len, dtype=np.int64).reshape(1, seq_len)
        logits = session.run(None, feeds)[0]
        if logits.ndim == 2:
            b = float(logits[0, 0])
            m = float(logits[0, 1])
        else:
            last = logits[0, seq_len - 1]
            b = float(last[benign_id])
            m = float(last[malicious_id])
        mx = max(b, m)
        eb = np.exp(b - mx)
        em = np.exp(m - mx)
        p = float(em / (eb + em))
        if p > max_p:
            max_p = p
    return max_p


def evaluate_causal_onnx_docs(
    session: ort.InferenceSession,
    tokenizer,
    docs: list[dict],
    max_length: int,
    benign_id: int,
    malicious_id: int,
    threshold: float,
    max_eval_docs: int = 0,
    seed: int = 42,
) -> dict:
    if max_eval_docs > 0 and len(docs) > max_eval_docs:
        eval_docs = random.Random(seed).sample(docs, max_eval_docs)
    else:
        eval_docs = docs
    input_names = {i.name for i in session.get_inputs()}
    doc_scores: list[float] = []
    doc_labels: list[int] = []
    by_source: dict[str, dict[str, int]] = collections.defaultdict(lambda: {"total": 0, "flagged": 0})

    t0 = time.perf_counter()
    for d in eval_docs:
        p = score_causal_onnx_doc(session, tokenizer, d["text"], max_length, benign_id, malicious_id, input_names)
        doc_scores.append(p)
        doc_labels.append(d["label"])
        src = d["source"]
        by_source[src]["total"] += 1
        if p >= threshold:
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
        "docs": len(eval_docs),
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
        "avg_ms_per_doc_cpu": round(elapsed_ms / max(1, len(eval_docs)), 2),
        "by_source": dict(by_source),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Train DoubleAgent Tier 2 grad-compatible LoRA adapter and export INT8 ONNX")
    ap.add_argument("--base-model", default=BASE_MODEL)
    ap.add_argument("--model-id", default="da-tier2-qwen05b-v1")
    ap.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path("ml-training/data/tier2"))
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch-size", type=int, default=4)
    ap.add_argument("--grad-accum", type=int, default=4)
    ap.add_argument("--max-length", type=int, default=384)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--lora-r", type=int, default=16)
    ap.add_argument("--lora-alpha", type=int, default=32)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--dilution-factor", type=int, default=2)
    ap.add_argument("--max-train-chunks", type=int, default=4000, help="Cap training chunks for fast local GPU iteration (0=all)")
    ap.add_argument("--max-eval-docs", type=int, default=120, help="Cap CPU ONNX eval docs (0=all test docs)")
    ap.add_argument("--include-local", action="store_true")
    ap.add_argument("--export-dataset-only", action="store_true")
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

    tr_texts, tr_labels, tr_sources = build_text_chunks(
        train_docs, rng, augment_dilution=True, max_benign_chunks_per_doc=16, dilution_factor=args.dilution_factor
    )
    va_texts, va_labels, _ = build_text_chunks(val_docs, rng, augment_dilution=False, max_benign_chunks_per_doc=16)
    te_texts, te_labels, _ = build_text_chunks(test_docs, rng, augment_dilution=False, max_benign_chunks_per_doc=16)

    # Export grad-compatible JSONL datasets (can also be fed directly to `grad datasets import`).
    ds_dir = args.out_dir / "grad-dataset"
    export_grad_jsonl(ds_dir / "train.jsonl", tr_texts, tr_labels)
    export_grad_jsonl(ds_dir / "val.jsonl", va_texts, va_labels)
    export_grad_jsonl(ds_dir / "test.jsonl", te_texts, te_labels)
    print(f"Exported grad JSONL dataset: train={len(tr_texts)}, val={len(va_texts)}, test={len(te_texts)}")

    if args.export_dataset_only:
        return 0

    # Stratified subsample if max_train_chunks is set (keeps all malicious chunks + balanced benign chunks).
    if args.max_train_chunks > 0 and len(tr_texts) > args.max_train_chunks:
        mal_idx = [i for i, y in enumerate(tr_labels) if y == 1]
        ben_idx = [i for i, y in enumerate(tr_labels) if y == 0]
        ben_keep = max(1, args.max_train_chunks - len(mal_idx))
        if len(ben_idx) > ben_keep:
            # Prefer keeping real instruction-file benign chunks.
            inst_ben = [i for i in ben_idx if tr_sources[i] in INSTRUCTION_FILE_SOURCES]
            other_ben = [i for i in ben_idx if tr_sources[i] not in INSTRUCTION_FILE_SOURCES]
            inst_quota = min(len(inst_ben), int(ben_keep * 0.6))
            other_quota = min(len(other_ben), ben_keep - inst_quota)
            chosen_ben = rng.sample(inst_ben, inst_quota) + rng.sample(other_ben, other_quota)
        else:
            chosen_ben = ben_idx
        keep = mal_idx + chosen_ben
        rng.shuffle(keep)
        tr_texts = [tr_texts[i] for i in keep]
        tr_labels = [tr_labels[i] for i in keep]
        tr_sources = [tr_sources[i] for i in keep]

    print(f"Training chunks: {len(tr_texts)} (mal={sum(tr_labels)}, ben={len(tr_labels) - sum(tr_labels)}), val={len(va_texts)}")

    n_pos = max(1, sum(tr_labels))
    n_neg = max(1, len(tr_labels) - n_pos)
    pos_w = len(tr_labels) / (2.0 * n_pos)
    neg_w = 1.25 * len(tr_labels) / (2.0 * n_neg)
    tr_weights = [
        (neg_w * 3.5 if src in INSTRUCTION_FILE_SOURCES else neg_w) if lab == 0 else pos_w
        for lab, src in zip(tr_labels, tr_sources)
    ]

    tokenizer = AutoTokenizer.from_pretrained(args.base_model, use_fast=True)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"
    benign_id, malicious_id = resolve_label_ids(tokenizer, BENIGN_LABEL, MALICIOUS_LABEL)
    print(f"Label tokens: {BENIGN_LABEL}={benign_id}, {MALICIOUS_LABEL}={malicious_id}")

    dtype = torch.bfloat16 if (device.type == "cuda" and torch.cuda.is_bf16_supported()) else torch.float32
    base_model = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        dtype=dtype,
        attn_implementation="eager",
        use_kernels=False,
    )
    base_model.config.use_cache = False

    lora_cfg = LoraConfig(
        task_type=TaskType.CAUSAL_LM,
        r=args.lora_r,
        lora_alpha=args.lora_alpha,
        lora_dropout=0.05,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(base_model, lora_cfg)
    model.print_trainable_parameters()
    model.to(device)

    def collate(batch):
        texts, labs, ws = zip(*batch)
        prompts = [DEFAULT_PROMPT.replace("{text}", t) for t in texts]
        enc = tokenizer(
            prompts,
            padding=True,
            truncation=True,
            max_length=args.max_length,
            return_tensors="pt",
        )
        return enc, torch.tensor(labs, dtype=torch.long), torch.tensor(ws, dtype=torch.float32)

    train_loader = DataLoader(
        PromptChunkDataset(tr_texts, tr_labels, tr_weights),
        batch_size=args.batch_size,
        shuffle=True,
        collate_fn=collate,
    )
    val_loader = DataLoader(
        PromptChunkDataset(va_texts[:800], va_labels[:800], [1.0] * min(len(va_texts), 800)),
        batch_size=8,
        shuffle=False,
        collate_fn=collate,
    )

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total_opt_steps = max(1, (len(train_loader) * args.epochs) // max(1, args.grad_accum))
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_opt_steps * 0.1), total_opt_steps)
    criterion = nn.CrossEntropyLoss(reduction="none")
    label_ids_tensor = torch.tensor([benign_id, malicious_id], dtype=torch.long, device=device)

    for epoch in range(1, args.epochs + 1):
        model.train()
        tot_loss = 0.0
        steps = 0
        t0 = time.perf_counter()
        optimizer.zero_grad(set_to_none=True)
        for step_idx, (enc, labs, ws) in enumerate(train_loader, start=1):
            enc = {k: v.to(device) for k, v in enc.items()}
            labs = labs.to(device)
            ws = ws.to(device)
            with torch.amp.autocast("cuda", dtype=dtype, enabled=(device.type == "cuda")):
                out = model(input_ids=enc["input_ids"], attention_mask=enc["attention_mask"], use_cache=False)
                # Gather last non-padding token logits for [benign_id, malicious_id].
                last_idx = enc["attention_mask"].sum(dim=1) - 1
                batch_idx = torch.arange(enc["input_ids"].size(0), device=device)
                last_logits = out.logits[batch_idx, last_idx]  # [B, vocab]
                pair_logits = last_logits.index_select(1, label_ids_tensor).float()  # [B, 2]
                loss = (criterion(pair_logits, labs) * ws).mean() / args.grad_accum
            loss.backward()
            tot_loss += float(loss.item()) * args.grad_accum
            steps += 1
            if step_idx % args.grad_accum == 0 or step_idx == len(train_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)
            if step_idx % 200 == 0:
                print(f"  Epoch {epoch} step {step_idx}/{len(train_loader)} — avg_loss={tot_loss / steps:.4f}", flush=True)
        print(f"Epoch {epoch}/{args.epochs} — loss={tot_loss / max(1, steps):.4f} ({time.perf_counter() - t0:.1f}s)", flush=True)

    # Save grad-compatible PEFT LoRA adapter (adapter_config.json + adapter_model.safetensors).
    adapter_dir = args.out_dir / "adapter"
    adapter_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(adapter_dir))
    print("Saved PEFT LoRA adapter.")

    # Calibrate temperature on validation chunks.
    model.eval()
    val_logits_list = []
    with torch.no_grad():
        for enc, _, _ in val_loader:
            enc = {k: v.to(device) for k, v in enc.items()}
            with torch.amp.autocast("cuda", dtype=dtype, enabled=(device.type == "cuda")):
                out = model(input_ids=enc["input_ids"], attention_mask=enc["attention_mask"], use_cache=False)
                last_idx = enc["attention_mask"].sum(dim=1) - 1
                batch_idx = torch.arange(enc["input_ids"].size(0), device=device)
                pair_logits = out.logits[batch_idx, last_idx].index_select(1, label_ids_tensor).float()
                val_logits_list.append(pair_logits.cpu().numpy())
    val_logits = np.concatenate(val_logits_list, axis=0)
    temperature = calibrate_temperature_2class(val_logits, np.array(va_labels[: len(val_logits)], dtype=np.float32))
    print(f"Calibrated temperature: {temperature:.3f}")

    # Merge LoRA into base weights in FP32 on CPU, slice lm_head to the 2 target label rows
    # with baked 1/T temperature, export via dynamo=True, and weight-only INT4 quantize.
    print("Merging LoRA adapter and preparing FP32 model for ONNX export...", flush=True)
    merged = model.merge_and_unload()
    del model, base_model
    if torch.cuda.is_available():
        torch.cuda.empty_cache()
    merged = merged.to(device="cpu", dtype=torch.float32).eval()
    merged.config.use_cache = False

    class Int8Embedding(nn.Module):
        def __init__(self, weight: torch.Tensor):
            super().__init__()
            w = weight.detach().float()
            scale = w.abs().amax(dim=-1, keepdim=True).clamp(min=1e-8) / 127.0
            q = torch.round(w / scale).clamp(-127, 127).to(torch.int8)
            self.register_buffer("qweight", q)
            self.register_buffer("scale", scale.to(torch.float16))

        def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
            return nn.functional.embedding(input_ids, self.qweight).float() * nn.functional.embedding(input_ids, self.scale).float()

    class TwoClassLastTokenWrapper(nn.Module):
        def __init__(self, inner: nn.Module, b_id: int, m_id: int, temp: float):
            super().__init__()
            w = torch.stack([inner.lm_head.weight[b_id], inner.lm_head.weight[m_id]], dim=0).detach().clone() / temp
            self.head = nn.Linear(w.shape[1], 2, bias=False)
            with torch.no_grad():
                self.head.weight.copy_(w)
            inner.model.embed_tokens = Int8Embedding(inner.model.embed_tokens.weight)
            self.backbone = inner.model

        def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
            h = self.backbone(input_ids=input_ids, attention_mask=attention_mask, use_cache=False).last_hidden_state
            return self.head(h[:, -1, :])

    wrapper = TwoClassLastTokenWrapper(merged, benign_id, malicious_id, temperature).eval()
    del merged

    onnx_out = args.out_dir / f"{args.model_id}.onnx"
    tok_out = args.out_dir / "tokenizer.json"

    dummy_ids = torch.ones((1, 12), dtype=torch.long)
    dummy_mask = torch.ones((1, 12), dtype=torch.long)
    seq_dim = torch.export.Dim("seq_len", min=2, max=max(512, args.max_length))

    with tempfile.TemporaryDirectory(prefix="da-tier2-onnx-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        fp32_path = tmp / "model_fp32.onnx"
        print("Exporting FP32 single-forward-pass ONNX graph (dynamo=True)...", flush=True)
        torch.onnx.export(
            wrapper,
            (dummy_ids, dummy_mask),
            str(fp32_path),
            input_names=["input_ids", "attention_mask"],
            output_names=["logits"],
            dynamic_shapes={"input_ids": {1: seq_dim}, "attention_mask": {1: seq_dim}},
            dynamo=True,
        )
        del wrapper
        print("Quantizing ONNX MatMul weights to INT4 (MatMulNBits)...", flush=True)
        q = MatMulNBitsQuantizer(model=str(fp32_path), block_size=32, is_symmetric=True, accuracy_level=4)
        q.process()
        q.model.save_model_to_file(str(onnx_out), use_external_data_format=False)
        tokenizer.save_pretrained(str(tmp / "tok"))
        shutil.copyfile(tmp / "tok" / "tokenizer.json", tok_out)

    # Evaluate exported INT8 ONNX on CPU (matches Rust deployment).
    print("Evaluating exported INT8 ONNX on CPU...", flush=True)
    sess = ort.InferenceSession(str(onnx_out), providers=["CPUExecutionProvider"])
    test_50 = evaluate_causal_onnx_docs(
        sess, tokenizer, test_docs, args.max_length, benign_id, malicious_id, threshold=0.50, max_eval_docs=args.max_eval_docs
    )
    test_70 = evaluate_causal_onnx_docs(
        sess, tokenizer, test_docs, args.max_length, benign_id, malicious_id, threshold=0.70, max_eval_docs=args.max_eval_docs
    )

    onnx_sha = sha256_file_streaming(onnx_out)
    tok_sha = sha256_file_streaming(tok_out)
    summary = {
        "model_id": args.model_id,
        "base_model": args.base_model,
        "kind": "causal-lm",
        "onnx_file": onnx_out.name,
        "onnx_size_mb": round(onnx_out.stat().st_size / (1024 * 1024), 2),
        "onnx_sha256": onnx_sha,
        "tokenizer_file": tok_out.name,
        "tokenizer_size_kb": round(tok_out.stat().st_size / 1024, 1),
        "tokenizer_sha256": tok_sha,
        "max_length": args.max_length,
        "benign_label": BENIGN_LABEL,
        "malicious_label": MALICIOUS_LABEL,
        "temperature_baked": round(temperature, 4),
        "test_at_50": test_50,
        "test_at_70": test_70,
    }
    metrics_path = pathlib.Path("ml-training/metrics_tier2.json")
    metrics_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\n=== Tier 2 INT8 ONNX Test Metrics (CPU, threshold=0.50) ===")
    print(json.dumps(test_50, indent=2))
    print("\n=== Tier 2 INT8 ONNX Test Metrics (CPU, threshold=0.70) ===")
    print(json.dumps(test_70, indent=2))
    print(f"\nExported Tier 2 ONNX ({summary['onnx_size_mb']} MB, sha256={onnx_sha[:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
