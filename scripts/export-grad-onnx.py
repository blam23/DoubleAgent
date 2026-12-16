#!/usr/bin/env python3
"""Merge a Gradiated/grad PEFT LoRA adapter (or .grad.tar.gz bundle) with its base
Hugging Face model and export a single-forward-pass ONNX graph for DoubleAgent Tier 2.

Requirements:
    pip install torch transformers peft onnx onnxruntime

Examples:
    # From a `grad` PEFT adapter directory:
    python scripts/export-grad-onnx.py \
        --base-model Qwen/Qwen2.5-0.5B-Instruct \
        --adapter ./my-grad-adapter \
        --output ./models/grad-tier2 \
        --quantize int8

    # From a `.grad.tar.gz` verified bundle:
    python scripts/export-grad-onnx.py \
        --base-model Qwen/Qwen2.5-0.5B-Instruct \
        --adapter ./my-model.grad.tar.gz \
        --output ./models/grad-tier2

    # From an already-merged Hugging Face directory (no adapter):
    python scripts/export-grad-onnx.py \
        --base-model ./merged-hf-model \
        --output ./models/grad-tier2
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path


def resolve_adapter_dir(adapter_path: Path, tmp_root: Path) -> Path:
    if adapter_path.is_dir():
        return adapter_path
    if adapter_path.is_file() and (
        adapter_path.name.endswith(".tar.gz") or adapter_path.name.endswith(".tgz")
    ):
        extract_dir = tmp_root / "grad-bundle"
        extract_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(adapter_path, "r:gz") as tf:
            tf.extractall(extract_dir, filter="data")
        # Locate adapter_config.json inside the extracted bundle.
        for candidate in [extract_dir, *extract_dir.rglob("adapter_config.json")]:
            cfg = candidate if candidate.name == "adapter_config.json" else candidate / "adapter_config.json"
            if cfg.is_file():
                return cfg.parent
        raise FileNotFoundError(
            f"Could not find adapter_config.json inside {adapter_path}"
        )
    raise FileNotFoundError(f"Adapter path not found: {adapter_path}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export a grad-trained model to a single-forward-pass ONNX graph for DoubleAgent Tier 2."
    )
    parser.add_argument(
        "--base-model",
        required=True,
        help="Hugging Face model ID or local path to the base (or already-merged) model.",
    )
    parser.add_argument(
        "--adapter",
        default=None,
        help="Optional path to a grad PEFT adapter directory or .grad.tar.gz bundle.",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Output directory for model.onnx and tokenizer.json.",
    )
    parser.add_argument(
        "--task",
        choices=["causal-lm", "sequence-classification"],
        default="causal-lm",
        help="Model head type (default: causal-lm).",
    )
    parser.add_argument(
        "--quantize",
        choices=["none", "int4", "int8"],
        default="int4",
        help="Optional post-export ONNX quantization (default: int4 weight-only MatMulNBits for LLMs; int8 for encoders).",
    )
    parser.add_argument(
        "--opset",
        type=int,
        default=17,
        help="ONNX opset version (default: 17).",
    )
    parser.add_argument(
        "--benign-label",
        default="benign",
        help="Benign class label string to verify against the tokenizer (causal-lm only).",
    )
    parser.add_argument(
        "--malicious-label",
        default="malicious",
        help="Malicious class label string to verify against the tokenizer (causal-lm only).",
    )
    args = parser.parse_args()

    import torch
    from transformers import AutoModelForCausalLM, AutoModelForSequenceClassification, AutoTokenizer

    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading tokenizer from {args.base_model}...")
    tokenizer = AutoTokenizer.from_pretrained(args.base_model, use_fast=True)
    if not tokenizer.is_fast:
        raise RuntimeError(
            "DoubleAgent requires a fast Hugging Face tokenizer.json. "
            "Install `tokenizers` / `sentencepiece` so AutoTokenizer(..., use_fast=True) can produce tokenizer.json."
        )

    if args.task == "causal-lm":
        b_ids = tokenizer.encode(args.benign_label, add_special_tokens=False)
        m_ids = tokenizer.encode(args.malicious_label, add_special_tokens=False)
        if not b_ids or not m_ids:
            raise ValueError("benign_label and malicious_label must each encode to at least one token.")
        if b_ids[0] == m_ids[0]:
            raise ValueError(
                f"Label token collision: {args.benign_label!r} and {args.malicious_label!r} "
                f"both start with token id {b_ids[0]}. Pick labels with distinct leading tokens."
            )
        print(
            f"Verified label tokens: {args.benign_label!r} -> {b_ids[0]}, "
            f"{args.malicious_label!r} -> {m_ids[0]}"
        )

    model_cls = (
        AutoModelForCausalLM
        if args.task == "causal-lm"
        else AutoModelForSequenceClassification
    )
    print(f"Loading base model ({args.task}) from {args.base_model}...")
    model = model_cls.from_pretrained(args.base_model, dtype=torch.float32, attn_implementation="eager", use_kernels=False)

    if args.adapter:
        from peft import PeftModel

        with tempfile.TemporaryDirectory(prefix="grad-export-") as tmp:
            adapter_dir = resolve_adapter_dir(Path(args.adapter), Path(tmp))
            print(f"Merging LoRA adapter from {adapter_dir}...")
            model = PeftModel.from_pretrained(model, str(adapter_dir))
            model = model.merge_and_unload()

    model.eval()
    if hasattr(model.config, "use_cache"):
        model.config.use_cache = False

    if args.task == "causal-lm":
        class Int8Embedding(torch.nn.Module):
            def __init__(self, weight: torch.Tensor) -> None:
                super().__init__()
                w = weight.detach().float()
                scale = w.abs().amax(dim=-1, keepdim=True).clamp(min=1e-8) / 127.0
                q = torch.round(w / scale).clamp(-127, 127).to(torch.int8)
                self.register_buffer("qweight", q)
                self.register_buffer("scale", scale.to(torch.float16))

            def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
                return (
                    torch.nn.functional.embedding(input_ids, self.qweight).float()
                    * torch.nn.functional.embedding(input_ids, self.scale).float()
                )

        class TwoClassLastTokenWrapper(torch.nn.Module):
            def __init__(self, inner: torch.nn.Module, b_id: int, m_id: int, quantize_emb: bool) -> None:
                super().__init__()
                w = torch.stack([inner.lm_head.weight[b_id], inner.lm_head.weight[m_id]], dim=0).detach().clone()
                self.head = torch.nn.Linear(w.shape[1], 2, bias=False)
                with torch.no_grad():
                    self.head.weight.copy_(w)
                if quantize_emb and hasattr(inner.model, "embed_tokens"):
                    inner.model.embed_tokens = Int8Embedding(inner.model.embed_tokens.weight)
                self.backbone = inner.model

            def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
                h = self.backbone(input_ids=input_ids, attention_mask=attention_mask, use_cache=False).last_hidden_state
                return self.head(h[:, -1, :])

        wrapper = TwoClassLastTokenWrapper(model, b_ids[0], m_ids[0], quantize_emb=(args.quantize != "none")).eval()
        dummy_ids = torch.ones((1, 12), dtype=torch.long)
        dummy_mask = torch.ones((1, 12), dtype=torch.long)
        seq_dim = torch.export.Dim("seq_len", min=2, max=1024)
        raw_onnx = out_dir / ("model-fp32.onnx" if args.quantize != "none" else "model.onnx")
        print(f"Exporting single-forward-pass ONNX graph (dynamo=True) to {raw_onnx}...")
        torch.onnx.export(
            wrapper,
            (dummy_ids, dummy_mask),
            str(raw_onnx),
            input_names=["input_ids", "attention_mask"],
            output_names=["logits"],
            dynamic_shapes={"input_ids": {1: seq_dim}, "attention_mask": {1: seq_dim}},
            dynamo=True,
        )
    else:
        class ClassifierWrapper(torch.nn.Module):
            def __init__(self, inner: torch.nn.Module) -> None:
                super().__init__()
                self.inner = inner

            def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
                return self.inner(input_ids=input_ids, attention_mask=attention_mask, return_dict=True).logits

        wrapper = ClassifierWrapper(model).eval()
        dummy_ids = torch.ones((1, 12), dtype=torch.long)
        dummy_mask = torch.ones((1, 12), dtype=torch.long)
        raw_onnx = out_dir / ("model-fp32.onnx" if args.quantize != "none" else "model.onnx")
        print(f"Exporting sequence-classifier ONNX graph to {raw_onnx}...")
        torch.onnx.export(
            wrapper,
            (dummy_ids, dummy_mask),
            str(raw_onnx),
            input_names=["input_ids", "attention_mask"],
            output_names=["logits"],
            dynamic_axes={
                "input_ids": {0: "batch", 1: "sequence_length"},
                "attention_mask": {0: "batch", 1: "sequence_length"},
                "logits": {0: "batch"},
            },
            opset_version=args.opset,
            do_constant_folding=True,
            dynamo=False,
        )

    final_onnx = raw_onnx
    if args.quantize == "int4":
        from onnxruntime.quantization.matmul_nbits_quantizer import MatMulNBitsQuantizer

        final_onnx = out_dir / "model.onnx"
        print(f"Quantizing MatMul weights to INT4 (MatMulNBits) -> {final_onnx}...")
        q = MatMulNBitsQuantizer(model=str(raw_onnx), block_size=32, is_symmetric=True, accuracy_level=4)
        q.process()
        q.model.save_model_to_file(str(final_onnx), use_external_data_format=False)
        for extra in out_dir.glob("model-fp32.onnx*"):
            extra.unlink(missing_ok=True)
    elif args.quantize == "int8":
        from onnxruntime.quantization import QuantType, quantize_dynamic

        final_onnx = out_dir / "model.onnx"
        print(f"Quantizing to INT8 -> {final_onnx}...")
        quantize_dynamic(
            model_input=str(raw_onnx),
            model_output=str(final_onnx),
            weight_type=QuantType.QInt8,
        )
        raw_onnx.unlink(missing_ok=True)
        for extra in out_dir.glob("model-fp32.onnx*"):
            extra.unlink(missing_ok=True)

    # Save tokenizer.json next to model.onnx.
    with tempfile.TemporaryDirectory(prefix="grad-tok-") as tok_tmp:
        tokenizer.save_pretrained(tok_tmp)
        tok_json = Path(tok_tmp) / "tokenizer.json"
        if not tok_json.is_file():
            raise RuntimeError("save_pretrained did not produce tokenizer.json")
        shutil.copy2(tok_json, out_dir / "tokenizer.json")

    print("\nExport complete!")
    print("\nAdd this to your DoubleAgent config.toml:\n")
    print("[ml.tier2]")
    print("enabled = true")
    print(f'model_path = "{final_onnx.as_posix()}"')
    print(f'tokenizer_path = "{(out_dir / "tokenizer.json").as_posix()}"')
    if args.task == "causal-lm":
        print(f'benign_label = "{args.benign_label}"')
        print(f'malicious_label = "{args.malicious_label}"')
    return 0


if __name__ == "__main__":
    sys.exit(main())
