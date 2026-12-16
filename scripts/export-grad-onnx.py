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
        choices=["none", "int8"],
        default="none",
        help="Optional post-export ONNX quantization (default: none).",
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
    model = model_cls.from_pretrained(args.base_model, torch_dtype=torch.float32)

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

    class SinglePassWrapper(torch.nn.Module):
        def __init__(self, inner: torch.nn.Module, is_causal: bool) -> None:
            super().__init__()
            self.inner = inner
            self.is_causal = is_causal

        def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
            if self.is_causal:
                out = self.inner(
                    input_ids=input_ids,
                    attention_mask=attention_mask,
                    use_cache=False,
                    return_dict=True,
                )
            else:
                out = self.inner(
                    input_ids=input_ids,
                    attention_mask=attention_mask,
                    return_dict=True,
                )
            return out.logits

    wrapper = SinglePassWrapper(model, args.task == "causal-lm")
    dummy_ids = torch.ones((1, 8), dtype=torch.long)
    dummy_mask = torch.ones((1, 8), dtype=torch.long)

    raw_onnx = out_dir / ("model-fp32.onnx" if args.quantize != "none" else "model.onnx")
    print(f"Exporting single-forward-pass ONNX graph to {raw_onnx}...")
    torch.onnx.export(
        wrapper,
        (dummy_ids, dummy_mask),
        str(raw_onnx),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "sequence_length"},
            "attention_mask": {0: "batch", 1: "sequence_length"},
            "logits": {0: "batch", 1: "sequence_length"} if args.task == "causal-lm" else {0: "batch"},
        },
        opset_version=args.opset,
        do_constant_folding=True,
    )

    final_onnx = raw_onnx
    if args.quantize == "int8":
        from onnxruntime.quantization import QuantType, quantize_dynamic

        final_onnx = out_dir / "model.onnx"
        print(f"Quantizing to INT8 -> {final_onnx}...")
        quantize_dynamic(
            model_input=str(raw_onnx),
            model_output=str(final_onnx),
            weight_type=QuantType.QInt8,
        )
        raw_onnx.unlink(missing_ok=True)
        # Remove any external data file left from the fp32 export.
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
