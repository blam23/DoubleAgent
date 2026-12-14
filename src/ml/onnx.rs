//! Tier 1B local quantized ONNX transformer classifier (opt-in via `--features ml-onnx`).
//!
//! Runs a fine-tuned INT8 MiniLM-L6 encoder over overlapping text chunks using ONNX Runtime
//! (`ort`) and Hugging Face `tokenizers`, with batched per-line heatmap attribution.

use anyhow::{anyhow, Context as _, Result};
use ort::session::Session;
use ort::value::Tensor;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokenizers::{PaddingParams, PaddingStrategy, Tokenizer, TruncationParams};

use crate::ml::linear::{iter_chunks, Prediction};
use crate::model::MlLineHeat;

const MAX_LENGTH: usize = 256;

pub struct OnnxModel {
    pub model_id: String,
    pub sha256: String,
    session: Mutex<Session>,
    tokenizer: Tokenizer,
}

impl OnnxModel {
    pub fn from_files(model_path: &Path, tokenizer_path: &Path) -> Result<Arc<OnnxModel>> {
        let bytes = std::fs::read(model_path).with_context(|| format!("reading ONNX model {}", model_path.display()))?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let model_id = model_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "da-onnx-v1".to_string());

        let mut tokenizer =
            Tokenizer::from_file(tokenizer_path).map_err(|e| anyhow!("loading tokenizer {}: {e}", tokenizer_path.display()))?;
        tokenizer
            .with_truncation(Some(TruncationParams {
                max_length: MAX_LENGTH,
                ..Default::default()
            }))
            .map_err(|e| anyhow!("configuring tokenizer truncation: {e}"))?;
        tokenizer.with_padding(Some(PaddingParams {
            strategy: PaddingStrategy::BatchLongest,
            ..Default::default()
        }));

        let env = ort::init()
            .with_name("doubleagent")
            .build()
            .map_err(|e| anyhow!("initializing ONNX Runtime environment: {e}"))?;
        let session = Session::builder(&env)
            .map_err(|e| anyhow!("creating ONNX session builder: {e}"))?
            .with_intra_threads(2)
            .map_err(|e| anyhow!("setting ONNX threads: {e}"))?
            .commit_from_memory(&bytes)
            .map_err(|e| anyhow!("loading ONNX model {}: {e}", model_path.display()))?;

        Ok(Arc::new(OnnxModel {
            model_id,
            sha256,
            session: Mutex::new(session),
            tokenizer,
        }))
    }

    pub fn score(&self, text: &str) -> Result<Prediction> {
        let chunks = iter_chunks(text);
        let texts: Vec<&str> = chunks.iter().map(|(_, _, c)| c.as_str()).collect();
        if texts.is_empty() {
            return Ok(Prediction {
                score: 0,
                confidence: 0,
                label: "benign".to_string(),
                top_lines: None,
                line_heat: Vec::new(),
            });
        }

        let probs = self.score_batch(&texts)?;
        let mut best_idx = 0usize;
        let mut best_p = 0.0f64;
        for (i, &p) in probs.iter().enumerate() {
            if i == 0 || p > best_p {
                best_p = p;
                best_idx = i;
            }
        }

        let top_lines = Some((chunks[best_idx].0, chunks[best_idx].1));
        let score = (best_p * 100.0).round().clamp(0.0, 100.0) as u32;
        let confidence = ((best_p - 0.5).abs() * 200.0).round().clamp(0.0, 100.0) as u32;
        let label = if score >= 70 {
            "malicious"
        } else if score >= 45 {
            "suspicious"
        } else if score <= 20 {
            "benign"
        } else {
            "uncertain"
        };

        let line_heat = match top_lines {
            Some((s, e)) => self.compute_line_heat(text, s, e).unwrap_or_default(),
            None => Vec::new(),
        };

        Ok(Prediction {
            score,
            confidence,
            label: label.to_string(),
            top_lines,
            line_heat,
        })
    }

    /// Score every line of `text` (up to `max_lines`) in batches on a 0..=100 heat scale.
    pub fn score_lines(&self, text: &str, max_lines: usize) -> Result<Vec<u32>> {
        let norm = text.replace("\r\n", "\n").replace('\r', "\n");
        let slice: Vec<&str> = norm.split('\n').take(max_lines).collect();
        let mut non_empty_idx = Vec::new();
        let mut non_empty_text = Vec::new();
        for (i, raw) in slice.iter().enumerate() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                non_empty_idx.push(i);
                non_empty_text.push(trimmed);
            }
        }
        let mut scores = vec![0u32; slice.len()];
        if !non_empty_text.is_empty() {
            let probs = self.score_batch(&non_empty_text)?;
            for (idx, p) in non_empty_idx.into_iter().zip(probs) {
                scores[idx] = (p * 100.0).round().clamp(0.0, 100.0) as u32;
            }
        }
        Ok(scores)
    }

    fn compute_line_heat(&self, text: &str, start_line: usize, end_line: usize) -> Result<Vec<MlLineHeat>> {
        let norm = text.replace("\r\n", "\n").replace('\r', "\n");
        let lines: Vec<&str> = norm.split('\n').collect();
        if lines.is_empty() || start_line == 0 {
            return Ok(Vec::new());
        }
        let s = start_line.saturating_sub(1).min(lines.len().saturating_sub(1));
        let e = end_line.min(lines.len()).min(s + 24);
        let slice = &lines[s..e];

        let mut non_empty_idx = Vec::new();
        let mut non_empty_text = Vec::new();
        for (i, raw) in slice.iter().enumerate() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                non_empty_idx.push(i);
                non_empty_text.push(trimmed);
            }
        }

        let mut scores = vec![0u32; slice.len()];
        if !non_empty_text.is_empty() {
            let probs = self.score_batch(&non_empty_text)?;
            for (idx, p) in non_empty_idx.into_iter().zip(probs) {
                scores[idx] = (p * 100.0).round().clamp(0.0, 100.0) as u32;
            }
        }

        let mut out = Vec::with_capacity(slice.len());
        for (offset, raw_line) in slice.iter().enumerate() {
            let clean = crate::text::one_line(raw_line);
            let display: String = if clean.chars().count() > 160 {
                let mut t: String = clean.chars().take(157).collect();
                t.push_str("...");
                t
            } else {
                clean
            };
            out.push(MlLineHeat {
                line: s + offset + 1,
                score: scores[offset],
                text: display,
            });
        }
        Ok(out)
    }

    /// Run batched ONNX inference and return malicious probability per input string.
    fn score_batch(&self, texts: &[&str]) -> Result<Vec<f64>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let mut all_probs = Vec::with_capacity(texts.len());
        for batch in texts.chunks(16) {
            let encodings = self
                .tokenizer
                .encode_batch(batch.to_vec(), true)
                .map_err(|e| anyhow!("tokenizing batch: {e}"))?;
            let bsz = encodings.len();
            let seq_len = encodings.first().map(|e| e.len()).unwrap_or(0);
            if bsz == 0 || seq_len == 0 {
                all_probs.extend(std::iter::repeat_n(0.0, batch.len()));
                continue;
            }
            let mut input_ids = Vec::with_capacity(bsz * seq_len);
            let mut attention_mask = Vec::with_capacity(bsz * seq_len);
            for enc in &encodings {
                input_ids.extend(enc.get_ids().iter().map(|&x| x as i64));
                attention_mask.extend(enc.get_attention_mask().iter().map(|&x| x as i64));
            }

            let ids_tensor = Tensor::from_array(([bsz, seq_len], input_ids)).map_err(|e| anyhow!("building input_ids tensor: {e}"))?;
            let mask_tensor =
                Tensor::from_array(([bsz, seq_len], attention_mask)).map_err(|e| anyhow!("building attention_mask tensor: {e}"))?;

            let mut sess = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let outputs = sess
                .run(ort::inputs!["input_ids" => ids_tensor, "attention_mask" => mask_tensor])
                .map_err(|e| anyhow!("running ONNX inference: {e}"))?;
            let (_, data) = outputs[0]
                .try_extract_tensor::<f32>()
                .map_err(|e| anyhow!("extracting ONNX logits: {e}"))?;
            for row in data.as_chunks::<2>().0 {
                let m = row[0].max(row[1]) as f64;
                let e0 = ((row[0] as f64) - m).exp();
                let e1 = ((row[1] as f64) - m).exp();
                all_probs.push(e1 / (e0 + e1));
            }
        }
        Ok(all_probs)
    }
}
