//! Tier 1B & Tier 2 local ONNX classifiers.
//!
//! - `OnnxModel` (Tier 1B): fine-tuned INT8 encoder over overlapping text chunks using ONNX Runtime
//!   (`ort`) and Hugging Face `tokenizers`, with batched per-line heatmap attribution.
//! - `Tier2OnnxModel` (Tier 2): file-backed ONNX judge (supporting external `.onnx_data` weights)
//!   that runs either a 2-class sequence classifier (`[batch, 2]`) or a single-forward-pass causal
//!   LM (`[batch, seq_len, vocab_size]`, e.g. a merged & exported `Gradiated/grad` model) without
//!   autoregressive generation or KV-cache.

use anyhow::{anyhow, bail, Context as _, Result};
use ort::environment::Environment;
use ort::session::{Session, SessionInputValue};
use ort::value::{Tensor, ValueType};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};
use tokenizers::{PaddingParams, PaddingStrategy, Tokenizer, TruncationParams};

static ORT_ENV: OnceLock<std::result::Result<Environment, String>> = OnceLock::new();

fn ort_env() -> Result<&'static Environment> {
    ORT_ENV
        .get_or_init(|| {
            ort::init()
                .with_name("doubleagent")
                .build()
                .map_err(|e| format!("initializing ONNX Runtime environment: {e}"))
        })
        .as_ref()
        .map_err(|e| anyhow!("{e}"))
}

use crate::config::Tier2Config;
use crate::ml::linear::{iter_chunks, Prediction};
use crate::model::MlLineHeat;

const MAX_LENGTH: usize = 256;

/// Stream-hash a file on disk without buffering the entire model in RAM.
pub fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path).with_context(|| format!("opening ONNX model {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading ONNX model {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn probability_to_prediction(best_p: f64, top_lines: Option<(usize, usize)>, line_heat: Vec<MlLineHeat>) -> Prediction {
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
    Prediction {
        score,
        confidence,
        label: label.to_string(),
        top_lines,
        line_heat,
    }
}

fn softmax2(benign_logit: f32, malicious_logit: f32) -> f64 {
    let b = benign_logit as f64;
    let m = malicious_logit as f64;
    let max_v = b.max(m);
    let eb = (b - max_v).exp();
    let em = (m - max_v).exp();
    em / (eb + em)
}

pub struct OnnxModel {
    pub model_id: String,
    pub sha256: String,
    session: Mutex<Session>,
    tokenizer: Tokenizer,
}

impl OnnxModel {
    pub fn from_files(model_path: &Path, tokenizer_path: &Path) -> Result<Arc<OnnxModel>> {
        let sha256 = hash_file_streaming(model_path)?;
        let model_id = model_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "da-onnx".to_string());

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

        let env = ort_env()?;
        let session = Session::builder(env)
            .map_err(|e| anyhow!("creating ONNX session builder: {e}"))?
            .with_intra_threads(2)
            .map_err(|e| anyhow!("setting ONNX threads: {e}"))?
            .commit_from_file(model_path)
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
        let line_heat = match top_lines {
            Some((s, e)) => self.compute_line_heat(text, s, e).unwrap_or_default(),
            None => Vec::new(),
        };

        Ok(probability_to_prediction(best_p, top_lines, line_heat))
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
                all_probs.push(softmax2(row[0], row[1]));
            }
        }
        Ok(all_probs)
    }
}

/// Architecture detected from a Tier 2 ONNX model's output tensor rank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier2Kind {
    /// 2-class sequence classifier outputting `[batch, 2]` logits.
    Classifier,
    /// Single-forward-pass causal LM outputting `[batch, seq_len, vocab_size]` logits.
    CausalLm,
}

impl Tier2Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier2Kind::Classifier => "classifier",
            Tier2Kind::CausalLm => "causal-lm",
        }
    }
}

struct Tier2Runtime {
    kind: Tier2Kind,
    max_len: usize,
    session: Session,
    tokenizer: Tokenizer,
    needs_position_ids: bool,
    needs_token_type_ids: bool,
    benign_token_id: usize,
    malicious_token_id: usize,
}

/// Tier 2 local ONNX judge supporting both 2-class sequence classifiers and single-forward-pass
/// causal LMs (e.g. a `Gradiated/grad` model merged and exported with `use_cache=False`).
///
/// Loads its ONNX session and tokenizer lazily on the first escalated file and releases them
/// via [`Self::unload`] when idle so long-running monitors do not keep hundreds of MB resident.
pub struct Tier2OnnxModel {
    pub model_id: String,
    /// Cheap identity (`id:len:mtime`) used in the ruleset fingerprint, so building an engine never
    /// has to read the whole model.
    pub identity: String,
    sha256: OnceLock<String>,
    model_path: PathBuf,
    tokenizer_path: PathBuf,
    cfg: Tier2Config,
    state: Mutex<Tier2State>,
}

#[derive(Default)]
struct Tier2State {
    runtime: Option<Tier2Runtime>,
    last_used: Option<Instant>,
}

/// How often the idle reaper checks whether the runtime can be released.
const REAPER_TICK: Duration = Duration::from_secs(2);

/// True when a loaded runtime has been unused for at least `idle_secs`.
pub(crate) fn idle_expired(last_used: Option<Instant>, now: Instant, idle_secs: u64) -> bool {
    last_used.is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(idle_secs))
}

impl Tier2OnnxModel {
    pub fn from_config(cfg: &Tier2Config) -> Result<Arc<Tier2OnnxModel>> {
        let model_path = PathBuf::from(cfg.model_path.trim());
        if model_path.as_os_str().is_empty() {
            bail!("ml.tier2.model_path is empty");
        }
        let tokenizer_path = if !cfg.tokenizer_path.trim().is_empty() {
            PathBuf::from(cfg.tokenizer_path.trim())
        } else {
            model_path.parent().unwrap_or_else(|| Path::new(".")).join("tokenizer.json")
        };
        Self::from_paths(&model_path, &tokenizer_path, cfg)
    }

    pub fn from_paths(model_path: &Path, tokenizer_path: &Path, cfg: &Tier2Config) -> Result<Arc<Tier2OnnxModel>> {
        if !tokenizer_path.is_file() {
            bail!("Tier 2 tokenizer not found: {}", tokenizer_path.display());
        }
        let meta = std::fs::metadata(model_path).with_context(|| format!("reading Tier 2 ONNX model {}", model_path.display()))?;
        let model_id = model_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "da-tier2".to_string());
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let identity = format!("{model_id}:{}:{mtime}", meta.len());

        let model = Arc::new(Tier2OnnxModel {
            model_id,
            identity,
            sha256: OnceLock::new(),
            model_path: model_path.to_path_buf(),
            tokenizer_path: tokenizer_path.to_path_buf(),
            cfg: cfg.clone(),
            state: Mutex::new(Tier2State::default()),
        });
        spawn_idle_reaper(Arc::downgrade(&model), cfg.idle_unload_secs);
        Ok(model)
    }

    /// SHA-256 of the model file, hashed on first use (not at engine construction).
    pub fn sha256(&self) -> &str {
        self.sha256
            .get_or_init(|| hash_file_streaming(&self.model_path).unwrap_or_else(|e| format!("unavailable ({e:#})")))
    }

    /// Returns the detected model architecture if the runtime is currently loaded in memory.
    pub fn kind(&self) -> Option<Tier2Kind> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .runtime
            .as_ref()
            .map(|r| r.kind)
    }

    /// Release the ONNX Runtime session, CPU memory arena, and tokenizer from memory.
    /// Also done automatically after `idle_unload_secs` without use. The next escalated file will transparently reload them from disk.
    pub fn unload(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.runtime = None;
        guard.last_used = None;
    }

    fn unload_if_idle(&self, idle_secs: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.runtime.is_some() && idle_expired(guard.last_used, Instant::now(), idle_secs) {
            guard.runtime = None;
            guard.last_used = None;
        }
    }

    fn load_runtime(&self) -> Result<Tier2Runtime> {
        let max_len = self.cfg.max_length.clamp(32, 8192);
        let mut tokenizer = Tokenizer::from_file(&self.tokenizer_path)
            .map_err(|e| anyhow!("loading Tier 2 tokenizer {}: {e}", self.tokenizer_path.display()))?;
        // No built-in truncation: it cuts from the right and would drop the prompt's trailing
        // `Label: ` cue. `fit_encoding` shortens the chunk instead.
        tokenizer
            .with_truncation(None)
            .map_err(|e| anyhow!("configuring Tier 2 tokenizer truncation: {e}"))?;
        // Single-sequence inference (batch size 1) avoids padding waste and RoPE left/right padding quirks.
        tokenizer.with_padding(None);

        let env = ort_env()?;
        let session = Session::builder(env)
            .map_err(|e| anyhow!("creating ONNX session builder: {e}"))?
            .with_intra_threads(2)
            .map_err(|e| anyhow!("setting ONNX threads: {e}"))?
            .commit_from_file(&self.model_path)
            .map_err(|e| anyhow!("loading Tier 2 ONNX model {}: {e}", self.model_path.display()))?;

        let mut needs_position_ids = false;
        let mut needs_token_type_ids = false;
        for inp in session.inputs() {
            let name = inp.name();
            if name.starts_with("past_key_values") {
                bail!(
                    "Tier 2 ONNX model {} expects KV-cache input `{name}`; export without cache (use_cache=False) for single-forward-pass scoring",
                    self.model_path.display()
                );
            }
            if name == "position_ids" {
                needs_position_ids = true;
            } else if name == "token_type_ids" {
                needs_token_type_ids = true;
            }
        }

        let kind = detect_output_kind(&session, &self.model_path)?;
        let (benign_token_id, malicious_token_id) = match kind {
            Tier2Kind::CausalLm => resolve_label_tokens(&tokenizer, &self.cfg.benign_label, &self.cfg.malicious_label)?,
            Tier2Kind::Classifier => (0, 1),
        };

        Ok(Tier2Runtime {
            kind,
            max_len,
            session,
            tokenizer,
            needs_position_ids,
            needs_token_type_ids,
            benign_token_id,
            malicious_token_id,
        })
    }

    /// Score a document over overlapping chunks using max-chunk probability.
    /// Does not compute per-line heatmaps (Tier 1A/1B handles those at low latency).
    pub fn score(&self, text: &str) -> Result<Prediction> {
        self.score_focused(text, &[], 0)
    }

    /// Score at most `max_chunks` chunks (0 = all), prioritizing chunks that overlap `focus_lines`
    /// (e.g. Tier 1's hottest lines and soft static finding line numbers).
    pub fn score_focused(&self, text: &str, focus_lines: &[usize], max_chunks: usize) -> Result<Prediction> {
        let chunks = iter_chunks(text);
        if chunks.is_empty() {
            return Ok(Prediction {
                score: 0,
                confidence: 0,
                label: "benign".to_string(),
                top_lines: None,
                line_heat: Vec::new(),
            });
        }

        let selected = select_focused_chunks(&chunks, focus_lines, max_chunks);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.runtime.is_none() {
            guard.runtime = Some(self.load_runtime()?);
        }
        let state = &mut *guard;
        let rt = state.runtime.as_mut().expect("Tier2Runtime initialized");

        let mut best_idx = selected[0];
        let mut best_p = 0.0f64;
        for (pos, &idx) in selected.iter().enumerate() {
            let p = score_chunk_with_runtime(rt, &self.cfg.prompt_template, &chunks[idx].2)?;
            if pos == 0 || p > best_p {
                best_p = p;
                best_idx = idx;
            }
        }

        state.last_used = Some(Instant::now());
        let top_lines = Some((chunks[best_idx].0, chunks[best_idx].1));
        Ok(probability_to_prediction(best_p, top_lines, Vec::new()))
    }
}

/// Background thread that releases the Tier 2 runtime once it has been idle for `idle_secs`,
/// so a monitor keeps the model between bursts of changes but not while quiet. Exits when the
/// model is dropped.
fn spawn_idle_reaper(model: Weak<Tier2OnnxModel>, idle_secs: u64) {
    let _ = std::thread::Builder::new().name("tier2-idle-reaper".into()).spawn(move || loop {
        std::thread::sleep(REAPER_TICK);
        match model.upgrade() {
            Some(m) => m.unload_if_idle(idle_secs),
            None => return,
        }
    });
}

fn score_chunk_with_runtime(rt: &mut Tier2Runtime, prompt_template: &str, chunk: &str) -> Result<f64> {
    // Applied for every output kind: the official model has a sliced 2-row head (`[batch, 2]`, detected
    // as `Classifier`) but was trained on this prompt. A plain classifier sets `prompt_template = ""`.
    let encoding = fit_encoding(&rt.tokenizer, prompt_template, chunk, rt.max_len)?;
    let seq_len = encoding.len();
    if seq_len == 0 {
        return Ok(0.0);
    }

    let input_ids: Vec<i64> = encoding.get_ids().iter().map(|&x| x as i64).collect();
    let attention_mask: Vec<i64> = encoding.get_attention_mask().iter().map(|&x| x as i64).collect();

    let ids_tensor = Tensor::from_array(([1usize, seq_len], input_ids)).map_err(|e| anyhow!("building input_ids tensor: {e}"))?;
    let mask_tensor =
        Tensor::from_array(([1usize, seq_len], attention_mask)).map_err(|e| anyhow!("building attention_mask tensor: {e}"))?;

    let mut inputs: Vec<(Cow<'static, str>, SessionInputValue<'_>)> = Vec::with_capacity(4);
    inputs.push((Cow::Borrowed("input_ids"), SessionInputValue::from(ids_tensor)));
    inputs.push((Cow::Borrowed("attention_mask"), SessionInputValue::from(mask_tensor)));

    if rt.needs_position_ids {
        let pos_ids: Vec<i64> = (0..seq_len as i64).collect();
        let pos_tensor = Tensor::from_array(([1usize, seq_len], pos_ids)).map_err(|e| anyhow!("building position_ids tensor: {e}"))?;
        inputs.push((Cow::Borrowed("position_ids"), SessionInputValue::from(pos_tensor)));
    }
    if rt.needs_token_type_ids {
        let type_ids = vec![0i64; seq_len];
        let type_tensor = Tensor::from_array(([1usize, seq_len], type_ids)).map_err(|e| anyhow!("building token_type_ids tensor: {e}"))?;
        inputs.push((Cow::Borrowed("token_type_ids"), SessionInputValue::from(type_tensor)));
    }

    let outputs = rt.session.run(inputs).map_err(|e| anyhow!("running Tier 2 ONNX inference: {e}"))?;
    let (shape, data) = outputs[0]
        .try_extract_tensor::<f32>()
        .map_err(|e| anyhow!("extracting Tier 2 ONNX logits: {e}"))?;
    let dims: Vec<usize> = shape.iter().map(|&d| d.max(0) as usize).collect();
    extract_malicious_prob(&dims, data, rt.kind, seq_len, rt.benign_token_id, rt.malicious_token_id)
}

fn detect_output_kind(session: &Session, model_path: &Path) -> Result<Tier2Kind> {
    let out = session
        .outputs()
        .first()
        .ok_or_else(|| anyhow!("Tier 2 ONNX model {} has no outputs", model_path.display()))?;
    match out.dtype() {
        ValueType::Tensor { shape, .. } => match shape.len() {
            2 => Ok(Tier2Kind::Classifier),
            3 => Ok(Tier2Kind::CausalLm),
            other => bail!(
                "Tier 2 ONNX model {} output `{}` has rank {other}; expected rank 2 ([batch, 2] classifier) or rank 3 ([batch, seq_len, vocab_size] causal LM)",
                model_path.display(),
                out.name()
            ),
        },
        other => bail!(
            "Tier 2 ONNX model {} output `{}` has unsupported type {other:?}",
            model_path.display(),
            out.name()
        ),
    }
}

pub(crate) fn select_focused_chunks(chunks: &[(usize, usize, String)], focus_lines: &[usize], max_chunks: usize) -> Vec<usize> {
    if max_chunks == 0 || chunks.len() <= max_chunks {
        return (0..chunks.len()).collect();
    }
    let mut picked = Vec::with_capacity(max_chunks);
    // 1. Prioritize chunks overlapping focus lines (in focus order, deduplicated).
    for &line in focus_lines {
        if line == 0 {
            continue;
        }
        if let Some(idx) = chunks.iter().position(|(s, e, _)| line >= *s && line <= *e) {
            if !picked.contains(&idx) {
                picked.push(idx);
                if picked.len() >= max_chunks {
                    return picked;
                }
            }
        }
    }
    // 2. Fill remaining slots with evenly spaced chunks across the document.
    let remaining = max_chunks - picked.len();
    for slot in 0..remaining {
        let idx = if remaining == 1 {
            0
        } else {
            slot * (chunks.len() - 1) / (remaining - 1)
        };
        if !picked.contains(&idx) {
            picked.push(idx);
        }
    }
    // 3. Fallback if spaced indices collided with already-picked indices.
    for idx in 0..chunks.len() {
        if picked.len() >= max_chunks {
            break;
        }
        if !picked.contains(&idx) {
            picked.push(idx);
        }
    }
    picked
}

/// Encode `chunk` inside `template`, shortening the chunk (never the template) until the whole
/// prompt fits in `max_len` tokens, so the trailing cue the model answers after is always kept.
pub(crate) fn fit_encoding(tokenizer: &Tokenizer, template: &str, chunk: &str, max_len: usize) -> Result<tokenizers::Encoding> {
    let mut text = chunk.to_string();
    for _ in 0..8 {
        let input = if template.trim().is_empty() {
            text.clone()
        } else {
            render_prompt(template, &text)
        };
        let enc = tokenizer
            .encode(input.as_str(), true)
            .map_err(|e| anyhow!("tokenizing Tier 2 input: {e}"))?;
        if enc.len() <= max_len {
            return Ok(enc);
        }
        let excess = enc.len() - max_len;
        let chunk_enc = tokenizer
            .encode(text.as_str(), false)
            .map_err(|e| anyhow!("tokenizing Tier 2 chunk: {e}"))?;
        let keep = chunk_enc.len().saturating_sub(excess);
        if keep == 0 {
            bail!("Tier 2 prompt template alone exceeds ml.tier2.max_length ({max_len} tokens)");
        }
        let mut end = chunk_enc.get_offsets()[keep - 1].1.min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        if end >= text.len() {
            break;
        }
        text.truncate(end);
    }
    bail!("could not fit the Tier 2 prompt into ml.tier2.max_length ({max_len} tokens)")
}

pub(crate) fn render_prompt(template: &str, chunk: &str) -> String {
    if template.contains("{text}") {
        template.replace("{text}", chunk)
    } else if template.is_empty() {
        chunk.to_string()
    } else {
        format!("{template}\n{chunk}")
    }
}

pub(crate) fn resolve_label_tokens(tokenizer: &Tokenizer, benign_label: &str, malicious_label: &str) -> Result<(usize, usize)> {
    let b_enc = tokenizer
        .encode(benign_label, false)
        .map_err(|e| anyhow!("encoding benign_label `{benign_label}`: {e}"))?;
    let m_enc = tokenizer
        .encode(malicious_label, false)
        .map_err(|e| anyhow!("encoding malicious_label `{malicious_label}`: {e}"))?;
    let b_id = *b_enc
        .get_ids()
        .first()
        .ok_or_else(|| anyhow!("benign_label `{benign_label}` encoded to zero tokens"))? as usize;
    let m_id = *m_enc
        .get_ids()
        .first()
        .ok_or_else(|| anyhow!("malicious_label `{malicious_label}` encoded to zero tokens"))? as usize;
    if b_id == m_id {
        bail!(
            "benign_label `{benign_label}` and malicious_label `{malicious_label}` share the same first token id ({b_id}); choose labels with distinct leading tokens"
        );
    }
    Ok((b_id, m_id))
}

pub(crate) fn extract_malicious_prob(
    dims: &[usize],
    data: &[f32],
    kind: Tier2Kind,
    seq_len: usize,
    benign_token_id: usize,
    malicious_token_id: usize,
) -> Result<f64> {
    match kind {
        Tier2Kind::Classifier => {
            if dims.len() != 2 || dims[0] < 1 || dims[1] < 2 || data.len() < 2 {
                bail!("unexpected classifier logits shape {dims:?} (len {})", data.len());
            }
            Ok(softmax2(data[0], data[1]))
        }
        Tier2Kind::CausalLm => {
            if dims.len() != 3 || dims[0] < 1 || dims[1] == 0 || dims[2] == 0 {
                bail!("unexpected causal LM logits shape {dims:?}");
            }
            let out_seq = dims[1];
            let vocab = dims[2];
            if benign_token_id >= vocab || malicious_token_id >= vocab {
                bail!("label token id out of range for vocab size {vocab} (benign={benign_token_id}, malicious={malicious_token_id})");
            }
            let last_pos = seq_len.saturating_sub(1).min(out_seq - 1);
            let offset = last_pos * vocab;
            if offset + vocab > data.len() {
                bail!(
                    "causal LM logits buffer too small: need {} floats, got {}",
                    offset + vocab,
                    data.len()
                );
            }
            let row = &data[offset..offset + vocab];
            Ok(softmax2(row[benign_token_id], row[malicious_token_id]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tokenizer() -> Tokenizer {
        let json = r#"{
            "version": "1.0",
            "model": {
                "type": "WordLevel",
                "vocab": {
                    "<unk>": 0,
                    "benign": 1,
                    "malicious": 2,
                    "safe": 3,
                    "unsafe": 4
                },
                "unk_token": "<unk>"
            },
            "pre_tokenizer": { "type": "Whitespace" }
        }"#;
        Tokenizer::from_bytes(json.as_bytes()).unwrap()
    }

    #[test]
    fn render_prompt_substitutes_placeholder_or_appends() {
        assert_eq!(render_prompt("Check: {text}\nLabel: ", "hello"), "Check: hello\nLabel: ");
        assert_eq!(render_prompt("Prefix", "hello"), "Prefix\nhello");
        assert_eq!(render_prompt("", "hello"), "hello");
    }

    #[test]
    fn fit_encoding_keeps_the_prompt_suffix_when_the_chunk_is_too_long() {
        let tok = test_tokenizer();
        let template = "benign {text} safe";
        let long = "malicious ".repeat(200);
        let enc = fit_encoding(&tok, template, &long, 20).unwrap();
        assert!(enc.len() <= 20, "len {}", enc.len());
        assert_eq!(enc.get_ids().first(), Some(&1), "prefix kept");
        assert_eq!(enc.get_ids().last(), Some(&3), "trailing cue `safe` must survive truncation");
        // Short chunks are left whole.
        let enc = fit_encoding(&tok, template, "malicious", 20).unwrap();
        assert_eq!(enc.get_ids(), &[1, 2, 3]);
        // No template: plain truncation of the chunk.
        let enc = fit_encoding(&tok, "", &long, 8).unwrap();
        assert_eq!(enc.len(), 8);
    }

    #[test]
    fn fit_encoding_rejects_a_template_that_cannot_fit() {
        let tok = test_tokenizer();
        let template = "benign benign benign benign {text} safe";
        let err = fit_encoding(&tok, template, "malicious malicious", 4).unwrap_err();
        assert!(err.to_string().contains("exceeds ml.tier2.max_length") || err.to_string().contains("could not fit"));
    }

    #[test]
    fn idle_expiry_requires_a_loaded_runtime_and_enough_idle_time() {
        let now = Instant::now();
        assert!(!idle_expired(None, now, 0));
        assert!(!idle_expired(Some(now), now, 60));
        assert!(idle_expired(Some(now), now + Duration::from_secs(61), 60));
        assert!(idle_expired(Some(now), now, 0));
    }

    #[test]
    fn resolve_label_tokens_validates_distinct_ids() {
        let tok = test_tokenizer();
        let (b, m) = resolve_label_tokens(&tok, "benign", "malicious").unwrap();
        assert_eq!((b, m), (1, 2));

        let err = resolve_label_tokens(&tok, "benign", "benign").unwrap_err();
        assert!(err.to_string().contains("same first token id"));
    }

    #[test]
    fn extract_malicious_prob_handles_classifier_and_causal_lm() {
        // 2-class sequence classifier [1, 2]
        let p = extract_malicious_prob(&[1, 2], &[-2.0, 2.0], Tier2Kind::Classifier, 1, 0, 1).unwrap();
        assert!(p > 0.98, "expected high prob, got {p}");

        // 3D causal LM [1, seq_len=2, vocab=5]: last token (pos 1) strongly favors token 2 ("malicious") over token 1 ("benign")
        let logits = vec![
            0.0, 5.0, -5.0, 0.0, 0.0, // pos 0 (ignored)
            0.0, -3.0, 3.0, 0.0, 0.0, // pos 1 (last token)
        ];
        let p_mal = extract_malicious_prob(&[1, 2, 5], &logits, Tier2Kind::CausalLm, 2, 1, 2).unwrap();
        assert!(p_mal > 0.99, "expected malicious prob > 0.99, got {p_mal}");

        // Flip labels -> strongly benign
        let p_ben = extract_malicious_prob(&[1, 2, 5], &logits, Tier2Kind::CausalLm, 2, 2, 1).unwrap();
        assert!(p_ben < 0.01, "expected benign prob < 0.01, got {p_ben}");
    }

    #[test]
    fn extract_malicious_prob_rejects_out_of_range_vocab_id() {
        let logits = vec![0.0; 10];
        let err = extract_malicious_prob(&[1, 2, 5], &logits, Tier2Kind::CausalLm, 2, 1, 99).unwrap_err();
        assert!(err.to_string().contains("out of range"));
    }

    #[test]
    fn select_focused_chunks_prioritizes_focus_lines_and_caps_count() {
        let chunks: Vec<(usize, usize, String)> = (0..10).map(|i| (i * 10 + 1, i * 10 + 10, format!("chunk {i}"))).collect();
        // Focus on lines 55 (chunk 5) and 82 (chunk 8) with cap 3 -> picks [5, 8, 0]
        let picked = select_focused_chunks(&chunks, &[55, 82], 3);
        assert_eq!(picked.len(), 3);
        assert_eq!(picked[0], 5);
        assert_eq!(picked[1], 8);
        assert_eq!(picked[2], 0);
        // max_chunks == 0 returns all chunks
        assert_eq!(select_focused_chunks(&chunks, &[55], 0).len(), 10);
    }
}
