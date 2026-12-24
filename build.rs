//! Embeds the application icon into the Windows executables, and a fingerprint of the
//! analyzer's sources, so stored verdicts know which analyzer made them.

/// What decides a file's findings. Comments count too: a needless re-rating is harmless, a
/// missed one leaves old verdicts in place.
const ANALYZER: &[&str] = &[
    "src/analyzer.rs",
    "src/analyzer",
    "src/rules",
    "src/imports.rs",
    "src/imports",
    "src/text.rs",
    "src/score.rs",
    "src/expr.rs",
];

fn sources(path: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if path.is_dir() {
        for e in std::fs::read_dir(path).into_iter().flatten().flatten() {
            sources(&e.path(), out);
        }
    } else {
        out.push(path.to_path_buf());
    }
}

/// FNV-1a over the sources, whatever line endings the checkout uses.
fn fingerprint() -> String {
    let mut files = Vec::new();
    for p in ANALYZER {
        println!("cargo:rerun-if-changed={p}");
        sources(std::path::Path::new(p), &mut files);
    }
    files.sort();
    let bytes = files.iter().flat_map(|f| std::fs::read(f).unwrap_or_default());
    let hash = bytes
        .filter(|b| *b != b'\r')
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    format!("{hash:016x}")
}

/// The commit being built (short hash), or "unknown" outside a git checkout (a source archive).
/// Reruns when HEAD moves: a checkout, a commit on the current branch, or a fetch into packed refs.
fn commit() -> String {
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    if let Some(dir) = git(&["rev-parse", "--git-dir"]) {
        for p in ["HEAD", "refs/heads", "packed-refs"] {
            println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join(p).display());
        }
    }
    git(&["rev-parse", "--short=9", "HEAD"])
        .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() {
    println!("cargo:rustc-env=ANALYZER_FINGERPRINT={}", fingerprint());
    println!("cargo:rustc-env=DOUBLEAGENT_COMMIT={}", commit());
    println!("cargo:rerun-if-changed=assets/icons/doubleagent.ico");
    // ONNX Runtime's prebuilt macOS library checks the OS version at run time (`@available`),
    // which needs clang's runtime library. rustc links with -nodefaultlibs, so ask for it.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-arg=-fapple-link-rtlib");
    }
    #[cfg(windows)]
    {
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("assets/icons/doubleagent.ico");
        if let Err(error) = resource.compile() {
            println!("cargo:warning=could not embed the application icon: {error}");
        }
    }
}
