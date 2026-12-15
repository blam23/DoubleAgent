//! Embeds the application icon into the Windows executables, and a fingerprint of the
//! analyzer's sources, so stored verdicts know which analyzer made them.

/// What decides a file's findings. Comments count too: a needless re-rating is harmless, a
/// missed one leaves old verdicts in place.
const ANALYZER: &[&str] = &[
    "src/analyzer.rs",
    "src/analyzer",
    "src/rules",
    "src/imports.rs",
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

fn main() {
    println!("cargo:rustc-env=ANALYZER_FINGERPRINT={}", fingerprint());
    println!("cargo:rerun-if-changed=assets/icons/doubleagent.ico");
    // ONNX Runtime's prebuilt macOS library checks the OS version at run time (`@available`),
    // which needs clang's runtime library. rustc links with -nodefaultlibs, so ask for it.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") && std::env::var_os("CARGO_FEATURE_ML_ONNX").is_some() {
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
