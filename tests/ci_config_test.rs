const CI_YAML: &str = include_str!("../.github/workflows/ci.yml");

// ci-pipeline AC-1: Der CI-Workflow läuft bei Push auf main und bei Pull Requests.
#[test]
fn test_ci_workflow_triggers() {
    assert!(CI_YAML.contains("name: CI"));
    assert!(CI_YAML.contains("push:"));
    assert!(CI_YAML.contains("pull_request:"));
    assert!(CI_YAML.contains("branches: [\"main\"]"));
    assert!(CI_YAML.contains("workflow_dispatch:"));
}

// ci-pipeline AC-2: Workflow führt Format-Check, Clippy, Tests und WASI-Prüfung mit -D warnings aus.
#[test]
fn test_ci_workflow_quality_gates() {
    for snippet in [
        "cargo fmt --all -- --check",
        "cargo clippy --all-targets --all-features -- -D warnings",
        "cargo test --all-targets --all-features",
        "cargo check --target wasm32-wasip2 --features wit-bindgen",
        "cargo clippy --target wasm32-wasip2 --features wit-bindgen -- -D warnings",
        "RUSTFLAGS: \"-D warnings\"",
    ] {
        assert!(CI_YAML.contains(snippet), "missing CI snippet: {snippet}");
    }
}

// ci-pipeline AC-3: Security-Job integriert cargo audit und cargo deny mit deny.toml ohne pauschale Ignores.
#[test]
fn test_ci_workflow_security_scans() {
    assert!(CI_YAML.contains("cargo audit"));
    assert!(CI_YAML.contains("cargo deny check"));
    let deny = include_str!("../deny.toml");
    assert!(deny.contains("[advisories]"));
    assert!(deny.contains("ignore = []"));
    assert!(!deny.contains("RUSTSEC-"));
}

// ci-pipeline AC-4: Alte deaktivierte C++-Workflow-Datei ist entfernt und der neue Workflow enthält keine C++-Pipeline.
#[test]
fn test_ci_legacy_cpp_workflow_removed() {
    let legacy = concat!(env!("CARGO_MANIFEST_DIR"), "/.github/workflows/ci.yml_");
    assert!(
        !std::path::Path::new(legacy).exists(),
        "legacy disabled C++ workflow must be removed"
    );
    let lower = CI_YAML.to_ascii_lowercase();
    assert!(!lower.contains("cmake"));
    assert!(!lower.contains("ctest"));
    assert!(!lower.contains("qt6"));
}

// ci-pipeline AC-5: READMEs dokumentieren die CI-Pipeline und Security-Scans; SDD-Workflow bleibt vorhanden.
#[test]
fn test_ci_documentation_and_sdd_workflow() {
    let sdd_workflow = concat!(env!("CARGO_MANIFEST_DIR"), "/.github/workflows/sdd.yml");
    assert!(std::path::Path::new(sdd_workflow).exists());

    let readme = include_str!("../README.md");
    assert!(readme.contains(".github/workflows/ci.yml"));
    assert!(readme.contains("cargo audit"));
    assert!(readme.contains("cargo deny check"));

    let readme_de = include_str!("../README_de.md");
    assert!(readme_de.contains(".github/workflows/ci.yml"));
    assert!(readme_de.contains("cargo audit"));
    assert!(readme_de.contains("cargo deny check"));
}
