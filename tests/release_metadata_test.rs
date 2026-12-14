const ARCHIVED_FEATURES: &[&str] = &[
    "ci-pipeline",
    "clippy-wasi-warnings",
    "config-provider",
    "container-path-hardening",
    "dependency-advisories",
    "ed25519-sealing-hardening",
    "http-handler-robustness",
    "perf-optimizations",
    "secret-redaction-zeroize",
    "secure-file-io",
    "spin-http-component",
    "spin-package-secrets",
    "test-isolation-cleanup",
    "wasm-config-mgr",
];

// release-0-2-0 AC-1: Version 0.2.0 ist in Cargo.toml, Cargo.lock und spin/spin.toml konsistent gesetzt.
#[test]
fn test_release_version_0_2_0_is_consistent() {
    let cargo = include_str!("../Cargo.toml");
    assert!(cargo.contains("version = \"0.2.0\""));

    let lock = include_str!("../Cargo.lock");
    let root_package = lock
        .split("[[package]]")
        .find(|block| block.contains("name = \"wasm_config-mgr\""))
        .expect("root package must exist in Cargo.lock");
    assert!(root_package.contains("version = \"0.2.0\""));

    let spin = include_str!("../spin/spin.toml");
    assert!(spin.contains("version = \"0.2.0\""));
}

// release-0-2-0 AC-2: CHANGELOG.md enthält den Abschnitt 0.2.0 mit den Änderungen aus Issues #3–#14 und #19.
#[test]
fn test_changelog_has_0_2_0_section() {
    let changelog = include_str!("../CHANGELOG.md");
    let section = changelog
        .split("## [0.2.0] - 2026-12-14")
        .nth(1)
        .expect("CHANGELOG must contain the 0.2.0 section");
    let release_body = section
        .split("## [0.1.0] - 2026-11-24")
        .next()
        .unwrap_or(section);

    for issue in [
        "#3", "#4", "#5", "#6", "#7", "#8", "#9", "#10", "#11", "#12", "#13", "#14", "#19",
    ] {
        assert!(
            release_body.contains(issue),
            "0.2.0 changelog must reference issue {issue}"
        );
    }
}

// release-0-2-0 AC-3: Alle bisherigen Feature-Artefakte sind mit status archived und release 0.2.0 archiviert.
#[test]
fn test_feature_artifacts_archived_for_0_2_0() {
    for folder in [
        "docs/archive/prd",
        "docs/archive/design",
        "docs/archive/plans",
    ] {
        let entries: Vec<_> = std::fs::read_dir(folder)
            .unwrap_or_else(|e| panic!("failed to read {folder}: {e}"))
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "md"))
            .collect();
        assert_eq!(
            entries.len(),
            ARCHIVED_FEATURES.len(),
            "unexpected number of archived markdown files in {folder}"
        );
    }

    for feature in ARCHIVED_FEATURES {
        for folder in ["prd", "design", "plans"] {
            let path = format!("docs/archive/{folder}/{feature}.md");
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("missing archived artifact {path}: {e}"));
            assert!(
                content.contains("status: archived"),
                "{path} must have status archived"
            );
            assert!(
                content.contains("release: 0.2.0"),
                "{path} must record release 0.2.0"
            );
        }
    }

    for folder in ["docs/prd", "docs/design", "docs/plans"] {
        let mut files: Vec<_> = std::fs::read_dir(folder)
            .unwrap_or_else(|e| panic!("failed to read {folder}: {e}"))
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "md"))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        assert_eq!(
            files,
            vec!["release-0-2-0.md".to_string()],
            "only active release-prep artifacts may remain in {folder}"
        );
    }
}

// release-0-2-0 AC-4: READMEs verweisen auf die archivierten Design-/PRD-/Plan-Dokumente.
#[test]
fn test_docs_reference_archived_artifacts() {
    for readme in [
        include_str!("../README.md"),
        include_str!("../README_de.md"),
    ] {
        assert!(readme.contains("docs/archive/prd/wasm-config-mgr.md"));
        assert!(readme.contains("docs/archive/design/wasm-config-mgr.md"));
        assert!(readme.contains("docs/archive/plans/wasm-config-mgr.md"));
    }

    for archived in [
        "docs/archive/prd/wasm-config-mgr.md",
        "docs/archive/design/wasm-config-mgr.md",
        "docs/archive/plans/wasm-config-mgr.md",
        "docs/archive/design/config-provider.md",
        "docs/archive/design/perf-optimizations.md",
    ] {
        assert!(
            std::path::Path::new(archived).is_file(),
            "README/test reference target must exist: {archived}"
        );
    }
}
