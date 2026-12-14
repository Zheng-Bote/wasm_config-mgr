---
feature: ci-pipeline
status: archived
archive-after:
touches:
  - .github/workflows/**
  - deny.toml
  - tests/**
  - README.md
  - README_de.md
release: 0.2.0
---

# Tech Spec — Rust/WASI-CI-Pipeline und Security-Gates (`ci-pipeline`)

Setzt das PRD `docs/prd/ci-pipeline.md` um.

## Architektur

1. **Rust-Job (`.github/workflows/ci.yml`):**
   - Trigger: `push` auf `main`, `pull_request` auf `main`, `workflow_dispatch`; `permissions: contents: read`.
   - Toolchain `dtolnay/rust-toolchain@stable` mit Target `wasm32-wasip2` und Komponenten `rustfmt`, `clippy`.
   - Schritte: `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-targets --all-features`, WASI-Check mit `RUSTFLAGS="-D warnings"` und `cargo check --target wasm32-wasip2 --features wit-bindgen`, WASI-Clippy mit `-D warnings`.
2. **Security-Job:**
   - `taiki-e/install-action@v2` installiert `cargo-audit` und `cargo-deny`; Schritte `cargo audit` und `cargo deny check`.
   - Policy in `deny.toml`: advisories (RustSec, `yanked = "deny"`, `ignore = []`), Lizenz-Allowlist, Bans, Sources.
   - Entscheidung Scan-Kombination: `cargo audit` (RustSec) + `cargo deny check` (Advisories/Lizenzen/Bans/Sources) statt separatem Trivy-/OSV-Job; lokal prüft `dev-gate` zusätzlich `trivy fs` und `osv-scanner`.
3. **Legacy-Entfernung:** `.github/workflows/ci.yml_` (alte C++/CMake-Pipeline) entfernt; `sdd.yml` bleibt unverändert.
4. **Tests/Doku:** `tests/ci_config_test.rs` prüft Workflow-Inhalte, Security-Scan, Legacy-Entfernung und README-Doku; READMEs beschreiben die Pipeline.

## Sicherheit

- Keine pauschalen Ignore-Dateien oder `advisories.ignore`-Einträge; `cargo audit`/`cargo deny check` schlagen bei Findings fehl.
- Workflow hat read-only Permissions (`contents: read`).

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | Trigger in `ci.yml` | `tests/ci_config_test.rs::test_ci_workflow_triggers` |
| AC-2 | Rust-Job Schritte in `ci.yml` | `tests/ci_config_test.rs::test_ci_workflow_quality_gates` |
| AC-3 | Security-Job + `deny.toml` | `tests/ci_config_test.rs::test_ci_workflow_security_scans` |
| AC-4 | `ci.yml_` entfernt, keine CMake-Schritte | `tests/ci_config_test.rs::test_ci_legacy_cpp_workflow_removed` |
| AC-5 | READMEs + `sdd.yml` | `tests/ci_config_test.rs::test_ci_documentation_and_sdd_workflow` |

## Offene Punkte

- Die option-ext-Exception und wasmc-Kommentare in `deny.toml` sind funktional unschädlich, erzeugen aber eine `license-exception-not-encountered`-Warnung; Bereinigung bleibt Human/Architect vorbehalten (`deny.toml` ist schreibgeschützt).
