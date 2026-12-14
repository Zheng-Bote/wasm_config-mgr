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

# PRD — Rust/WASI-CI-Pipeline und Security-Gates (`ci-pipeline`)

## Problem

Im Repository war keine Rust-CI aktiv: `.github/workflows/ci.yml_` war deaktiviert und enthielt eine veraltete C++/CMake-Pipeline; nur `sdd.yml` lief. Tests, Clippy, WASI-Build und Dependency-Scans wurden bei Push/PR nicht automatisiert geprüft.

## Ziel

Eine aktive GitHub-Actions-Pipeline `.github/workflows/ci.yml` prüft Format, Clippy, Tests, WASI-Build und Security-Scans (`cargo audit`, `cargo deny check` mit `deny.toml`); die alte deaktivierte C++-Pipeline ist entfernt und dokumentiert.

## Nutzer

- **Entwickler / Maintainer:** Automatisierte Merge-Gates und reproduzierbare Sicherheits-/Lizenzprüfung auf jedem PR.

## Nicht-Ziele

- Aufbau einer Spin-CLI-Testpipeline in GitHub Actions (Spin-CLI ist nicht Bestandteil des `rust`-/`security`-Jobs; WASI-Kompilierung/Export werden per Cargo geprüft).
- Änderung von Krypto-/Policy-Verhalten.

## Akzeptanzkriterien

- **AC-1** `.github/workflows/ci.yml` läuft bei Push auf `main`, Pull Requests und manuell (`workflow_dispatch`).
- **AC-2** Der Rust-Job führt Format-Check, Clippy (`--all-targets --all-features -D warnings`), Tests und WASI-Checks (`wasm32-wasip2`, `--features wit-bindgen`, `-D warnings`) aus.
- **AC-3** Der Security-Job führt `cargo audit` und `cargo deny check` mit `deny.toml` aus; `advisories.ignore` ist leer (keine pauschalen Ignores).
- **AC-4** Die veraltete deaktivierte C++-Workflow-Datei `.github/workflows/ci.yml_` ist entfernt; der neue Workflow enthält keine C++/CMake-Schritte.
- **AC-5** READMEs dokumentieren CI-Pipeline und Security-Scans; `sdd.yml` bleibt erhalten.
