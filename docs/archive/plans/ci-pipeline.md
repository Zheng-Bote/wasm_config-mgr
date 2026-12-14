---
feature: ci-pipeline
status: archived
archive-after:
release: 0.2.0
---

# Plan — Rust/WASI-CI-Pipeline und Security-Gates (`ci-pipeline`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 `.github/workflows/ci.yml` mit Push-/PR-/`workflow_dispatch`-Triggern und `contents: read` aufnehmen.
- [x] AC-2 Rust-Job mit Format-Check, Clippy, Tests und WASI-Checks (`-D warnings`) konfigurieren.
- [x] AC-3 Security-Job mit `cargo audit` und `cargo deny check` inkl. `deny.toml` (`ignore = []`) aufnehmen.
- [x] AC-4 Alte `.github/workflows/ci.yml_` entfernen und in `tests/ci_config_test.rs` absichern.
- [x] AC-5 README.md/README_de.md um CI-/Security-Abschnitt ergänzen; Tests ausführen.
