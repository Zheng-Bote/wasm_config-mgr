---
feature: clippy-wasi-warnings
status: archived
archive-after:
release: 0.2.0
---

# Plan — Warnungsfreier Build und Clippy-Bereinigung (`clippy-wasi-warnings`)

Reihenfolge der Umsetzung. Jede Task nennt das Akzeptanzkriterium, auf das sie einzahlt.

## Tasks

- [x] AC-1 Clippy-Lints in `src/cli/mod.rs`, `src/crypto/mod.rs` und `tests/integration_test.rs` beheben.
- [x] AC-2 `wit-bindgen` auf `0.64.1` aktualisieren und WASI-Preview-2-Build warnungsfrei prüfen.
- [x] AC-3 Native Prüfung mit Feature `wit-bindgen` warnungsfrei ausführen.
- [x] AC-4 Bestehende Tests ausführen und keine pauschalen Allow-Attribute einführen.
