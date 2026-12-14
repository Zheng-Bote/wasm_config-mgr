---
feature: perf-optimizations
status: archived
archive-after:
release: 0.2.0
---

# Plan — Optimierungen (`perf-optimizations`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 Quadratischen Inline-Comment-Scan in `src/ini/mod.rs` durch Single-Pass-Logik ersetzen und Langzeilen-Test ergänzen.
- [x] AC-2 Provider-No-Cache-Entscheidung dokumentieren und Rotationstest ergänzen.
- [x] AC-3 `[profile.release]` mit LTO/codegen-units/strip setzen, WASM-Größen vorher/nachher messen und dokumentieren.
- [x] AC-4 Argon2id-Parameter über versionierte KDF-ID ableiten, v1-Kompatibilitäts- und Unknown-KDF-Tests ergänzen, READMEs aktualisieren.
