---
feature: dependency-advisories
status: archived
archive-after:
release: 0.2.0
---

# Plan — Dependency-Advisories und Formatierungshygiene (`dependency-advisories`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 `curve25519-dalek` auf 5.1.0 und `ed25519-dalek` auf 3.0.0 aktualisieren; Krypto-/Auth-Tests und Versionsprüfung in `tests/build_config_test.rs` ausführen.
- [x] AC-2 `serde`/`serde_core`/`serde_derive` auf 1.0.230 locken; Formatierungsdrift in `src/crypto/mod.rs` mit `cargo fmt --all` bereinigen; `cargo audit` und `cargo deny check` ausführen.
