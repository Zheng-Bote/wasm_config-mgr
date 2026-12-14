---
feature: dependency-advisories
status: archived
archive-after:
touches:
  - Cargo.toml
  - Cargo.lock
  - src/crypto/mod.rs
  - tests/build_config_test.rs
release: 0.2.0
---

# PRD — Dependency-Advisories und Formatierungshygiene (`dependency-advisories`)

## Problem

`cargo audit` und `cargo deny check` (mit der Projekt-`deny.toml`) schlagen auf vorbestehenden Abhängigkeiten fehl: `curve25519-dalek 4.1.3` ist von RUSTSEC-2026-0620 betroffen, `serde`/`serde_core`/`serde_derive 1.0.229` sind yanked, und `src/crypto/mod.rs` hat eine kleine `cargo fmt`-Abweichung.

## Ziel

Ed25519-/Curve25519- und Serde-Abhängigkeiten sind auf gepatchte, nicht-yanked Versionen aktualisiert; `cargo audit`, `cargo deny check` und `cargo fmt --all -- --check` laufen grün, ohne Sicherheitschecks zu unterdrücken.

## Nutzer

- **Entwickler / CI:** Saubere Security-Gates als Voraussetzung für die CI-Pipeline (#7).

## Nicht-Ziele

- Änderung an `deny.toml` oder Workflow-Dateien (Human/Architect-verwaltet).
- Krypto-Protokoll- oder API-Änderungen im Projekt.

## Akzeptanzkriterien

- **AC-1** `ed25519-dalek 3.0.0` und `curve25519-dalek 5.1.0` sind gelockt; RUSTSEC-2026-0620 ist behoben; Krypto-/Auth-Tests bleiben grün.
- **AC-2** `serde`, `serde_core` und `serde_derive` sind auf 1.0.230 aktualisiert; `cargo audit` und `cargo deny check` melden keine Vulnerabilities/Yanked-Crates.
