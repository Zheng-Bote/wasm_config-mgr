---
feature: clippy-wasi-warnings
status: archived
archive-after:
touches:
  - src/cli/**
  - src/crypto/**
  - tests/**
  - Cargo.toml
  - Cargo.lock
release: 0.2.0
---

# PRD — Warnungsfreier Build und Clippy-Bereinigung (`clippy-wasi-warnings`)

## Problem

Der aktuelle Stand verletzt Verfassungsregel 2 (warnungsfreier Build nativ und für WASI Preview 2): `cargo clippy --all-targets -- -D warnings` schlägt mit mehreren Lint-Fehlern fehl, und der Build für `wasm32-wasip2` mit Feature `wit-bindgen` erzeugt `unsafe_op_in_unsafe_fn`-Warnungen aus den generierten Bindings von `wit-bindgen 0.40.0` unter Rust Edition 2024.

## Ziel

Native und WASI-Preview-2-Builds laufen warnungsfrei. Clippy ist mit `-D warnings` grün, ohne pauschale Lint-Unterdrückung über den gesamten Crate. Die `wit-bindgen`-Abhängigkeit ist auf eine Edition-2024-kompatible Version aktualisiert.

## Nutzer

- **Entwickler / CI:** Verlässliche Merge-Gates ohne vorbestehende Clippy- oder WASI-Warnungen.

## Nicht-Ziele

- Neue Krypto-, Auth- oder Provider-Funktionen; die Lint-Bereinigung ändert das Laufzeitverhalten nicht.
- Aufbau einer CI-Pipeline (separates Issue #7).

## Akzeptanzkriterien

- **AC-1** `cargo clippy --all-targets --all-features -- -D warnings` läuft ohne Fehler oder Warnungen durch.
- **AC-2** Der WASI-Preview-2-Build (`--target wasm32-wasip2 --features wit-bindgen`) kompiliert warnungsfrei.
- **AC-3** `cargo check --all-targets --features wit-bindgen` kompiliert warnungsfrei.
- **AC-4** Die `wit-bindgen`-Warnungen sind durch ein Upgrade behoben; es gibt keine breite pauschale `#![allow(...)]`-Unterdrückung, und alle bestehenden Tests bleiben grün.
