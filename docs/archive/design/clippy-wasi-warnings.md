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

# Tech Spec — Warnungsfreier Build und Clippy-Bereinigung (`clippy-wasi-warnings`)

Setzt das PRD `docs/prd/clippy-wasi-warnings.md` um.

## Architektur

1. **Clippy-Bereinigung ohne Verhaltensänderung:**
   - `src/cli/mod.rs`: verschachtelte `if let`/`if`-Blöcke in `resolve_key_material` zu Let-Chains zusammengeführt.
   - `src/crypto/mod.rs`: verschachtelte `if let`-Blöcke in `KeyMaterial::from_raw_str` zu Let-Chains, `needless_as_bytes` entfernt, entbehrliche Referenzen bei Edwards-Punkt-Multiplikationen in `seal_value_ed25519`/`unseal_value_ed25519` entfernt.
   - `tests/integration_test.rs`: konstante Assertion als `const { assert!(...) }` formuliert.
2. **WIT-Bindings (`wit-bindgen`):**
   - Upgrade von `0.40.0` auf `0.64.1` (Edition 2024), damit generierte Export-Funktionen keine `unsafe_op_in_unsafe_fn`-Warnungen mehr erzeugen.
   - Keine pauschalen `#[allow(...)]`-Unterdrückungen.

## Sicherheit

- Keine Änderung an Krypto-Algorithmen, Schlüsselableitung, AAD-Bindung oder Policy-Auswertung; die Ed25519-Punktmultiplikationen bleiben semantisch identisch (nur Referenzoperatoren entfernt).

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Nachweis |
|---|---|---|
| AC-1 | Let-Chains, entfernte `op_ref`/`needless_as_bytes`-Lints, `const`-Assertion | `cargo clippy --all-targets --all-features -- -D warnings` |
| AC-2 | `wit-bindgen 0.64.1`, Edition-2024-kompatible Bindings | `cargo clippy --target wasm32-wasip2 --features wit-bindgen -- -D warnings` |
| AC-3 | Native Prüfung mit Feature `wit-bindgen` | `cargo check --all-targets --features wit-bindgen` |
| AC-4 | Upgrade statt Allow, bestehende Testsuite | `cargo test` (15 Tests) |

## Offene Punkte

- Keine.
