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

# Tech Spec — Dependency-Advisories und Formatierungshygiene (`dependency-advisories`)

Setzt das PRD `docs/prd/dependency-advisories.md` um.

## Architektur

1. **Dalek-Upgrade:** `Cargo.toml` setzt `curve25519-dalek = "5.1.0"` und `ed25519-dalek = "3.0.0"` (Feature `rand_core`). Die genutzten APIs (`CompressedEdwardsY`, `Scalar`, `ED25519_BASEPOINT_POINT`, `SigningKey`, `VerifyingKey`, `Signature`, `Signer`, `Verifier`) bleiben kompatibel; alle Auth-/Krypto-Tests laufen unverändert.
2. **Serde-Lock-Update:** `serde`, `serde_core`, `serde_derive` werden auf 1.0.230 aktualisiert (transitive Abhängigkeit von `serde_json`/`wit-bindgen`), damit `yanked = "deny"` in `deny.toml` erfüllt ist.
3. **Formatierung:** `src/crypto/mod.rs` wird per `cargo fmt --all` formatiert; keine Logikänderung.
4. **Tests:** `tests/build_config_test.rs` prüft die gelockten Versionen in `Cargo.toml`/`Cargo.lock`.

## Sicherheit

- Behebt RUSTSEC-2026-0620 (AVX-512-Skalarmultiplikationsfehler in curve25519-dalek <= 5.0.0) und ersetzt yanked serde-Artefakte durch 1.0.230.
- Keine Änderung an Verschlüsselungsformaten, Policy-Auswertung oder Response-Sealing.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | `Cargo.toml`/`Cargo.lock` auf curve25519-dalek 5.1.0 / ed25519-dalek 3.0.0 | `tests/build_config_test.rs::test_dependency_advisories_dalek_upgraded` |
| AC-2 | `Cargo.lock` serde* 1.0.230; `cargo audit` + `cargo deny check` | `tests/build_config_test.rs::test_dependency_advisories_serde_not_yanked` |

## Offene Punkte

- Keine.
