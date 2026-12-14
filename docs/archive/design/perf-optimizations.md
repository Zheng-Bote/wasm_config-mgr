---
feature: perf-optimizations
status: archived
archive-after:
touches:
  - src/ini/**
  - src/crypto/**
  - src/provider/**
  - Cargo.toml
  - tests/**
  - README.md
  - README_de.md
release: 0.2.0
---

# Tech Spec — Optimierungen (`perf-optimizations`)

Setzt das PRD `docs/prd/perf-optimizations.md` um.

## Architektur

1. **Linearer Parser-Scan (`src/ini/mod.rs`):**
   - `parse_value` merkt sich beim einmaligen Durchlauf nur, ob das vorherige Zeichen Whitespace war, und schneidet beim ersten `#`/`;` nach Whitespace (`i > 0`). Verhalten bleibt identisch, Komplexität O(n) statt O(n²).
2. **Provider-Caching-Entscheidung (`src/provider/mod.rs`):**
   - **Kein Caching** (weder Klartext-Dokument noch abgeleiteter Schlüssel/Validierung). Jeder Request liest und authentifiziert den Container neu, damit Rotation sofort wirkt und keine entschlüsselten Werte/Schlüssel im Prozess verweilen. Test mit Container-Rotation belegt das Verhalten.
3. **Release-Profil (`Cargo.toml`):**
   - `[profile.release]`: `lto = true`, `codegen-units = 1`, `strip = true`.
   - Gemessene WASM-Größen (`wasm32-wasip2`, `--release`):
     - `wasm_config-mgr.wasm`: **455637 → 387296 Bytes** (−68 341 Bytes, ca. −15,0 %)
     - `wasm_config_provider_spin.wasm`: **438934 → 357818 Bytes** (−81 116 Bytes, ca. −18,5 %)
     - Gesamt: **894571 → 745114 Bytes** (−149 457 Bytes, ca. −16,7 %)
4. **KDF-Parameter-Versionierung (`src/crypto/mod.rs`):**
   - `argon2id_params_for_kdf_id(kdf_id)` liefert das Parameterprofil für die KDF-ID; `KDF_ARGON2ID = 0x01` mappt auf Argon2id-Profil v1 (`m = 19 MiB`, `t = 2`, `p = 1`, `Version::V0x13`, Output 32 Bytes).
   - Encrypt nutzt KDF-ID `0x01` (Container-Version `0x01` unverändert); Decrypt leitet Parameter aus der KDF-ID ab. Unbekannte KDF-IDs liefern `CryptoError::UnsupportedKdf`.
   - Bestehende `WCFG`-v1-Container mit KDF `0x01` bleiben byte-kompatibel lesbar; künftige Profile erhalten neue KDF-IDs (oder eine neue Container-Version), ohne v1 zu brechen.

## Sicherheit

- Keine Aufweichung von Krypto/Policy/Sealing; KDF-Profil v1 unverändert (`19 MiB`, `t=2`, `p=1`).
- Kein Provider-Cache verhindert veraltete Antworten nach Container-Rotation und längerfristige Klartext-Retention.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | Single-Pass-Whitespace-Tracking in `parse_value` | `tests/perf_optimizations_test.rs::test_parse_value_inline_comment_scan_is_single_pass_on_long_lines` |
| AC-2 | Kein Provider-Cache + Kommentar/Doku | `tests/perf_optimizations_test.rs::test_provider_does_not_cache_containers` |
| AC-3 | `[profile.release]` LTO/codegen-units/strip, Größen dokumentiert | `tests/perf_optimizations_test.rs::test_release_profile_is_optimized_and_documented` |
| AC-4 | `argon2id_params_for_kdf_id`, Legacy-Container-/Unknown-KDF-Test | `tests/perf_optimizations_test.rs::test_kdf_parameters_are_versioned_and_v1_containers_remain_readable` |

## Offene Punkte

- Ein späteres explizites KDF-Parameterfeld im Header (Container-Version `0x02`) bleibt optionale Folgeentscheidung/ADR; aktuell genügt die versionierte KDF-ID für rückwärtskompatible Profile.
