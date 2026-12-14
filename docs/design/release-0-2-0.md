---
feature: release-0-2-0
status: approved
archive-after: 2027-01-01
touches:
  - Cargo.toml
  - Cargo.lock
  - spin/spin.toml
  - CHANGELOG.md
  - README.md
  - README_de.md
  - docs/**
  - tests/**
---

# Tech Spec — Release-Vorbereitung 0.2.0 (`release-0-2-0`)

Setzt das PRD `docs/prd/release-0-2-0.md` um.

## Architektur

1. **Versionsbump:** `Cargo.toml`, `Cargo.lock` (Root-Paket) und `spin/spin.toml` werden auf `0.2.0` gesetzt. Die WIT-Paketversion (`wasm-config:provider@0.1.0`) bleibt als unabhängiger Interface-Vertrag unverändert.
2. **Changelog:** `CHANGELOG.md` erhält `## [0.2.0] - 2026-12-14` mit Security, Added, Changed und Fixed aus Issues #3–#14 und #19.
3. **SDD-Archivierung:** Die bisherigen 14 Feature-Artefakte werden nach `docs/archive/prd|design|plans/` verschoben und erhalten `status: archived`, leeres `archive-after:` sowie `release: 0.2.0` (entspricht `sdd archive --release 0.2.0`).
4. **Verweise:** READMEs verlinken die archivierten Basis-Dokumente; Tests lesen die archivierten Design-Dokumente über `include_str!`.
5. **Release-Metadaten-Tests:** `tests/release_metadata_test.rs` prüft Version, Changelog, Archivstatus und Dokumentationslinks.

## Sicherheit

- Keine Änderungen an Krypto-, Auth-, Policy- oder Provider-Code.
- Keine Secrets in Changelog, Doku oder Metadaten.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | Versionsfelder auf `0.2.0` | `tests/release_metadata_test.rs::test_release_version_0_2_0_is_consistent` |
| AC-2 | Changelog-Eintrag `[0.2.0]` | `tests/release_metadata_test.rs::test_changelog_has_0_2_0_section` |
| AC-3 | Archivierung mit `status: archived`/`release: 0.2.0` | `tests/release_metadata_test.rs::test_feature_artifacts_archived_for_0_2_0` |
| AC-4 | Archivierte Doku-Verweise + Gates | `tests/release_metadata_test.rs::test_docs_reference_archived_artifacts` |

## Offene Punkte

- Merge, Git-Tag `v0.2.0` und GitHub-Release bleiben beim Maintainer.
