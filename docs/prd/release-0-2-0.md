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

# PRD — Release-Vorbereitung 0.2.0 (`release-0-2-0`)

## Problem

Alle seit der Version `0.1.0` umgesetzten Features (Issues #3–#14 und #19, PRs #15–#28) sind auf `main`, aber Version, Changelog und SDD-Feature-Artefakte sind noch nicht auf einen Release `0.2.0` vorbereitet.

## Ziel

Version `0.2.0` ist konsistent gesetzt, `CHANGELOG.md` dokumentiert die Änderungen seit `0.1.0`, alle bisherigen SDD-Feature-Artefakte sind mit `release: 0.2.0` archiviert und README-/Test-Verweise zeigen auf die archivierten Pfade.

## Nutzer

- **Maintainer:** Kann nach Merge den Release `0.2.0` taggen und veröffentlichen.
- **Nutzer/Entwickler:** Klare Release-Notes und gültige Dokumentationslinks.

## Nicht-Ziele

- Änderungen an Code, Krypto, Policy oder ADRs.
- Merge, Git-Tag oder GitHub-Release (Entscheidung des Maintainers).

## Akzeptanzkriterien

- **AC-1** Die Version `0.2.0` ist in `Cargo.toml`, `Cargo.lock` und `spin/spin.toml` konsistent gesetzt.
- **AC-2** `CHANGELOG.md` enthält den Abschnitt `## [0.2.0] - 2026-12-14` mit den Änderungen aus Issues #3–#14 und #19.
- **AC-3** Alle bisherigen SDD-Feature-Artefakte liegen unter `docs/archive/{prd,design,plans}/` mit `status: archived` und `release: 0.2.0`.
- **AC-4** README-Verweise und Tests verweisen auf die archivierten Design-Dokumente; Tests, Clippy, fmt und SDD-Gates laufen grün.
