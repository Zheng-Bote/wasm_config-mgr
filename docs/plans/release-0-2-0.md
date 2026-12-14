---
feature: release-0-2-0
status: approved
archive-after: 2027-01-01
---

# Plan — Release-Vorbereitung 0.2.0 (`release-0-2-0`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 Version `0.2.0` in `Cargo.toml`, `Cargo.lock` und `spin/spin.toml` setzen.
- [x] AC-2 `CHANGELOG.md` um `[0.2.0] - 2026-12-14` mit allen Änderungen aus Issues #3–#14 und #19 ergänzen.
- [x] AC-3 Alle bisherigen Feature-Artefakte nach `docs/archive/{prd,design,plans}/` verschieben und mit `status: archived`, `release: 0.2.0` markieren.
- [x] AC-4 README-Links und Test-`include_str!`-Pfade auf `docs/archive/` aktualisieren; Metadaten-Tests ergänzen und alle Gates ausführen.
