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

# PRD — Optimierungen (`perf-optimizations`)

## Problem

Mehrere Stellen haben Optimierungspotential: Der Inline-Comment-Scan in `parse_value` ist quadratisch (`ends_with` über den Präfix pro Zeichen), das Release-Profil ist nicht für WASM-Größe optimiert, Argon2-Parameter sind nur hartkodiert statt versioniert ableitbar, und die Provider-Caching-Entscheidung war nicht dokumentiert/abgesichert.

## Ziel

Linearer Parser-Scan, dokumentierte und getestete No-Cache-Strategie im Provider, optimiertes Release-Profil mit gemessener WASM-Größenreduktion und versionierte Argon2id-Parameterprofile bei voller Kompatibilität zu bestehenden `WCFG`-v1-Containern.

## Nutzer

- **Entwickler / Betreiber:** Schnellere Parser-Laufzeit, kleinere WASM-Artefakte, planbare KDF-Weiterentwicklung und klare Rotations-/Sicherheitsgarantien.

## Nicht-Ziele

- Einführung eines neuen Container-Header-Formats (`WCFG` v2) oder neuer KDF-Parameter in diesem Schritt.
- Provider-Caching (bewusst nicht umgesetzt).

## Akzeptanzkriterien

- **AC-1** `parse_value`-Inline-Comment-Erkennung ist linear (Single-Pass) und durch Tests inkl. langer Zeilen abgedeckt.
- **AC-2** Kein Provider-Caching: Entscheidung dokumentiert und durch einen Rotationstest (Container-Änderung wirkt sofort) abgesichert.
- **AC-3** Release-Profil (`lto = true`, `codegen-units = 1`, `strip = true`) ist gesetzt; WASM-Größen vorher/nachher sind dokumentiert und getestet.
- **AC-4** KDF-Parameter sind über versionierte KDF-IDs/Profile ableitbar; bestehende `WCFG`-v1-Container (KDF `0x01`, Argon2id `m=19 MiB, t=2, p=1`) bleiben lesbar; unbekannte KDF-IDs werden abgelehnt.
