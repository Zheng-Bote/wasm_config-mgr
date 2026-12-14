---
feature: spin-package-secrets
status: archived
archive-after:
touches:
  - spin/**
  - Example/**
  - tests/**
  - README.md
  - README_de.md
release: 0.2.0
---

# PRD — Spin-Paket ohne Klartext-Geheimnisse (`spin-package-secrets`)

## Problem

`spin/spin.toml` enthielt einen fest hinterlegten `WASM_CONFIG_MASTER_KEY` und band das komplette `Example/`-Verzeichnis (inklusive `Example/db_config.ini` mit Klartext-Secrets) in das Spin-Komponentenpaket ein. Zudem enthielten Beispielskript und Dokumentation wiederverwendbare Demo-Secrets.

## Ziel

Das Spin-Paket bindet nur den verschlüsselten Container ein; Master-Key und Client-Secrets werden zur Laufzeit injiziert oder generiert; Manifest-Pfade funktionieren relativ zum Manifest-Verzeichnis; Beispiele/READMEs dokumentieren das neue Setup.

## Nutzer

- **Betreiber / Entwickler:** Keine Klartext-Secrets oder festen Schlüssel im ausgelieferten Spin-Paket oder in versionierten Beispieldateien.

## Nicht-Ziele

- Umbau des Spin-Providers auf `wasi:http/incoming-handler` (Issue #12).
- Änderung der Krypto-/Auth-Logik.

## Akzeptanzkriterien

- **AC-1** `spin/spin.toml` enthält keine festen Master-Key-/Client-Secret-Werte.
- **AC-2** Das Spin-Komponentenpaket enthält keine Klartext-`db_config.ini` bzw. keine eingebetteten Klartext-Secrets; die Beispiel-INI enthält nur `__...__`-Platzhalter.
- **AC-3** Manifest-Pfade (`source`, `files`, `workdir`, `build`) sind relativ zum Manifest-Verzeichnis gesetzt und die Runtime-Injektion ist dokumentiert.
- **AC-4** Beispiele und READMEs sind angepasst; `query_db_config.py` bezieht Secrets aus Environment oder generiert ephemere Demo-Werte.
