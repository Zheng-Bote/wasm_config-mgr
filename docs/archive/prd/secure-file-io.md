---
feature: secure-file-io
status: archived
archive-after:
touches:
  - src/cli/**
  - tests/**
  - README.md
  - README_de.md
release: 0.2.0
---

# PRD — Sichere Datei-I/O (`secure-file-io`)

## Problem

`execute_command` schrieb verschlüsselte Container und Klartext-INI-Dateien mit `fs::write` und Default-Umask (potenziell für andere lokale Benutzer lesbar) und nicht atomar. Key-Dateien wurden ohne Berechtigungsprüfung gelesen.

## Ziel

Geschriebene Dateien erhalten auf Unix `0600`, werden atomar (Temp-Datei im Zielverzeichnis + Rename) geschrieben und hinterlassen bei Fehlern keine Temp-Reste/korrupten Ziele. Key-Dateien mit zu offenen Rechten werden auf Unix abgelehnt; Fehlermeldungen leaken keine Secrets.

## Nutzer

- **Betreiber / Entwickler:** Schutz von Klartext-Konfigurationen, Container-Dateien und Keys vor unbeabsichtigtem Mitlesen durch andere lokale Benutzer.

## Nicht-Ziele

- Windows-spezifische ACL-Härtung (Unix-`0600`-Prüfung ist dokumentiert; auf Nicht-Unix wird sie nicht erzwungen).
- Änderung der Krypto-/Container-Logik.

## Akzeptanzkriterien

- **AC-1** Geschriebene Container- und Klartext-Dateien haben auf Unix Modus `0600`.
- **AC-2** Schreibvorgänge sind atomar; bei Fehler bleibt keine korrupte Zieldatei oder Temp-Datei zurück.
- **AC-3** Key-Dateien mit Gruppen-/Anderen-Rechten werden auf Unix abgelehnt; `0600` wird akzeptiert.
- **AC-4** CLI-Fehlermeldungen enthalten keine übergebenen Secrets oder Key-Dateipfade/-inhalte.
