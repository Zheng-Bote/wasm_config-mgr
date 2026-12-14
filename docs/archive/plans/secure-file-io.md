---
feature: secure-file-io
status: archived
archive-after:
release: 0.2.0
---

# Plan — Sichere Datei-I/O (`secure-file-io`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 `write_atomic` mit Temp-Datei, `0600`-Berechtigungen (Unix) und Rename einführen; `encrypt`/`decrypt --output` umstellen.
- [x] AC-2 Fehlerpfade bereinigen (Temp-Datei löschen, Ziel unangetastet) und per Test prüfen.
- [x] AC-3 Key-Datei-Berechtigungsprüfung auf Unix implementieren (0644 ablehnen, 0600 akzeptieren) und dokumentieren.
- [x] AC-4 Tests ergänzen, dass Fehlermeldungen keine Secrets/Key-Dateipfade enthalten.
