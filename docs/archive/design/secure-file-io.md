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

# Tech Spec — Sichere Datei-I/O (`secure-file-io`)

Setzt das PRD `docs/prd/secure-file-io.md` um.

## Architektur

1. **Atomare Writes (`src/cli/mod.rs::write_atomic`):**
   - Erzeugt eine einzigartige Temp-Datei (`.{name}.tmp.{random-hex}`) mit `OpenOptions::create_new(true)` im Zielverzeichnis.
   - Schreibt Bytes, setzt auf Unix `0600` (`OpenOptionsExt::mode` + explizites `set_permissions(0600)`), und ersetzt das Ziel per `fs::rename`.
   - Bei Schreib-/Permission-/Rename-Fehlern wird die Temp-Datei entfernt; das Ziel bleibt unverändert.
   - `encrypt` und `decrypt --output` nutzen `write_atomic`; Klartext-Inputs für `encrypt` werden in `Zeroizing` gehalten.
2. **Key-Datei-Prüfung (`src/cli/mod.rs::read_key_file`):**
   - Auf Unix (`#[cfg(unix)]`) wird `mode & 0o077 != 0` mit klarer Fehlermeldung ohne Pfad/Secret abgelehnt (`require 0600 or stricter`).
   - `--key-file -` liest weiterhin aus stdin (kein Dateisystem-Check); auf Nicht-Unix wird die Unix-Prüfung nicht kompiliert/dokumentiert.
3. **Fehlermeldungen:** Keine Secret-Werte/Dateiinhalte in Fehlern; Key-Datei-Fehler nennt weder Pfad noch Inhalt.

## Sicherheit

- Restriktive Permissions für Klartext und Container; atomare Ersetzung verhindert halbe/korrupte Dateien.
- Geringeres lokales Angriffsrisiko auf Key-Dateien und Klartext-Exporte.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | `write_atomic` mit `0600` auf Unix | `tests/file_io_test.rs::test_written_files_are_restricted_to_0600` |
| AC-2 | Temp-Datei + Rename + Cleanup | `tests/file_io_test.rs::test_atomic_write_failure_leaves_no_temp_or_corrupt_target` |
| AC-3 | `read_key_file` Unix-Permission-Check | `tests/file_io_test.rs::test_key_file_permissions_are_checked` |
| AC-4 | Fehlermeldungen ohne Secret/Pfad | `tests/file_io_test.rs::test_cli_errors_do_not_leak_secret_values` |

## Offene Punkte

- Windows-ACL-Härtung ist nicht umgesetzt; Verhalten ist in `README.md`/`README_de.md` dokumentiert.
