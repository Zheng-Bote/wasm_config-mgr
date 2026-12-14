---
feature: secret-redaction-zeroize
status: archived
archive-after:
release: 0.2.0
---

# Plan — Redaktion und Zeroization von Geheimnissen (`secret-redaction-zeroize`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 Manuelle redigierte `Debug`-Implementierungen für `IniDocument`, `ClientPolicy`, `AccessToken`, `AuthorizedEntry`, `TokenKeySpec` und `Command`.
- [x] AC-2 `Zeroizing`-Wrapper für `IniDocument`-Werte, `TokenKeySpec`, `Command::Get::token` und CLI-Key-Puffer einführen.
- [x] AC-3 `ConfigProvider::unseal_hmac` auf `Zeroizing<String>` umstellen, `secret_hex`/Master-Key intern nullen und Fehler ohne Secret-Leak testen.
- [x] AC-4 `usage()`-Warnung und README/README_de-Abschnitt zu `argv`-Risiken und Alternativen (Environment, Datei, stdin) ergänzen.
