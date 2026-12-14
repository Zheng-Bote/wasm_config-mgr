---
feature: http-handler-robustness
status: archived
archive-after:
release: 0.2.0
---

# Plan — Robuster HTTP-Handler (`http-handler-robustness`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 `serde_json` einbinden und `parse_get_request_json` auf striktes JSON-Parsing mit Validierung umstellen.
- [x] AC-2 Erfolgs- und Fehlerantworten über `serde_json::json!` serialisieren.
- [x] AC-3 `ProviderError` einführen und HTTP-Status-Mapping typisiert umsetzen.
- [x] AC-4 Default-`env_name` über `derive_env_name` ableiten.
- [x] AC-5 Request-Body-Limit (16 KiB, HTTP 413) umsetzen und Tests/Dokumentation aktualisieren.
