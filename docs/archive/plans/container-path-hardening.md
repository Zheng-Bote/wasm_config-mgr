---
feature: container-path-hardening
status: archived
archive-after:
release: 0.2.0
---

# Plan — Serverseitig konfigurierter Container-Pfad (`container-path-hardening`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 `WASM_CONFIG_CONTAINER_PATH`/Default-Auflösung einführen, `container_path` aus Request-Parser/WIT entfernen und HTTP 400 bei Request-`container_path` liefern.
- [x] AC-2 `ProviderError::ContainerRead` ohne Pfad-/Fehlerdetails; Tests für Traversal, fehlende Datei und Pfadberechtigung (Unix).
- [x] AC-3 `docs/design/config-provider.md`, `docs/design/http-handler-robustness.md`, READMEs, Beispiele und `spin/spin.toml` anpassen.
- [x] AC-4 WIT-/HTTP-Vertragstests ergänzen; `cargo test`, Clippy, Format und SDD-Gates ausführen.
