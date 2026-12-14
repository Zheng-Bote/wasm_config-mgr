---
feature: spin-package-secrets
status: archived
archive-after:
release: 0.2.0
---

# Plan — Spin-Paket ohne Klartext-Geheimnisse (`spin-package-secrets`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 Hardcoded Master-Key und `environment`-Block aus `spin/spin.toml` entfernen; Runtime-Injektion via `spin up --env` dokumentieren.
- [x] AC-2 Nur `../Example/db_config.wcfg` einbinden; `Example/db_config.ini` auf eine Nicht-Produktions-Vorlage mit Platzhaltern umstellen.
- [x] AC-3 Relative Manifest-Pfade und `workdir = ".."` setzen; `Example/query_db_config.py` auf Env/Generierung mit temporärer gerenderter INI umstellen.
- [x] AC-4 `README.md`, `README_de.md`, `Example/README*.md` und `Example/SPIN_HTTP_EXAMPLE*.md` aktualisieren und Tests in `tests/spin_packaging_test.rs` ergänzen.
