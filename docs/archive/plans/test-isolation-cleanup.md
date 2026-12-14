---
feature: test-isolation-cleanup
status: archived
archive-after:
release: 0.2.0
---

# Plan — Testisolation und Bereinigung (`test-isolation-cleanup`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 `tempfile` als Dev-Dependency einführen; Provider-/Integrationstests auf isolierte Temp-Verzeichnisse umstellen und Env-Mutation entfernen (Key-Material-Injection).
- [x] AC-2 Edge-Case-Tests für malformed Sealed-Tokens und CLI-Key-Auflösung in `tests/hygiene_test.rs` ergänzen.
- [x] AC-3 Dead-Code-Freiheit von `Example/query_db_config.py` per Test absichern.
- [x] AC-4 `docs/design/config-provider.md` auf `src/provider/http.rs` korrigieren und per Test absichern.
