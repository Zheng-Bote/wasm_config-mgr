---
feature: spin-http-component
status: archived
archive-after:
release: 0.2.0
---

# Plan — Spin-HTTP-Service als echte wasi:http-Component (`spin-http-component`)

Reihenfolge der Umsetzung.

## Tasks

- [x] AC-1 `wasip2`-Dependency ergänzen und `SpinHttpProvider` mit `wasip2::http::proxy::export!` implementieren.
- [x] AC-2 Incoming-Request (Methode, URI, Header, begrenzter Body) auf `handle_http_request` abbilden und Response als `OutgoingResponse` senden.
- [x] AC-3 Kernfunktion `handle_http_request` wiederverwenden; CGI-Wrapper entfernen; keine Krypto-Duplikate.
- [x] AC-4 Tests in `tests/spin_component_test.rs` ergänzen, WASM-Build/Export prüfen und README/Spin-Beispiele aktualisieren.
