---
feature: spin-http-component
status: archived
archive-after:
touches:
  - src/bin/**
  - spin/**
  - tests/**
  - Cargo.toml
  - Cargo.lock
  - README.md
  - README_de.md
  - Example/**
release: 0.2.0
---

# PRD — Spin-HTTP-Service als echte wasi:http-Component (`spin-http-component`)

## Problem

`src/bin/wasm_config_provider_spin.rs` war ein CGI-artiger Wrapper (`REQUEST_METHOD`, `PATH_INFO`, `HTTP_AUTHORIZATION`, stdin/stdout) ohne `wasi:http/incoming-handler`-Export. Ein Spin-v2-HTTP-Trigger erwartet eine Component mit diesem Export, daher funktionierte der Service nicht als HTTP-Endpunkt.

## Ziel

`wasm_config_provider_spin` exportiert `wasi:http/incoming-handler@0.2.12` über die leichte `wasip2`-Bibliothek, verarbeitet eingehende HTTP-Requests über die bestehende Kernfunktion `handle_http_request` und antwortet als WASI-HTTP-Response, ohne Krypto-/Auth-Logik zu duplizieren.

## Nutzer

- **Betreiber / Entwickler:** Der Spin-Service ist als echter HTTP-Trigger nutzbar und baut mit `wasm32-wasip2`.

## Nicht-Ziele

- Einführung einer schweren `spin-sdk`-Abhängigkeit (Entscheidung: direkte `wasip2`-Bindings).
- Änderung der HTTP-API oder Krypto-/Auth-Logik.

## Akzeptanzkriterien

- **AC-1** Das WASI-Binary exportiert `wasi:http/incoming-handler` (`wasip2::http::proxy::export!`) und wird für `wasm32-wasip2` gebaut.
- **AC-2** Eingehende Requests (Methode, Pfad, Header, Body) werden an `handle_http_request` übergeben und Status, Header und Body als `OutgoingResponse` zurückgeschrieben.
- **AC-3** Die Komponente nutzt die Kernfunktion `handle_http_request`; keine Duplizierung von Krypto-/Auth-Logik.
- **AC-4** Der CGI-Wrapper ist entfernt, bestehende HTTP-Unit-Tests bleiben grün und WASM-Build/Doku decken den Export ab.
