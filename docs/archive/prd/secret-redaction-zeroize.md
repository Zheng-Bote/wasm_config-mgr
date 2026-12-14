---
feature: secret-redaction-zeroize
status: archived
archive-after:
touches:
  - src/**
  - tests/**
  - README.md
  - README_de.md
release: 0.2.0
---

# PRD — Redaktion und Zeroization von Geheimnissen (`secret-redaction-zeroize`)

## Problem

Geheimnisse können über `Debug`-Ausgaben, CLI-Argumente und nicht-zeroized Rückgabewerte im Klartext sichtbar werden: `TokenKeySpec`, `Command`, `AuthorizedEntry`, `ClientPolicy` und `IniDocument` leiten `Debug` ab bzw. enthielten Klartextwerte; CLI-Flags landen in `argv`; `ConfigProvider::unseal_hmac` gibt einen ungeschützten `String` zurück; `IniDocument` speicherte Klartextwerte ohne `Zeroizing`.

## Ziel

`Debug`-Ausgaben geheimnistragender Typen sind redigiert, sensible Puffer in CLI/Provider/INI sind mit `Zeroizing` gekapselt, der Provider nullt interne Secret-Kopien und die CLI warnt vor Geheimnissen in `argv` sowie dokumentiert sicherere Alternativen.

## Nutzer

- **Entwickler / Betreiber:** Keine unbeabsichtigten Secret-Leaks in Logs, Debug-Ausgaben oder Prozesslisten.

## Nicht-Ziele

- Änderung des WIT-Interfaces auf einen opaken Handle-Typ (Folgeentscheidung; kurzfristig `Zeroizing` intern und dokumentierte WIT-Rückgabe als `String`).
- Zeroization von Betriebssystem-`argv`-Speicher (nicht portable möglich; daher Warnung und Alternativen).

## Akzeptanzkriterien

- **AC-1** `Debug`-Ausgaben von `TokenKeySpec`, `Command`, `AuthorizedEntry`, `ClientPolicy` und `IniDocument` enthalten keine Secret-Werte, Token-Signaturen oder Klartextwerte.
- **AC-2** Sensible Puffer in CLI, Provider und INI sind mit `Zeroizing`/Secret-Wrapper-Typen gekapselt; `KeyMaterial` redigiert seine Debug-Ausgabe.
- **AC-3** `ConfigProvider::unseal_hmac` liefert `Zeroizing<String>`, nutzt intern `Zeroizing` für `secret_hex` und leakt es nicht in Fehlermeldungen.
- **AC-4** CLI-Usage und READMEs warnen vor Geheimnissen in Kommandozeilen-Flags und nennen sicherere Alternativen (Environment, Datei, stdin).
