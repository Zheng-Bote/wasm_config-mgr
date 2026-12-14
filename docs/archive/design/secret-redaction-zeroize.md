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

# Tech Spec — Redaktion und Zeroization von Geheimnissen (`secret-redaction-zeroize`)

Setzt das PRD `docs/prd/secret-redaction-zeroize.md` um.

## Architektur

1. **Redigierte `Debug`-Implementierungen:**
   - `src/ini/mod.rs`: `IniDocument` zeigt nur Section-/Key-Namen (keine Werte); `ClientPolicy` redigiert `hmac_secret`.
   - `src/auth/mod.rs`: `AccessToken` und `AuthorizedEntry` redigieren Signaturen und den Klartextwert der Entry.
   - `src/cli/mod.rs`: `TokenKeySpec` und `Command` redigieren Secret-Payloads, Token-Strings und verschlüsselte Werte; `KeyMaterial` war bereits redigiert.
2. **Zeroizing/Secret-Wrapper:**
   - `IniDocument::sections` speichert Werte als `Zeroizing<String>`.
   - `TokenKeySpec::HmacSecret(Zeroizing<Vec<u8>>)` und `Ed25519Seed(Zeroizing<[u8; 32]>)`.
   - `Command::Get::token` ist `Zeroizing<String>`; Key-Datei-/Env-/Raw-Key-Puffer in `resolve_key_material` sind `Zeroizing`.
   - `ConfigProvider::get_sealed` kapselt den Master-Key-String in `Zeroizing`; `unseal_hmac` liefert `Zeroizing<String>`, nutzt `Zeroizing` für `secret_hex` und Secret-Bytes und nullt eigene Kopien. Der WIT-Export kopiert das Ergebnis unvermeidbar in einen WIT-`String` und kapselt das eingehende `secret_hex` in `Zeroizing` bis zum Drop.
   - `--key-file -` liest den Schlüssel aus `stdin` (Zeroizing-Puffer).
3. **CLI-Warnung/Doku:** `cli::usage()` und `README.md`/`README_de.md` warnen vor Secrets in `argv` und dokumentieren Umgebungsvariablen, Key-Datei und stdin als Alternativen.
4. **Offene Folgeentscheidung:** WIT-`unseal-hmac` liefert weiterhin `result<string, string>` (Klartext über die Component-Grenze); ein opaker Handle/Sealed-Typ wäre eine Interface-Änderung und wird als Folgeentscheidung dokumentiert.

## Sicherheit

- Keine Änderung an Krypto-Algorithmen, AAD-Bindung, Token-Verifikation oder Policy-Auswertung.
- Fehlermeldungen enthalten keine Secret-Werte; `hex`-Fehler nennen nur das ungültige Zeichen.

## Umsetzung der Akzeptanzkriterien

| AC | Umsetzung | Test |
|---|---|---|
| AC-1 | Manuelle `Debug`-Impls in `ini`, `auth`, `cli` | `tests/secret_handling_test.rs::test_debug_redaction_for_secret_bearing_types` |
| AC-2 | `Zeroizing<String>` in `IniDocument`, `Zeroizing` in `TokenKeySpec`/`Command`/`resolve_*` | `tests/secret_handling_test.rs::test_secret_buffers_are_zeroizing_wrapped` |
| AC-3 | `unseal_hmac -> Result<Zeroizing<String>, _>`, `Zeroizing` für `secret_hex` | `tests/provider_test.rs::test_provider_unseal_hmac_zeroizes_result_and_secret` |
| AC-4 | `usage()`-SECURITY-Abschnitt, README/README_de-Abschnitt | `tests/secret_handling_test.rs::test_usage_and_docs_warn_about_argv_secrets` |

## Offene Punkte

- WIT-Interface: `unseal-hmac` auf opaken Handle/Sealed-Typ umstellen (eigenes Issue/ADR erforderlich).
