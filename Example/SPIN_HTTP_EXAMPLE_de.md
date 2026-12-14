# Praxisbeispiel: Fermyon Spin HTTP Micro-Vault Service

Dieses Beispiel zeigt, wie Konfigurationswerte aus einer verschlüsselten INI-Datei (`Example/db_config.wcfg`) über den **Fermyon Spin HTTP Service** abgefragt und im anfragenden Client sicher entsiegelt werden.

`wasm_config_provider_spin` exportiert `wasi:http/incoming-handler@0.2.12` über `wasip2` und reicht eingehende Requests direkt an `handle_http_request` in `src/provider/http.rs` weiter (kein CGI-Env/stdin-Wrapper und keine duplizierte Krypto-/Auth-Logik).

---

## 1. Übersicht & Architektur

Statt das WASI-Binary als Subprozess auszuführen, läuft `wasm_config_provider_spin` als leichtgewichtiger, serverloser HTTP-Dienst in Fermyon Spin:

```mermaid
sequenceDiagram
    participant Client as HTTP Client (curl / Python / Service)
    participant Spin as Fermyon Spin HTTP Service (Port 3000)
    participant Vault as db_config.wcfg (AES-256-GCM)

    Note over Client,Spin: 1. Autorisierter HTTP POST Request
    Client->>Client: Berechnet HMAC-Token für 'database.password'
    Client->>Spin: POST /v1/config/get<br/>Header: Authorization: Bearer hmac:python_db_app:<sig><br/>Body: {"section":"database","key":"password","env_name":"DB_PASSWORD"}

    Note over Spin,Vault: 2. Entschlüsselung, Autorisierung & Response Sealing
    Spin->>Vault: Liest und authentifiziert Container
    Spin->>Spin: Prüft HMAC-Signatur und Policy (allow = database.*)
    Spin->>Spin: Versiegelt Wert mit Client-Key (AES-256-GCM + AAD)

    Note over Spin,Client: 3. JSON-Antwort (Kein Klartext über das Netzwerk!)
    Spin-->>Client: HTTP 200 OK<br/>{"status":"ok","env_name":"DB_PASSWORD","sealed_value":"wcfg-sealed:v1:hmac:..."}

    Note over Client: 4. In-Memory Entsiegelung
    Client->>Client: Entschlüsselt sealed_value direkt im RAM mit Client-Secret
```

---

## 2. Starten des Spin-Dienstes

`spin/spin.toml` bindet ausschließlich den verschlüsselten Container (`Example/db_config.wcfg`) ein und enthält keine fest hinterlegten Schlüssel oder Klartext-Konfiguration. Der Master-Key wird zur Laufzeit über `spin up --env` injiziert. Der Container-Pfad wird serverseitig konfiguriert (`WASM_CONFIG_CONTAINER_PATH`, Default `Example/db_config.wcfg`); Clients können kein `container_path` im Request-Body senden.

### A) Demo-Secrets und verschlüsselten Container vorbereiten
```bash
export WASM_CONFIG_MASTER_KEY="$(openssl rand -hex 32)"
export CLIENT_HMAC_SECRET="$(openssl rand -hex 32)"
python3 Example/query_db_config.py   # rendert die Vorlage und schreibt Example/db_config.wcfg (verschlüsselt)
```

### B) Kompilieren der Spin-WASI-Komponente
```bash
cargo build --bin wasm_config_provider_spin --target wasm32-wasip2 --release
```

### C) Spin Service starten
```bash
spin up --file spin/spin.toml --env WASM_CONFIG_MASTER_KEY="$WASM_CONFIG_MASTER_KEY"
```

Der Dienst lauscht standardmäßig auf `http://127.0.0.1:3000`.

---

## 3. Abfrage mit `curl`

### Schritt 1: Token für den Client berechnen
Verwende dasselbe `CLIENT_HMAC_SECRET`, das beim Erzeugen des Containers injiziert wurde (siehe Abschnitt 2):

```bash
# Token über CLI generieren (oder im Client per HMAC-SHA256 berechnen):
TOKEN=$(wasmtime run target/wasm32-wasip2/release/wasm_config-mgr.wasm \
  token \
  --client python_db_app \
  --section database \
  --key password \
  --hmac-secret "$CLIENT_HMAC_SECRET")

echo "$TOKEN"
# Beispiel: hmac:python_db_app:783ccc054de425b3fbe56286...
```

### Schritt 2: HTTP POST an den Spin Micro-Vault
```bash
curl -i -X POST http://127.0.0.1:3000/v1/config/get \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "section": "database",
    "key": "password",
    "env_name": "DB_PASSWORD"
  }'
```

#### HTTP-Antwort:
```http
HTTP/1.1 200 OK
content-type: application/json
content-length: 154

{
  "status": "ok",
  "env_name": "DB_PASSWORD",
  "sealed_value": "wcfg-sealed:v1:hmac:7684ef10d3b789271a435d92:7522b2673a0d91df9ffa491207232dc677cdc884acc7c7665f4cf8bf504556768febb2bcf650a487b7dfa7"
}
```

> [!NOTE]
> Das echte Passwort wird **zu keinem Zeitpunkt** im Klartext über das HTTP-Netzwerk übertragen. Auch bei unverschlüsseltem internem HTTP-Verkehr ist die Antwort durch das client-spezifische Response Sealing geschützt.

---

## 4. Beispiel-Client in Python

Hier ist ein kurzes Python-Skript, das die Abfrage über HTTP durchführt und den Wert direkt im RAM entschlüsselt:

```python
import hashlib
import hmac
import os
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CLIENT_ID = "python_db_app"
CLIENT_SECRET = bytes.fromhex(os.environ["CLIENT_HMAC_SECRET"])

# 1. HMAC Token lokal berechnen
msg = f"wasm-config-mgr:v1:{CLIENT_ID}:database:password".encode("utf-8")
sig = hmac.new(CLIENT_SECRET, msg, hashlib.sha256).hexdigest()
token = f"hmac:{CLIENT_ID}:{sig}"

# 2. HTTP POST an Spin Service
resp = requests.post(
    "http://127.0.0.1:3000/v1/config/get",
    headers={"Authorization": f"Bearer {token}"},
    json={
        "section": "database",
        "key": "password",
        "env_name": "DB_PASSWORD",
    },
)
resp.raise_for_status()
data = resp.json()
sealed_val = data["sealed_value"]

# 3. Sealed-Wert im RAM entschlüsseln
prefix = "wcfg-sealed:v1:hmac:"
nonce_hex, cipher_hex = sealed_val[len(prefix):].split(":", 1)
nonce = bytes.fromhex(nonce_hex)
ciphertext = bytes.fromhex(cipher_hex)

key_info = f"wasm-config-mgr:seal-key:v1:{CLIENT_ID}:database:password:DB_PASSWORD".encode("utf-8")
seal_key = hmac.new(CLIENT_SECRET, key_info, hashlib.sha256).digest()
aad = f"wasm-config-mgr:seal-aad:v1:{CLIENT_ID}:database:password:DB_PASSWORD".encode("utf-8")

db_password = AESGCM(seal_key).decrypt(nonce, ciphertext, aad).decode("utf-8")
print(f"Erfolgreich entsiegelt: {db_password}")
```

---

## 5. Fehlerverhalten & Schutz vor unbefugtem Zugriff

- **Fehlendes Token / Falsche Signatur / Unbekannter Client:** Liefert `HTTP 401 Unauthorized` mit JSON-Fehlerbody.
- **Nicht freigegebener Key / Reservierte Policy-Sektion:** (z. B. `section: admin`, `key: root_api_token`) Liefert `HTTP 403 Forbidden` (`client is not permitted to access`).
- **Nicht vorhandener Eintrag:** Liefert `HTTP 404 Not Found`.
- **Ungültiges JSON, fehlende Pflichtfelder oder vom Request gesendetes `container_path`:** Liefert `HTTP 400 Bad Request`; der Container-Pfad wird serverseitig über `WASM_CONFIG_CONTAINER_PATH` konfiguriert.
- **Zu großer Request-Body:** Bodies über 16 KiB liefern `HTTP 413 Payload Too Large`.
- **Request-Body:** Wird immer als striktes JSON geparst; `Content-Type: application/json` wird empfohlen, aber nicht erzwungen.
- **Manipulierter Context:** Ändert ein Angreifer `env_name` oder `section`, schlägt die Entschlüsselung im Client (`AuthenticationFailed`) fehl, da der Kontext fest als AAD in den Tag gebunden ist.
