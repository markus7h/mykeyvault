# mykeyvault

Self-hosted Passwort- / Secrets-Vault auf Basis von **Vaultwarden** (Bitwarden-kompatibler Server). Läuft als Docker-Container und ist im LAN via Caddy-Reverse-Proxy unter einer eigenen Domain (z. B. `https://mykeyvault.lan`) erreichbar.

Dazu zwei eigene Komponenten, damit Automatisierung (Scripts, Claude/MCP) Secrets nutzen kann, **ohne dass das Secret jemals in einen Prompt-/Chat-Kontext gelangt**:

- **`vault-api`** — schlanke FastAPI vor der `bw`-CLI (REST, Token-geschützt).
- **`mcp`** — MCP-Server (stdio **oder** StreamableHTTP), der die vault-api als Tools für Claude bereitstellt.

> Hostnamen, IPs und Pfade in dieser README sind **Platzhalter** (`<your-server>`, `https://mykeyvault.lan`, …). An die eigene Umgebung anpassen bzw. per Env-Variablen überschreiben.

## Repo-Layout

| Pfad | Zweck |
|---|---|
| `docker-compose.yml` | Compose für `mykeyvault` (Vaultwarden) + `vault-api` |
| `setup.sh` | One-Shot-Deploy-Script: legt Verzeichnisse an, kopiert Compose + vault-api-Quelle per scp, erzeugt `.env`, baut & startet die Container (Zielhost via `DEPLOY_HOST`) |
| `.env.example` | Template für `.env` (`VAULT_API_TOKEN`, `BW_CLIENTID/SECRET`, `BW_PASSWORD`) |
| `vault-api/` | FastAPI-Service: `main.py`, `Dockerfile`, `requirements.txt` |
| `mcp/` | MCP-Server (TypeScript): `src/index.ts` → `dist/index.js` |
| `requirements.md` | Anforderungs-Notizen |
| `.gitignore` | schließt `.env`, `node_modules/`, `dist/` aus |
| `mykeyvault.code-workspace` | VSCode-Workspace |

## Überblick

| Eigenschaft | Wert |
|---|---|
| Container | `mykeyvault` |
| Image | `vaultwarden/server:1.38.0`, im Compose zusätzlich auf den Image-Digest gepinnt |
| Port (Host → Container) | `8222 → 80`, gebunden an `192.168.2.15` (nicht `0.0.0.0`) |
| Docker-Network | `mykeyvault-net` |
| Restart-Policy | `unless-stopped` |
| Compose-Deployment | `$REMOTE_COMPOSE_DIR` (Default `/var/local/mydocker/compose-files/mykeyvault/`) |
| Daten-Volume | `$REMOTE_DATA_DIR/data` → `/data` |
| LAN-URL | `https://mykeyvault.lan` (Caddy, `tls internal`) |
| Direkt-URL | `http://<your-server>:8222` |
| Signups | deaktiviert (`SIGNUPS_ALLOWED=false`) |
| Admin-Panel | `https://mykeyvault.lan/admin` |
| vault-api Container | `vault-api` |
| vault-api Port | `8223 → 8000` (`http://<your-server>:8223`), gleiche Bind-Adresse wie oben |
| IPv6 | `mykeyvault-net` führt `fd00:24:9:68:26::/80` (`gateway_mode_ipv6=routed`); feste Adressen `::8222` (vaultwarden), `::8223` (vault-api), `::3458` (MCP). Alle drei binden dual-stack, die published IPv4-Ports funktionieren also weiter |

## Architektur

```
Bitwarden-Client (Desktop/Browser/Mobile)        Claude / Scripts
   │  https://mykeyvault.lan                          │  stdio
   ▼                                                  ▼
Caddy (Reverse-Proxy)  ── reverse_proxy ──►      mcp (TypeScript)
   │                  <server>:8222                   │  HTTP + Bearer-Token
   │                                                  ▼
   │                                          vault-api (FastAPI, :8223)
   │                                                  │  ruft bw-CLI auf
   ▼                                                  ▼
Vaultwarden Container "mykeyvault"  (intern Port 80) ◄┘
   │
   ▼
Bind-Mount $REMOTE_DATA_DIR/data
   ├── db.sqlite3        (Vault-DB)
   ├── attachments/
   ├── sends/
   ├── rsa_key.*         (JWT-Signing)
   └── config.json
```

> Beide Container hängen im Docker-Network `mykeyvault-net`. `vault-api` erreicht Vaultwarden über Caddy (`VAULT_URL=https://mykeyvault.lan`, via `extra_hosts: host-gateway`) und vertraut dessen internem Root-CA über `NODE_EXTRA_CA_CERTS`.

## Deploy

Im Repo-Verzeichnis (auf einem Host mit SSH-Zugang zum Zielserver). Zielhost und Pfade sind über Env-Variablen konfigurierbar:

```bash
DEPLOY_HOST=your-server bash setup.sh
```

Das Script:

1. legt das Compose- und Daten-Verzeichnis (`$REMOTE_COMPOSE_DIR`, `$REMOTE_DATA_DIR`) auf dem Zielhost an,
2. kopiert `docker-compose.yml` sowie die vault-api-Quelle (`main.py`, `Dockerfile`, `requirements.txt`) per scp ins Compose-Verzeichnis,
3. erzeugt — falls noch nicht vorhanden — eine `.env` (`chmod 600`) mit frisch generiertem `VAULT_API_TOKEN`, dem ai-rem-Verifier (`VAULT_VERIFY_URL`) und leeren `BW_*`-Platzhaltern; eine bestehende `.env` wird nur um eine fehlende `VAULT_VERIFY_URL` ergänzt. Den Token gibt es einmalig aus,
4. baut und startet beide Container via `docker compose up -d --build`.

**Wichtig**:

- Bei Erst-Deploy `BW_CLIENTID` / `BW_CLIENTSECRET` (aus den Vaultwarden-Account-Einstellungen) und `BW_PASSWORD` (Master-Passwort) in die `.env` auf dem Zielhost eintragen — sonst kann `vault-api` den Vault nicht entsperren.
- Den `VAULT_API_TOKEN` auf dem Claude-Host in `~/.claude.json` unter `mcpServers.mykeyvault.env.VAULT_API_TOKEN` setzen. `setup.sh` gibt ihn bewusst **nicht** auf stdout aus (Shell-History/Terminal-Logs) — auf dem Zielhost aus der `0600`-`.env` lesen: `ssh <your-server> "grep '^VAULT_API_TOKEN=' /var/local/mydocker/compose-files/mykeyvault/.env"`.
- `VAULT_API_URL` auf die **https**-Adresse hinter Caddy setzen (`https://<your-server>`), sobald Client und `vault-api` auf getrennten Hosts laufen — sonst gehen Bearer und abgerufene Secrets im Klartext übers Netz. Nur bei Client *und* vault-api auf demselben Host ist `http://<your-server>:8223` unkritisch.
- `~/.claude.json` hält den Token im Klartext: `chmod 600` (Default ist vielerorts `0664` = weltlesbar).
- `VAULTWARDEN_ADMIN_TOKEN` in der `.env` als Argon2id-PHC hinterlegen, nicht als Klartext: `docker exec -it mykeyvault /vaultwarden hash --preset owasp`. Der PHC-String enthält `$` — in der `.env` als `$$` escapen, sonst frisst die Compose-Interpolation die Zeichen.
- Re-Deploy nach Code-Änderung an `vault-api`/Compose: einfach erneut `bash setup.sh` (idempotent; vorhandene `.env` bleibt unangetastet).
- **Upstream-Version ist gepinnt** (`vaultwarden/server:1.38.0@sha256:…`): `:latest` hatte am 2026-12-08 schon auf einen neueren Build gezeigt, während auf dem Host 1.37.5 (Build 2026-11-01) lief. Upgrade = Daten sichern, Tag und Digest in `docker-compose.yml` ändern, `docker compose pull`, danach `docker ps` und `/health` ansehen. Kein `compose up` hebt damit ungefragt die Tresor-Version.
- **Ports sind gebunden** (nicht `0.0.0.0`): die drei `ports:`-Zeilen hängen an `192.168.2.15`. Wer den Direktzugriff auf 8222/8223/3458 von einer anderen Host-Adresse braucht, trägt sie dort ein. published Ports gibt es hier **nur auf IPv4** (kein ip6tables-NAT, der docker-proxy bindet IPv4) — `mykeyvault.lan` hat zwar A- und AAAA-Record, die Ports zieht aber die A-Adresse. Caddy ist von der Bindung unberührt, der proxyt die festen Container-Adressen im `mykeyvault-net`.

## Caddy-Reverse-Proxy

Beispiel-`Caddyfile` (nicht Teil dieses Repos). Das `reverse_proxy`-Ziel muss eine der gebundenen Adressen aus dem Compose sein (hier die IPv4-LAN-Adresse); die laufende Installation proxyt die festen Container-Adressen im `mykeyvault-net` an:

```
mykeyvault.lan {
    reverse_proxy <server>:8222 {
        header_up Host {host}
    }
    tls internal
}
```

- `tls internal` → Caddy generiert eigenes Root-CA. Client-Geräte müssen das Caddy-Root-Cert importieren.
- Nach Caddyfile-Änderung den Caddy-Container neu laden.

## Account-Anlage

Signups sind aus → Erstanmeldung läuft über das Admin-Panel:

1. `https://mykeyvault.lan/admin` öffnen → Admin-Token eingeben.
2. *Invite User* → eigene E-Mail eintragen.
3. Im Bitwarden-Client (Desktop/Browser-Extension/Mobile):
   - Settings → Server-URL: `https://mykeyvault.lan`
   - Registrierungslink aus dem Invite folgen, Master-Passwort vergeben.

## Client-CLI (`bw`)

```bash
bw config server https://mykeyvault.lan
bw login
export BW_SESSION=$(bw unlock --raw)
```

## vault-api (REST)

FastAPI-Wrapper um die `bw`-CLI, lauscht auf `http://<your-server>:8223`. Jeder Aufruf außer `/health` braucht einen Header `Authorization: Bearer …` — entweder der geteilte `VAULT_API_TOKEN` (Service/Admin) **oder** ein ai-rem-Gerätetoken.

**Zugang je Person (`VAULT_VERIFY_URL`):** Ist die Verifier-Route gesetzt (z. B. `http://airem:3456/api/token/verify`), fragt vault-api jeden unbekannten Bearer dort an; ai-rem kennt seine Gerätetoken als Hash und sperrt sie mit `memory_token_revoke`. Ein Person-Token gilt 60 s im Cache, eine Ablehnung 10 s — eine Sperrung wirkt also binnen einer Minute. Ohne `VAULT_VERIFY_URL` bleibt es beim alten Verhalten (nur `VAULT_API_TOKEN`). Erreichbarer Verifier ist Pflicht: ist er nicht erreichbar, wird abgelehnt, nicht durchgelassen. **Zugang heißt Inhalt:** wer reinkommt, sieht den gesamten Vault — eine Item-Auswahl pro Person gibt es bewusst nicht. Login/Unlock passieren intern via `BW_CLIENTID/SECRET` + `BW_PASSWORD`; die Session wird im Prozess gehalten.

> **`bw`-CLI ist auf `2026.6.0` gepinnt** (`vault-api/Dockerfile`). Ab `2026.7.0`
> stirbt die CLI beim Vault-Sync an **SSH-Key-Items** — also genau an dem Typ, den
> dieses Repo über `POST /ssh-keys` selbst anlegt:
> `invalid type: JsValue(Object({…"privateKey"…})), expected a string` (WASM-Abbruch).
> `bw serve` startet dann nicht und vault-api antwortet auf jeden Secret-Abruf mit
> `404 Connection refused`. Der Pin darf nur zusammen mit einem Test des
> Secret-Abrufs angehoben werden — ungepinnt zieht jeder Rebuild die neueste CLI.

| Methode & Pfad | Zweck |
|---|---|
| `GET /health` | Liveness (ohne Token) |
| `GET /whoami` | nur der Nutzername des Bearer — für den MCP-Proxy, der seine Anrufer abweisen will, ohne deren Token zu kennen |
| `GET /items` | alle Einträge (Name + Username; **kein** Secret); synct vorher den Cache, damit extern angelegte Einträge erscheinen |
| `GET /item/{name}` | Name + Username eines Eintrags |
| `GET /secret/{name}` | Passwort/Secret byte-genau; bei SSH-Keys (Typ 5) der `privateKey` |
| `POST /items` | Login-Eintrag anlegen (`name`, `username`, `password`, `url?`, `notes?`) |
| `POST /ssh-keys` | **SSH-Key-Eintrag** (Bitwarden-Typ 5) anlegen (`name`, `private_key`, `public_key`, `fingerprint`, `notes?`) |
| `GET /ssh-key/{name}` | Public-Key + Fingerprint eines SSH-Key-Eintrags (**kein** privater Key) |
| `PUT /items/{name}` | `password` / `username` / `notes` aktualisieren |
| `DELETE /items/{name}` | Eintrag löschen |

> **Namensauflösung:** `bw get` matcht Namen per Teilstring. Bei mehrdeutigem Treffer kommt „More than one result" — Item-Namen also eindeutig wählen.

**TLS:** Die Kommunikation `bw` → Vaultwarden verifiziert Zertifikate standardmäßig (`NODE_TLS_REJECT_UNAUTHORIZED=1`). Self-hosted mit interner CA: das CA-Cert via `NODE_EXTRA_CA_CERTS` einhängen — **nicht** die Prüfung abschalten. `VAULT_INSECURE_TLS=1` deaktiviert die Verifikation komplett (akzeptiert beliebige Zertifikate → MITM der gesamten Secret-Kommunikation möglich); nur für lokale Tests, nie in Produktion.

**Sync:** Schreibvorgänge (`POST/PUT/DELETE`) führen danach ein `bw sync` aus, um den lokalen Cache zu aktualisieren — ein Netz-Roundtrip pro Schreibvorgang. Zusätzlich synct `GET /items` **vor** dem Lesen, da `bw serve` aus seinem lokalen Cache liefert und außerhalb der API (z. B. im Web-Vault) angelegte Einträge sonst fehlen. Beides ist via `VAULT_SYNC_AFTER_WRITE=0` abschaltbar (Default an).

## MCP-Tools

Der `mcp`-Server (`mcp/dist/index.js`, stdio) macht die vault-api für Claude nutzbar. Leitprinzip: **Secrets erscheinen nie im Claude-Kontext** — sie laufen nur durch den MCP-/API-Prozess.

| Tool | Zweck |
|---|---|
| `vault_list_items` | Einträge auflisten (kein Secret) |
| `vault_create_item` | Login-Eintrag anlegen |
| `vault_create_ssh_key` | SSH-Key anlegen — privater Key als **Inhalt** (`private_key`) oder **lokaler Pfad** (`private_key_path`); Public-Key analog (`public_key`/`public_key_path`), Fingerprint wird sonst aus dem Public-Key abgeleitet |
| `vault_get_ssh_public_key` | Public-Key + Fingerprint eines SSH-Key-Eintrags |
| `vault_write_secret` | Secret in eine Datei (`chmod 600`) schreiben, gibt nur den Pfad zurück |
| `vault_run_with_secret` | Secret als Env-Variable in einen Shell-Befehl injizieren |
| `vault_run_with_secret_file` | Secret in eine Temp-Datei (`chmod 600`) schreiben, Befehl ausführen (`{}` / `$SECRET_FILE` = Pfad), Datei danach garantiert wieder löschen — für SSH-Keys/PEM, die einen Dateipfad verlangen |

> ⚠️ **`vault_run_with_secret` / `vault_run_with_secret_file` führen beliebige Shell-Befehle aus** (`sh -c <command>` mit injiziertem Secret). Das ist die stärkste Capability des Servers — bewusst freigegeben und nur im **stdio**-Modus (lokales Client-FS) registriert. Cleanup der Temp-Datei erfolgt garantiert im `finally` (`chmod 600`). Im http-Modus entfallen diese Tools.

**Datei vs. Env:** Für Konsumenten, die ein Secret aus einer Env-Variable lesen (Tokens, API-Keys), ist `vault_run_with_secret` vorzuziehen — nichts landet auf der Platte. Eine Datei ist nur nötig, wenn ein Tool zwingend einen Pfad will (SSH `-i`, PEM, kubeconfig); dafür ist `vault_run_with_secret_file` (mit Auto-Cleanup) der saubere Weg. `vault_write_secret` legt die Datei dauerhaft an und räumt **nicht** selbst auf.

> Nach Änderungen am MCP-Code: `cd mcp && npm run build`. Neue Tools werden erst nach Neustart des MCP-Servers (neue Claude-Session) sichtbar.

### Transport: stdio vs. HTTP

Der MCP-Server läuft in zwei Modi (per `MCP_TRANSPORT`, Default `stdio`):

- **`stdio`** (lokal): voller Funktionsumfang inkl. der lokal ausführenden Tools `vault_write_secret`, `vault_run_with_secret`, `vault_run_with_secret_file` (brauchen das Dateisystem des aufrufenden Rechners).
- **`http`** (zentraler Container, StreamableHTTP unter `/mcp`): macht die vault-Tools auf **jedem** Client verfügbar — **ohne** dass der MCP-Code lokal/per Mount vorliegen muss. Es werden nur die reinen vault-api-Tools registriert (`vault_list_items`, `vault_create_item`, `vault_create_ssh_key`, `vault_get_ssh_public_key`); die lokal ausführenden Tools entfallen, da der Server sonst sein **eigenes** Dateisystem sähe. Bearer-Auth **fail-closed**: der Bearer des Aufrufers wird an vault-api **durchgereicht** (Personen-Tokens landen also beim Verifier), `MCP_AUTH_TOKEN` bleibt als schneller Service-Token-Pfad erhalten. Ist vault-api nicht erreichbar, ist zu. `/health` ohne Token.

Env (http): `MCP_TRANSPORT=http`, `PORT` (Default `3458`), `HOST`, `VAULT_API_URL`, `VAULT_API_TOKEN`, `MCP_AUTH_TOKEN`. Hinter Caddy (`tls internal`) als eigene Domain (z. B. `https://keyvault-mcp.lan/mcp`) erreichbar; Client-Registrierung als `{"type":"http","url":…,"headers":{"Authorization":"Bearer …"}}`.

> **MCP → vault-api (`VAULT_API_URL`):** Default `http://localhost:8223` — unkritisch auf demselben Host. Laufen MCP und vault-api auf **getrennten** Hosts, ginge sonst Secret + `VAULT_API_TOKEN` im Klartext übers Netz: dann `VAULT_API_URL` auf eine `https://`-Adresse (vault-api hinter Reverse-Proxy/Caddy) setzen, nie Plain-HTTP über Netzgrenzen.

> **Claude-Clients (ai-rem-Setup):** Das ai-rem-Setup baut den MCP lokal (`git clone` + `npm run build` im `mcp/`-Ordner) und registriert ihn als **stdio**-Server (`{"type":"stdio","command":"node","args":["…/mcp/dist/index.js"],"env":{"VAULT_API_URL":…,"VAULT_API_TOKEN":…}}`). Damit sind die exec/file-Tools verfügbar und Secrets landen **nie** im LLM-Kontext, sondern nur im lokal gestarteten Subprozess. Fehlt Node/Git oder schlägt der Build fehl, fällt das Setup auf den HTTP-MCP zurück.

## Secrets

- `VAULT_API_TOKEN` und die `BW_*`-Credentials leben ausschließlich in der `.env` im Compose-Verzeichnis (`chmod 600`, nicht im Repo). Fehlt `VAULT_VERIFY_URL` in einer bestehenden `.env`, ergänzt `setup.sh` den ai-rem-Standardwert.
- **Master-Passwort bleibt in der `.env`** (bewusst entschieden, mykeyvault#23 Frage 1): `vault-api` öffnet den Tresor mit `bw login` (api-Key + Master-Passwort). Jede Alternative (manuelles `bw unlock` beim Start, eigene Secret-Datei 0400, verschlüsselt ablegen) kostet einen Handgriff pro Start und verschiebt das Secret nur. Die Grenze ist die `0600`-`.env` auf einem Host, den nur der Betreiber liest.
- **Access-Log:** jeder Lese-, Schreib- und Löschzugriff geht als `access user=… <aktion> item=…` aufs Log — **niemals** ein Secret-Wert. `VAULT_LOG_LEVEL` (Default `INFO`) regelt den Logger; ohne eigenen Handler wäre er bei WARNING stumm.
- `VAULTWARDEN_ADMIN_TOKEN` (Admin-Panel) wird separat gesetzt; bei Rotation manuell ersetzen und `docker compose up -d` neu fahren.
- Anwendungs-Secrets (API-Tokens, SSH-Keys, PINs) liegen *im* Vault, nicht in `.env`.

## Backup

> **Stand 2026-12-08:** auf mystorage **nicht** eingerichtet, bewusst (Betreiberentscheidung, mykeyvault#23 Frage 4). Fehlende `rsa_key.pem` heißt: alle gespeicherten Secrets sind auch mit Master-Passwort nicht mehr zu entschlüsseln, der Rekonstruktionsweg ist dann "Tresor neu anlegen und Secrets neu ausstellen". Wer es einrichten will: das Rezept unten, idealerweise auf einen zweiten Rechner.

Datenbestand: `$REMOTE_DATA_DIR/data` (Bind-Mount, kein Docker-Volume).

Minimal-Backup:

```bash
ssh "$DEPLOY_HOST" 'sudo tar czf ~/mykeyvault-backup-$(date +%Y%m%d).tar.gz \
  -C /var/local/mydocker/mykeyvault data'
```

Für konsistentes SQLite vorher Container stoppen oder mit `sqlite3 .backup` arbeiten.

## Integrationen

- Persönliche Login-Credentials → mykeyvault (Bitwarden-Client).
- Tool-/Script-Secrets & SSH-Keys → vault-api (REST) bzw. mykeyvault-MCP (siehe oben).

## Versionierung & Release

**Eine** Versionsnummer fürs ganze Repo — die **Git-Tag-Version** `vX.Y.Z` ist die Single Source of Truth (Release = Git-Release). Beide versionierten Stellen tragen dieselbe Nummer:

| Stelle | Rolle |
|---|---|
| **Git-Tag** `vX.Y.Z` | *die* Release-Version; löst `docker-publish.yml` aus (Image `magic3arkus/mykeyvault`) |
| `VERSION` in `vault-api/main.py` | Code-seitiger Anker des released Images; auch unter `/health` sichtbar |
| `version` in `mcp/package.json` (+ lock) | npm-Version der MCP-Komponente, **auf dieselbe Nummer geführt**; der MCP-Server meldet sie zur Laufzeit im `initialize`-Handshake (kein zweiter Hardcode im Code) |

**Release-Ablauf:** `VERSION` in `vault-api/main.py` **und** `mcp/package.json` auf `X.Y.Z` bumpen → committen → annotierten Tag `vX.Y.Z` pushen. Die CI erzwingt `vault-api`-`VERSION == mcp/package.json == Tag` und bricht bei Mismatch ab — kein versehentlicher No-op- oder Drift-Release.

Nach jedem Release löscht die CI alte Docker-Hub-Tags; behalten werden `latest`, die aktuelle Version, deren Vorgänger-Patch und der neueste Patch der letzten drei Minor-Serien. Manuell, ohne Build: `gh workflow run docker-publish.yml --ref main`.

## Verwandte Projekte

- [ai-rem](https://github.com/markus7h/ai-rem) — Langzeit-Gedächtnis als Knowledge-Graph-MCP. Hält Kontext/Preferences, **aber keine Secrets** — die liegen hier in mykeyvault.
- [tools-mcp](https://github.com/markus7h/tools-mcp) — Tool-/Script-Registry als MCP. Script-Secrets werden über die mykeyvault-vault-api bezogen, statt sie in Scripts oder Configs abzulegen.

## Troubleshooting

| Symptom | Check |
|---|---|
| `ERR_CERT_AUTHORITY_INVALID` im Browser | Caddy-Root-Cert importieren |
| Container restartet permanent | `docker logs mykeyvault` — meist fehlende/leere `.env` |
| `mykeyvault.lan` löst nicht auf | LAN-DNS / Router prüfen, ggf. `/etc/hosts`-Eintrag |
| Bitwarden-Client „Login attempt failed" | Server-URL exakt `https://mykeyvault.lan` (kein Trailing-Slash, kein `/api`) |

## Lizenz & Upstream

Der **eigene Code** dieses Repos (`vault-api`, `mcp`, `setup.sh`, Compose) steht unter der **MIT-Lizenz** (siehe [`LICENSE`](LICENSE)).

mykeyvault **orchestriert** zwei separate Upstream-Komponenten, ohne deren Quellcode zu verändern, einzubinden oder mitzuliefern — sie werden zur Laufzeit/Build-Zeit vom Nutzer selbst bezogen:

| Komponente | Rolle | Lizenz | Einbindung |
|---|---|---|---|
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden) | Vault-Server | AGPL-3.0 | unverändertes Docker-Image (`vaultwarden/server`, Version und Digest gepinnt), eigener Container, Kommunikation über HTTP |
| [Bitwarden CLI](https://github.com/bitwarden/clients) (`@bitwarden/cli`) | Vault-Client | GPL-3.0 | per `npm install` ins vault-api-Image, Aufruf als Subprozess (`bw …`) |

Da beide als **eigenständige Programme** (eigener Prozess/Container, Aufruf über Netzwerk bzw. fork/exec) genutzt und nicht modifiziert oder als Quellcode weiterverteilt werden, propagiert deren Copyleft (AGPL/GPL) nicht auf den MIT-lizenzierten Code dieses Repos. Wer ein **kombiniertes** Image baut und weiterverteilt, übernimmt für die enthaltenen AGPL/GPL-Komponenten die jeweiligen Pflichten (Quelltext-Angebot; AGPL §13 für *modifizierte* Vaultwarden-Instanzen).

## Referenzen

- Vaultwarden Wiki: https://github.com/dani-garcia/vaultwarden/wiki
- Bitwarden Clients: https://bitwarden.com/download/
