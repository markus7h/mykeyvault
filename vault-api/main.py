import os
import time
import hmac
import hashlib
import logging
import threading
import subprocess
import json
import urllib.request
import urllib.error
import urllib.parse
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Security, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

# Release-Versionsanker des vault-api-Images. MUSS dem Git-Tag entsprechen
# (Tag vX.Y.Z → VERSION "X.Y.Z") — die docker-publish-CI bricht bei Mismatch hart ab.
# Das ist die Single Source of Truth des Releases; ein Tag ohne VERSION-Bump ist ein
# Fehler (kein No-op-Release). Unabhängig davon hat die MCP-Komponente unter mcp/ ihre
# eigene, separate npm-Version.
VERSION = "1.6.1"

VAULT_URL = os.environ.get("VAULT_URL", "http://mykeyvault:80")
VAULT_API_TOKEN = os.environ.get("VAULT_API_TOKEN", "")

# Zugang je Person: ai-rem kennt seine Geraetetokens (Hash auf dem Server, sperrbar per
# memory_token_revoke). Statt einen zweiten geteilten Token zu pflegen, fragt vault-api
# dort nach. Leer laesst das Verhalten beim alten: nur VAULT_API_TOKEN.
VAULT_VERIFY_URL = os.environ.get("VAULT_VERIFY_URL", "")
# Ein Treffer gilt 60 s — laenger als die meisten Sessions zwischen zwei Aufrufen,
# kuerzer als ein Sperr-Wunsch warten muss. Abgelehnte Tokens 10 s, damit ein frisch
# gekoppeltes Geraet nicht minutenlang 401 laeuft.
VERIFY_OK_TTL_S = 60
VERIFY_DENY_TTL_S = 10

log = logging.getLogger("vault-api")
# Der Root-Logger steht auf WARNING — ohne eigenen Level und Handler bliebe der
# Access-Log komplett stumm. Eigener Handler auf stderr, keine Propagation:
# `docker logs` sammelt ihn, doppelte Ausgaben bei fremden Root-Handlern nicht.
log.setLevel(os.environ.get("VAULT_LOG_LEVEL", "INFO"))
if not log.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s vault-api: %(message)s"))
    log.addHandler(_handler)
    log.propagate = False
BW_CLIENTID = os.environ.get("BW_CLIENTID", "")
BW_CLIENTSECRET = os.environ.get("BW_CLIENTSECRET", "")
BW_PASSWORD = os.environ.get("BW_PASSWORD", "")

# `bw serve` laeuft dauerhaft entsperrt im Container und bindet localhost:8087.
# Alle Vault-Operationen gehen ueber dessen lokale REST-API statt pro Request
# einen `bw`-CLI-Subprozess zu spawnen (Cold-Start ~1,3-2,3s je Aufruf).
SERVE_BASE = "http://localhost:8087"
_serve_proc: subprocess.Popen | None = None

_session: str | None = None
_configured: bool = False
_unlock_lock = threading.Lock()

security = HTTPBearer()


_verify_cache: dict[str, tuple[str, float]] = {}
_verify_lock = threading.Lock()


def _verify_via_ai_rem(token: str) -> str:
    """Person-Token durch ai-rem pruefen lassen; '' wenn dort unbekannt.

    Der Token geht nur im Header der Verifier-Route und der Cache schluesselt ihn
    gehasht — ein Dump der Prozessdaten zeigt keinen verwertbaren Token."""
    key = hashlib.sha256(token.encode()).hexdigest()
    now = time.time()
    with _verify_lock:
        hit = _verify_cache.get(key)
        if hit and hit[1] > now:
            return hit[0]
    user = ""
    try:
        req = urllib.request.Request(
            VAULT_VERIFY_URL, headers={"Authorization": f"Bearer {token}"}, method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            user = json.loads(resp.read()).get("user", "") or ""
    except urllib.error.HTTPError as e:
        if e.code != 401:
            log.warning("verifier antwortete %s", e.code)
    except Exception as e:
        # Verifier nicht erreichbar: ablehnen, nicht durchlassen.
        log.warning("verifier nicht erreichbar (%s)", type(e).__name__)
    with _verify_lock:
        _verify_cache[key] = (user, now + (VERIFY_OK_TTL_S if user else VERIFY_DENY_TTL_S))
    return user


def verify_token(creds: HTTPAuthorizationCredentials = Security(security)) -> str:
    """Wer ruft auf — fuer das Access-Log. '' gibt es nie, abgelehnte enden mit 401."""
    token = creds.credentials
    if VAULT_API_TOKEN and hmac.compare_digest(token, VAULT_API_TOKEN):
        return "service"
    if VAULT_VERIFY_URL and token:
        user = _verify_via_ai_rem(token)
        if user:
            return user
    raise HTTPException(status_code=401, detail="Unauthorized")


def _access(user: str, action: str, item: str = "") -> None:
    """Access-Log: wer hat wann was getan — bewusst ohne jeden Geheimnis-Wert."""
    log.info("access user=%s %s%s", user, action, f" item={item}" if item else "")


def _tls_reject() -> str:
    # bw liest NODE_TLS_REJECT_UNAUTHORIZED: "0" akzeptiert beliebige Zertifikate
    # (MITM-Risiko). Default "1" (verify an). Self-hosted Vaultwarden mit interner
    # CA: Cert via NODE_EXTRA_CA_CERTS einhaengen statt abschalten. Nur explizit
    # ueber VAULT_INSECURE_TLS=1 deaktivieren.
    return "0" if os.environ.get("VAULT_INSECURE_TLS") == "1" else "1"


def _run(args: list[str], input_text: str | None = None) -> tuple[str, str, int]:
    env = {**os.environ, "NODE_TLS_REJECT_UNAUTHORIZED": _tls_reject()}
    result = subprocess.run(
        ["bw"] + args,
        capture_output=True,
        text=True,
        input=input_text,
        env=env,
        timeout=15,
    )
    return result.stdout, result.stderr, result.returncode


def _ensure_ready() -> str:
    """Einmaliger CLI-Login/Config/Unlock beim Startup. `bw serve` hat keinen
    Login-Endpoint, daher muss der Account vorab per CLI eingerichtet und einmal
    entsperrt werden; der Session-Token startet dann den serve-Daemon entsperrt."""
    global _session, _configured

    if _session:
        return _session

    stdout, _, _ = _run(["status"])
    try:
        status_obj = json.loads(stdout)
    except Exception:
        status_obj = {}
    status = status_obj.get("status", "unauthenticated")

    if not _configured:
        # `bw config server` ist nur erlaubt UND nur noetig, solange kein Account
        # eingerichtet ist — bw lehnt es mit "Logout required before server config
        # update" ab, sobald ein User eingeloggt ist. Nach Container-Neustart wird
        # _configured zurueckgesetzt, der persistente bw-Stand bleibt aber ggf.
        # eingeloggt → daher auf den Live-Status pruefen, nicht nur auf das Flag.
        if status == "unauthenticated" and status_obj.get("serverUrl") != VAULT_URL:
            _, stderr, rc = _run(["config", "server", VAULT_URL])
            if rc != 0:
                raise RuntimeError(f"bw config: {stderr.strip()}")
        _configured = True

    if status == "unauthenticated":
        if not BW_CLIENTID or not BW_CLIENTSECRET:
            raise RuntimeError("BW_CLIENTID / BW_CLIENTSECRET not set")
        _, stderr, rc = _run(["login", "--apikey"])
        if rc != 0:
            raise RuntimeError(f"bw login: {stderr.strip()}")

    if not BW_PASSWORD:
        raise RuntimeError("BW_PASSWORD not set")

    stdout, stderr, rc = _run(["unlock", "--raw"], BW_PASSWORD + "\n")
    token = stdout.strip()
    if rc != 0 or not token:
        raise RuntimeError(f"bw unlock: {stderr.strip() or 'empty session'}")

    _session = token
    return _session


def _request(method: str, path: str, json_body: dict | None = None) -> tuple[int, dict]:
    """Roh-HTTP-Call gegen den serve-Daemon. Gibt (status_code, parsed_json) zurueck,
    auch bei non-2xx (urllib.HTTPError wird abgefangen)."""
    data = json.dumps(json_body).encode() if json_body is not None else None
    req = urllib.request.Request(SERVE_BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode()
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            parsed = json.loads(body) if body else {}
        except Exception:
            parsed = {"message": body}
        return e.code, parsed


def _unlock() -> None:
    if not BW_PASSWORD:
        raise RuntimeError("BW_PASSWORD not set")
    _, payload = _request("POST", "/unlock", {"password": BW_PASSWORD})
    if not payload.get("success", False):
        raise RuntimeError(f"serve unlock: {payload.get('message')}")


def _api(method: str, path: str, json_body: dict | None = None):
    """serve-API-Call. Parst {success, data}, gibt data zurueck, wirft bei Fehler.
    Bei gesperrtem Vault (seltenes Auto-Lock) einmal entsperren und neu versuchen."""
    status, payload = _request(method, path, json_body)
    if status < 200 or status >= 300 or not payload.get("success", False):
        if "locked" in (payload.get("message") or "").lower():
            # Lock: parallele Requests sollen nicht gleichzeitig re-unlocken.
            with _unlock_lock:
                _unlock()
                status, payload = _request(method, path, json_body)
    if status < 200 or status >= 300 or not payload.get("success", False):
        raise RuntimeError(payload.get("message") or f"serve {method} {path}: HTTP {status}")
    return payload.get("data")


def _start_serve() -> None:
    """Startet den entsperrten serve-Daemon und wartet auf Bereitschaft."""
    global _serve_proc
    session = _ensure_ready()
    env = {**os.environ, "NODE_TLS_REJECT_UNAUTHORIZED": _tls_reject(), "BW_SESSION": session}
    _serve_proc = subprocess.Popen(
        ["bw", "serve", "--hostname", "localhost", "--port", "8087"],
        env=env,
    )
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            _, payload = _request("GET", "/status")
            if payload.get("success"):
                st = payload.get("data", {}).get("template", {}).get("status")
                if st == "unlocked":
                    return
                if st == "locked":
                    _unlock()
                    return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("bw serve did not become ready within 30s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    _start_serve()
    yield
    global _session, _configured, _serve_proc
    if _serve_proc is not None:
        _serve_proc.terminate()
        _serve_proc = None
    # reset session on shutdown so next startup re-authenticates
    _session = None
    _configured = False


app = FastAPI(title="vault-api", lifespan=lifespan)


def _maybe_sync() -> None:
    # bw serve schreibt direkt zum Server; das Sync danach frischt nur den lokalen
    # Cache. Pro Schreibvorgang ein Netz-Roundtrip — bei Bulk-Anlage abschaltbar
    # via VAULT_SYNC_AFTER_WRITE=0. Default an.
    if os.environ.get("VAULT_SYNC_AFTER_WRITE", "1") != "0":
        _api("POST", "/sync")


def _get_object(item_name: str) -> dict:
    return _api("GET", f"/object/item/{urllib.parse.quote(item_name)}")


@app.get("/health")
def health():
    return {"status": "ok", "version": VERSION}


@app.get("/whoami")
def whoami(user: str = Depends(verify_token)):
    """Nur die Identitaet — damit der MCP-Proxy einen Anrufer abweisen kann, ohne
    dessen Token selbst zu kennen. Kein Access-Log: der MCP prueft jeden Request."""
    return {"user": user}


@app.get("/items")
def list_items(user: str = Depends(verify_token)):
    _access(user, "list")
    try:
        # `bw serve` liest aus seinem lokalen Cache; ausserhalb der API (z.B. im
        # Web-Vault) angelegte Eintraege fehlen sonst, bis irgendein Write synct.
        # Vor dem Listen einmal auffrischen — gated ueber denselben Schalter
        # (VAULT_SYNC_AFTER_WRITE=0 schaltet auch das ab).
        _maybe_sync()
        data = _api("GET", "/list/object/items")
        return [
            {"name": i["name"], "username": i.get("login", {}).get("username")}
            for i in data.get("data", [])
        ]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/secret/{item_name}")
def get_secret(item_name: str, user: str = Depends(verify_token)):
    _access(user, "read", item_name)
    try:
        # SSH-Keys (type 5) haben kein password-Feld; der private Key liegt in
        # sshKey.privateKey. Fuer alle anderen Typen aus login.password.
        item = _get_object(item_name)
        if item.get("type") == 5:
            password = item.get("sshKey", {}).get("privateKey", "")
        else:
            password = item.get("login", {}).get("password", "")
        return {"password": password}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/ssh-key/{item_name}")
def get_ssh_key(item_name: str, user: str = Depends(verify_token)):
    _access(user, "read-key", item_name)
    try:
        item = _get_object(item_name)
        sk = item.get("sshKey", {})
        return {
            "name": item["name"],
            "public_key": sk.get("publicKey"),
            "fingerprint": sk.get("keyFingerprint"),
        }
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/item/{item_name}")
def get_item(item_name: str, user: str = Depends(verify_token)):
    _access(user, "meta", item_name)
    try:
        item = _get_object(item_name)
        return {
            "name": item["name"],
            "username": item.get("login", {}).get("username"),
        }
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


class CreateItem(BaseModel):
    name: str
    username: str
    password: str
    notes: str | None = None
    url: str | None = None


@app.post("/items", status_code=201)
def create_item(body: CreateItem, user: str = Depends(verify_token)):
    _access(user, "create", body.name)
    try:
        payload = {
            "type": 1,
            "name": body.name,
            "login": {
                "username": body.username,
                "password": body.password,
                "uris": [{"match": None, "uri": body.url}] if body.url else [],
            },
            "notes": body.notes,
            "favorite": False,
        }
        _api("POST", "/object/item", payload)
        _maybe_sync()
        return {"success": True, "name": body.name}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


class CreateSshKey(BaseModel):
    name: str
    private_key: str
    public_key: str
    fingerprint: str
    notes: str | None = None


@app.post("/ssh-keys", status_code=201)
def create_ssh_key(body: CreateSshKey, user: str = Depends(verify_token)):
    _access(user, "create-key", body.name)
    try:
        payload = {
            "type": 5,
            "name": body.name,
            "sshKey": {
                "privateKey": body.private_key,
                "publicKey": body.public_key,
                "keyFingerprint": body.fingerprint,
            },
            "notes": body.notes,
            "favorite": False,
        }
        _api("POST", "/object/item", payload)
        _maybe_sync()
        return {"success": True, "name": body.name}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


class UpdateItem(BaseModel):
    password: str | None = None
    username: str | None = None
    notes: str | None = None


@app.put("/items/{item_name}")
def update_item(item_name: str, body: UpdateItem, user: str = Depends(verify_token)):
    _access(user, "update", item_name)
    try:
        item = _get_object(item_name)
        if body.password is not None:
            item.setdefault("login", {})["password"] = body.password
        if body.username is not None:
            item.setdefault("login", {})["username"] = body.username
        if body.notes is not None:
            item["notes"] = body.notes
        _api("PUT", f"/object/item/{item['id']}", item)
        _maybe_sync()
        return {"success": True, "name": item_name}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/items/{item_name}")
def delete_item(item_name: str, user: str = Depends(verify_token)):
    _access(user, "delete", item_name)
    try:
        item = _get_object(item_name)
        _api("DELETE", f"/object/item/{item['id']}")
        _maybe_sync()
        return {"success": True, "name": item_name}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
