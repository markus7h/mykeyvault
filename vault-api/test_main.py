"""Smoke-Tests fuer die im Code-Review-Backlog geaenderte Logik (#1, #2, #5).

Kein Framework — stdlib + assert. Laeuft wo fastapi installiert ist:
    python -m pytest test_main.py        # falls pytest da ist
    python test_main.py                  # direkt (nutzt assert-Bloecke unten)
Oder im Container:
    docker compose exec vault-api python /app/test_main.py

Netz/`bw serve` werden NICHT gebraucht: _api wird gestubbt, die getesteten
Funktionen sind rein env- bzw. argument-getrieben.
"""
import os
import importlib

import main


def _reload_clean_env():
    # _tls_reject/_maybe_sync lesen os.environ zur Laufzeit — Env vor jedem Fall
    # zuruecksetzen, damit Faelle sich nicht beeinflussen.
    for k in ("VAULT_INSECURE_TLS", "VAULT_SYNC_AFTER_WRITE"):
        os.environ.pop(k, None)


# ── #1 TLS: Verify default an, Opt-out nur via VAULT_INSECURE_TLS=1 ──────────
def test_tls_reject_default_verifies():
    _reload_clean_env()
    assert main._tls_reject() == "1"  # verify an


def test_tls_reject_opt_out():
    _reload_clean_env()
    os.environ["VAULT_INSECURE_TLS"] = "1"
    assert main._tls_reject() == "0"  # nur "1" schaltet ab


def test_tls_reject_other_value_stays_secure():
    _reload_clean_env()
    os.environ["VAULT_INSECURE_TLS"] = "0"  # alles ausser "1" bleibt sicher
    assert main._tls_reject() == "1"


# ── #2 Token: konstant-zeitlicher Vergleich, fail-closed ────────────────────
def _verify(token_env, presented, verify_url=""):
    """(status_code, user): status_code None heisst durchgelassen."""
    import fastapi
    from fastapi.security import HTTPAuthorizationCredentials

    orig = main.VAULT_API_TOKEN
    orig_url = main.VAULT_VERIFY_URL
    main.VAULT_API_TOKEN = token_env
    main.VAULT_VERIFY_URL = verify_url
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=presented)
    try:
        return None, main.verify_token(creds)
    except fastapi.HTTPException as e:
        return e.status_code, ""
    finally:
        main.VAULT_API_TOKEN = orig
        main.VAULT_VERIFY_URL = orig_url


def test_verify_token_correct_passes():
    assert _verify("s3cret", "s3cret") == (None, "service")


def test_verify_token_wrong_rejected():
    assert _verify("s3cret", "wrong")[0] == 401


def test_verify_token_empty_config_fail_closed():
    # Kein Token konfiguriert -> niemand kommt rein, auch nicht mit "".
    assert _verify("", "")[0] == 401


# ── Personenzugang: Verifier-Kette gegen ai-rem (#23 Frage 2) ────────────────
def _stub_verifier(payload=None, status=200, exc=None):
    """urllib.request.urlopen ersetzt; liefert (aufrufe, originals)."""
    import json
    import urllib.error

    calls = []

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps(payload or {}).encode()

    def _urlopen(req, timeout=None):
        calls.append(req)
        if exc:
            raise exc
        if status != 200:
            raise urllib.error.HTTPError(req.full_url, status, "x", None, None)
        return _Resp()

    # main.urllib ist dasselbe Modul wie urllib.request — der Stub wirkt also auf dem
    # echten Importpfad von _verify_via_ai_rem und muss zwingend zurueckgesetzt werden.
    return calls, main.urllib.request.urlopen, _urlopen


def _verify_person(presented, **stub):
    main._verify_cache.clear()
    calls, orig, stub_fn = _stub_verifier(**stub)
    main.urllib.request.urlopen = stub_fn
    try:
        code, user = _verify("", presented, verify_url="http://airem:3456/api/token/verify")
    finally:
        main.urllib.request.urlopen = orig
        main._verify_cache.clear()
    return code, user, calls


def test_person_token_von_ai_rem_akzeptiert():
    code, user, calls = _verify_person("geraetetoken", payload={"user": "anna"})
    assert code is None and user == "anna"
    assert len(calls) == 1


def test_person_token_trifft_den_verifier_nur_einmal():
    main._verify_cache.clear()
    calls, orig, stub_fn = _stub_verifier(payload={"user": "anna"})
    main.urllib.request.urlopen = stub_fn
    try:
        _verify("", "tok", verify_url="http://airem/api/token/verify")
        _verify("", "tok", verify_url="http://airem/api/token/verify")
    finally:
        main.urllib.request.urlopen = orig
        main._verify_cache.clear()
    assert len(calls) == 1, "zweiter Aufruf muss aus dem Cache kommen"


def test_unbekanntes_person_token_abgewiesen():
    code, user, _calls = _verify_person("fremd", status=401)
    assert code == 401 and user == ""


def test_verifier_erreichbarkeit_ist_pflicht():
    import urllib.error

    exc = urllib.error.URLError("connection refused")
    code, _user, _calls = _verify_person("geraetetoken", exc=exc)
    assert code == 401, "Verifier down darf nicht heissen: alle rein"


def test_service_token_laeuft_nicht_zum_verifier():
    main._verify_cache.clear()
    calls, orig, stub_fn = _stub_verifier(payload={"user": "anna"})
    main.urllib.request.urlopen = stub_fn
    try:
        assert _verify("s3cret", "s3cret", verify_url="http://airem/api/token/verify") == (None, "service")
    finally:
        main.urllib.request.urlopen = orig
    assert calls == [], "der statische Token wird lokal verglichen"


def test_verifier_ohne_url_unchanged():
    # VAULT_VERIFY_URL leer -> genau das alte Verhalten, kein HTTP.
    assert _verify("", "wasweissich")[0] == 401


# ── Access-Log: Nutzer und Item, nie ein Geheimnis-Wert ─────────────────────
def test_access_log_zeigt_nur_nutzer_aktion_item():
    import logging

    seen = []

    class _H(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())

    log = main.logging.getLogger("vault-api")
    h = _H()
    log.addHandler(h)
    try:
        main._access("anna", "read", "github-token")
        main._access("service", "list")
    finally:
        log.removeHandler(h)
    assert seen == ["access user=anna read item=github-token", "access user=service list"]


# ── #5 Sync: Default an, abschaltbar via VAULT_SYNC_AFTER_WRITE=0 ────────────
def _capture_sync():
    calls = []
    orig = main._api
    main._api = lambda *a, **k: calls.append(a)
    try:
        main._maybe_sync()
    finally:
        main._api = orig
    return calls


def test_maybe_sync_default_on():
    _reload_clean_env()
    calls = _capture_sync()
    assert calls == [("POST", "/sync")]


def test_maybe_sync_disabled():
    _reload_clean_env()
    os.environ["VAULT_SYNC_AFTER_WRITE"] = "0"
    assert _capture_sync() == []


def test_maybe_sync_other_value_stays_on():
    _reload_clean_env()
    os.environ["VAULT_SYNC_AFTER_WRITE"] = "1"
    assert _capture_sync() == [("POST", "/sync")]


# ── Endpoint-Logik: Stubs statt Netz/`bw serve` ─────────────────────────────
# main._get_object / main._api / main._maybe_sync sind die einzigen I/O-Punkte
# der Endpoints. Pro Test patchen, in finally zuruecksetzen (Muster wie oben).

def _patch(**attrs):
    """Setzt main-Attribute, gibt die Originale zum Restore zurueck."""
    orig = {k: getattr(main, k) for k in attrs}
    for k, v in attrs.items():
        setattr(main, k, v)
    return orig


def _restore(orig):
    for k, v in orig.items():
        setattr(main, k, v)


# ── get_secret: SSH-Key (type 5) liest privateKey, sonst login.password ──────
def test_get_secret_login_password():
    orig = _patch(_get_object=lambda n: {"type": 1, "login": {"password": "pw123"}})
    try:
        assert main.get_secret("x") == {"password": "pw123"}
    finally:
        _restore(orig)


def test_get_secret_ssh_key_uses_private_key():
    orig = _patch(_get_object=lambda n: {"type": 5, "sshKey": {"privateKey": "PRIV"}})
    try:
        assert main.get_secret("x") == {"password": "PRIV"}
    finally:
        _restore(orig)


# ── get_ssh_key / get_item: Feld-Mapping ────────────────────────────────────
def test_get_ssh_key_maps_fields():
    item = {"name": "k", "sshKey": {"publicKey": "PUB", "keyFingerprint": "SHA256:abc"}}
    orig = _patch(_get_object=lambda n: item)
    try:
        assert main.get_ssh_key("k") == {
            "name": "k", "public_key": "PUB", "fingerprint": "SHA256:abc",
        }
    finally:
        _restore(orig)


def test_get_item_maps_name_and_username():
    orig = _patch(_get_object=lambda n: {"name": "srv", "login": {"username": "u"}})
    try:
        assert main.get_item("srv") == {"name": "srv", "username": "u"}
    finally:
        _restore(orig)


# ── list_items: list/object/items -> [{name, username}], username optional ──
def test_list_items_maps_and_handles_missing_username():
    data = {"data": [
        {"name": "a", "login": {"username": "ua"}},
        {"name": "b"},  # kein login -> username None
    ]}
    orig = _patch(_api=lambda m, p, *a: data if (m, p) == ("GET", "/list/object/items") else None)
    try:
        assert main.list_items() == [
            {"name": "a", "username": "ua"},
            {"name": "b", "username": None},
        ]
    finally:
        _restore(orig)


# ── list_items synct vor dem Lesen (sonst Drift zum lokalen bw-serve-Cache) ──
def test_list_items_syncs_before_read():
    _reload_clean_env()
    calls = []
    orig = _patch(_api=lambda m, p, *a: calls.append((m, p)) or {"data": []})
    try:
        main.list_items()
        # Sync-POST muss VOR dem List-GET kommen.
        assert calls == [("POST", "/sync"), ("GET", "/list/object/items")]
    finally:
        _restore(orig)


def test_list_items_no_sync_when_disabled():
    _reload_clean_env()
    os.environ["VAULT_SYNC_AFTER_WRITE"] = "0"
    calls = []
    orig = _patch(_api=lambda m, p, *a: calls.append((m, p)) or {"data": []})
    try:
        main.list_items()
        assert calls == [("GET", "/list/object/items")]  # kein Sync
    finally:
        _restore(orig)


# ── create_item: Payload-Shape + Sync ───────────────────────────────────────
def _capture_api():
    """Zeichnet alle _api-Aufrufe auf; _maybe_sync ueber _api mit erfasst."""
    calls = []
    return calls, (lambda m, p, body=None: calls.append((m, p, body)))


def test_create_item_payload_with_url():
    _reload_clean_env()  # vorheriger Test setzt VAULT_SYNC_AFTER_WRITE=0
    calls, stub = _capture_api()
    orig = _patch(_api=stub)
    try:
        main.create_item(main.CreateItem(name="n", username="u", password="pw", url="https://x"))
        method, path, payload = calls[0]
        assert (method, path) == ("POST", "/object/item")
        assert payload["type"] == 1
        assert payload["login"]["username"] == "u"
        assert payload["login"]["password"] == "pw"
        assert payload["login"]["uris"] == [{"match": None, "uri": "https://x"}]
        # _maybe_sync (default an) -> zweiter _api-Call POST /sync
        assert ("POST", "/sync", None) in calls
    finally:
        _restore(orig)


def test_create_item_no_url_empty_uris():
    _reload_clean_env()
    calls, stub = _capture_api()
    orig = _patch(_api=stub)
    try:
        main.create_item(main.CreateItem(name="n", username="u", password="pw"))
        payload = calls[0][2]
        assert payload["login"]["uris"] == []
    finally:
        _restore(orig)


# ── create_ssh_key: Typ 5 + sshKey-Struktur ─────────────────────────────────
def test_create_ssh_key_payload():
    calls, stub = _capture_api()
    orig = _patch(_api=stub)
    try:
        main.create_ssh_key(main.CreateSshKey(
            name="k", private_key="PRIV", public_key="PUB", fingerprint="FP",
        ))
        method, path, payload = calls[0]
        assert (method, path) == ("POST", "/object/item")
        assert payload["type"] == 5
        assert payload["sshKey"] == {
            "privateKey": "PRIV", "publicKey": "PUB", "keyFingerprint": "FP",
        }
    finally:
        _restore(orig)


# ── update_item: nur uebergebene Felder, PUT an /object/item/{id} ────────────
def test_update_item_partial_only_changes_given_fields():
    item = {"id": "ID9", "name": "n", "login": {"username": "old", "password": "oldpw"}}
    calls, stub = _capture_api()
    orig = _patch(_get_object=lambda n: item, _api=stub)
    try:
        main.update_item("n", main.UpdateItem(password="newpw"))  # nur password
        method, path, payload = calls[0]
        assert (method, path) == ("PUT", "/object/item/ID9")
        assert payload["login"]["password"] == "newpw"
        assert payload["login"]["username"] == "old"  # unangetastet
    finally:
        _restore(orig)


# ── delete_item: DELETE an /object/item/{id} ────────────────────────────────
def test_delete_item_calls_delete_by_id():
    calls, stub = _capture_api()
    orig = _patch(_get_object=lambda n: {"id": "ID7"}, _api=stub)
    try:
        main.delete_item("n")
        assert calls[0] == ("DELETE", "/object/item/ID7", None)
    finally:
        _restore(orig)


# ── _api: Auto-Unlock-Retry bei gesperrtem Vault ────────────────────────────
def test_api_retries_once_after_unlock_when_locked():
    seq = [
        (200, {"success": False, "message": "Vault is locked."}),  # 1. Versuch
        (200, {"success": True, "data": "OK"}),                    # nach unlock
    ]
    unlocked = []
    orig = _patch(
        _request=lambda *a, **k: seq.pop(0),
        _unlock=lambda: unlocked.append(True),
    )
    try:
        assert main._api("GET", "/x") == "OK"
        assert unlocked == [True]  # genau einmal entsperrt
    finally:
        _restore(orig)


def test_api_raises_when_still_failing():
    orig = _patch(
        _request=lambda *a, **k: (500, {"success": False, "message": "boom"}),
        _unlock=lambda: None,
    )
    try:
        raised = False
        try:
            main._api("GET", "/x")
        except RuntimeError:
            raised = True
        assert raised
    finally:
        _restore(orig)


# ── HTTP-Ebene: Routing, Auth, Body-Modelle ─────────────────────────────────
# Direktaufrufe oben umgehen FastAPI. Erst die Requests pruefen die Signaturen
# (Typen, Depends) — die abgeschnittenen Typnamen aus #25 fielen so nicht auf.
from fastapi.testclient import TestClient

_client = TestClient(main.app)  # ohne `with`: lifespan (bw serve) laeuft nicht
_AUTH = {"Authorization": "Bearer svc-token"}


def test_http_requires_token():
    orig = _patch(VAULT_API_TOKEN="svc-token", VAULT_VERIFY_URL="")
    try:
        assert _client.get("/whoami").status_code in (401, 403)  # kein Header
        assert _client.get("/whoami", headers={"Authorization": "Bearer falsch"}).status_code == 401
        assert _client.get("/whoami", headers=_AUTH).json() == {"user": "service"}
    finally:
        _restore(orig)


def test_http_person_token_via_verifier():
    orig = _patch(VAULT_API_TOKEN="", VAULT_VERIFY_URL="http://ai-rem/verify",
                  _verify_via_ai_rem=lambda t: "anna" if t == "geraet" else "")
    try:
        assert _client.get("/whoami", headers={"Authorization": "Bearer geraet"}).json() == {"user": "anna"}
        assert _client.get("/whoami", headers={"Authorization": "Bearer fremd"}).status_code == 401
    finally:
        _restore(orig)


def test_http_routes_with_auth():
    os.environ["VAULT_SYNC_AFTER_WRITE"] = "0"
    calls, stub = _capture_api()
    item = {"id": "i1", "type": 1, "name": "n", "login": {"username": "u", "password": "pw"}}
    orig = _patch(VAULT_API_TOKEN="svc-token", _api=stub, _get_object=lambda n: item)
    try:
        assert _client.get("/secret/n", headers=_AUTH).json() == {"password": "pw"}
        assert _client.get("/item/n", headers=_AUTH).status_code == 200
        r = _client.post("/items", headers=_AUTH, json={"name": "n", "username": "u", "password": "pw"})
        assert r.status_code == 201, r.text
        assert calls[-1][:2] == ("POST", "/object/item")
        r = _client.put("/items/n", headers=_AUTH, json={"password": "neu"})
        assert r.status_code == 200, r.text
        # Body-Modell wird validiert: Pflichtfeld fehlt -> 422, nicht 500
        assert _client.post("/items", headers=_AUTH, json={"name": "n"}).status_code == 422
        assert _client.post("/ssh-keys", headers=_AUTH, json={"name": "k"}).status_code == 422
        assert _client.delete("/items/n", headers=_AUTH).status_code in (200, 204)
    finally:
        _restore(orig)
        _reload_clean_env()


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"\n{len(fns)} passed")
