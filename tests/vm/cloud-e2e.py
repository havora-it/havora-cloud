#!/usr/bin/python3
"""E2E-Prüfungen für havora-cloud auf dem Testserver (als root).

Spricht Authelia, OpenCloud und Collabora über havora-proxy (HTTPS) an wie
ein Browser: CLOUD_ADDR ist die Adresse, mit der verbunden wird
(192.0.2.1 aus dem Namespace "extern", 127.0.0.1 vom Server selbst), Name
und SNI bleiben sso./cloud./office.<domain>. TOTP-Secrets und
AD-Passwörter liegen in /root/identity-e2e.json (identity-e2e.py aus
freehold-identity), Tokens nur im Speicher.

Aufruf: cloud-e2e.py <schritt> [optionen], Schritte siehe main().
Ausgaben ohne Passwörter und Tokens.
"""
import base64
import datetime
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
import zipfile
from pathlib import Path

ROOT_PEM = "/root/e2e-acme-root.pem"
ADDR = os.environ.get("CLOUD_ADDR", "192.0.2.1")
STATE = Path("/root/cloud-e2e.json")
ROLES = {"71881883-1768-46bd-a24d-a356a2afdf7f": "admin", "2aadd357-682c-406b-8874-293091995fdd": "spaceadmin",
         "d7beeea8-8ff4-406b-8fb6-ab2dd81e6b11": "user", "38071a68-456a-4553-846a-fa67bf5596cc": "user-light"}
MARK = "Havora E2E bearbeitet"
# Testdatei der Virenscanner (eicar.org), zusammengesetzt, damit diese Datei
# selbst nicht als Fund gilt
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()

spec = importlib.util.spec_from_file_location("identity_e2e", "/root/identity-e2e.py")
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)


def host(name):
    return f"{name}.{identity.domain()}"


def fail(text):
    print(f"FEHLER {text}")
    sys.exit(1)


def state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(**values):
    data = state()
    data.update(values)
    STATE.write_text(json.dumps(data))
    STATE.chmod(0o600)


def context():
    return ssl.create_default_context(cafile=ROOT_PEM)


class Connection(http.client.HTTPSConnection):
    def connect(self):
        sock = socket.create_connection((ADDR, 443), timeout=self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class Browser:
    def __init__(self, token=None):
        self.cookies = {}
        self.token = token

    def request(self, method, url, body=None, headers=None):
        u = urllib.parse.urlsplit(url)
        conn = Connection(u.hostname, 443, timeout=120, context=context())
        h = {"Accept": "application/json", "User-Agent": "havora-e2e"}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if body is not None and not isinstance(body, (bytes, str)):
            body = json.dumps(body)
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn.request(method, u.path + (("?" + u.query) if u.query else ""), body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        for name, value in r.getheaders():
            if name.lower() == "set-cookie":
                key, _, rest = value.partition("=")
                self.cookies[key] = rest.split(";", 1)[0]
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data

    def json(self, method, url, body=None, expect=200, headers=None):
        status, _, data = self.request(method, url, body, headers)
        if status != expect:
            fail(f"{method} {url.split('?')[0]}: HTTP {status} {data[:300]!r}")
        return json.loads(data or b"{}")


# --- Anmeldung wie die Web-Oberfläche (öffentlicher Client, PKCE) -----------

def login(user):
    """Authelia (Passwort + TOTP), Code-Flow des Clients opencloud-web, Token. Gibt Browser mit Token zurück."""
    sso, cloud = f"https://{host('sso')}", f"https://{host('cloud')}"
    b = Browser()
    a = b.json("POST", f"{sso}/api/firstfactor", {"username": user, "password": identity.state()["users"][user],
                                                   "keepMeLoggedIn": False})
    if a.get("status") != "OK":
        fail(f"Authelia, erster Faktor: {a}")
    a = b.json("POST", f"{sso}/api/secondfactor/totp",
               {"token": identity.fresh_totp(identity.state()[f"totp_{user}"])})
    if a.get("status") != "OK":
        fail(f"Authelia, TOTP: {a}")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    redirect = f"{cloud}/oidc-callback.html"
    st = secrets.token_urlsafe(12)
    q = urllib.parse.urlencode({"client_id": "opencloud-web", "redirect_uri": redirect, "response_type": "code",
                                "scope": "openid profile email groups offline_access", "state": st,
                                "nonce": secrets.token_urlsafe(12), "code_challenge": challenge,
                                "code_challenge_method": "S256"})
    location = f"{sso}/api/oidc/authorization?{q}"
    consent = False
    for _ in range(6):
        if location.startswith(redirect):
            break
        u = urllib.parse.urlsplit(location)
        if "/consent" in u.path:
            flow = urllib.parse.parse_qs(u.query)["flow_id"][0]
            b.json("GET", f"{sso}/api/oidc/consent?flow_id={flow}")
            location = b.json("POST", f"{sso}/api/oidc/consent",
                              {"flow_id": flow, "client_id": "opencloud-web", "consent": True,
                               "pre_configure": True})["data"]["redirect_uri"]
            consent = True
            continue
        status, headers, data = b.request("GET", location)
        if status not in (302, 303):
            fail(f"Authelia {u.path}: HTTP {status} {data[:200]!r}")
        location = headers["location"]
        if location.startswith("/"):
            location = sso + location
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
    if params.get("state") != [st] or "code" not in params:
        fail(f"keine Rückleitung mit code an {redirect}: {location[:200]}")
    form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": params["code"][0],
                                   "redirect_uri": redirect, "client_id": "opencloud-web",
                                   "code_verifier": verifier})
    # Wie der Browser: Origin der Dateiablage (CORS), ohne Secret
    tokens = b.json("POST", f"{sso}/api/oidc/token", form,
                    headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": cloud})
    if "access_token" not in tokens or "refresh_token" not in tokens:
        fail(f"Token-Antwort: {sorted(tokens)}")
    return Browser(tokens["access_token"]), consent


def me(b):
    return b.json("GET", f"https://{host('cloud')}/graph/v1.0/me?%24expand=memberOf,appRoleAssignments")


def step_login(user, role):
    """Anmeldung per SSO, Konto aus den Claims, Rolle aus der AD-Gruppe."""
    status, _, _ = Browser().request("GET", f"https://{host('cloud')}/graph/v1.0/me")
    if status != 401:
        fail(f"/graph/v1.0/me ohne Anmeldung: HTTP {status}, erwartet 401")
    b, consent = login(user)
    info = me(b)
    if info.get("onPremisesSamAccountName") != user or info.get("mail") != f"{user}@{identity.domain()}":
        fail(f"Konto: {info.get('onPremisesSamAccountName')} {info.get('mail')}")
    roles = [ROLES.get(a.get("appRoleId"), a.get("appRoleId")) for a in info.get("appRoleAssignments", [])]
    if roles != [role]:
        fail(f"{user}: Rollen {roles}, erwartet [{role}]")
    groups = sorted(g.get("displayName") for g in info.get("memberOf", []))
    print(f"OK {user}: SSO über Authelia (Passwort + TOTP, PKCE ohne Secret)"
          f"{', Zustimmung erteilt' if consent else ''}, Konto angelegt, Rolle {role}, Gruppen {groups}")


def step_rights():
    """Admin darf Projekt-Spaces anlegen und Nutzer auflisten, ein normaler Nutzer nicht."""
    cloud = f"https://{host('cloud')}"
    anna, _ = login("e2e-anna")
    bert, _ = login("e2e-bert")
    status, _, data = bert.request("POST", f"{cloud}/graph/v1.0/drives", {"name": "E2E verboten"})
    if status != 403:
        fail(f"e2e-bert legt Space an: HTTP {status} {data[:200]!r}")
    status, _, data = bert.request("GET", f"{cloud}/graph/v1.0/users")
    if status == 200 and len(json.loads(data).get("value", [])) > 1:
        fail("e2e-bert listet alle Nutzer")
    print(f"OK e2e-bert (user): Space anlegen 403, Nutzerliste HTTP {status}")
    name = "E2E Projekt " + secrets.token_hex(3)
    drive = anna.json("POST", f"{cloud}/graph/v1.0/drives", {"name": name}, expect=201)
    users = sorted(u.get("onPremisesSamAccountName") for u in anna.json("GET", f"{cloud}/graph/v1.0/users")["value"])
    # Nur Konten aus dem AD, die sich angemeldet haben; kein lokales Admin-Konto
    if users != ["e2e-anna", "e2e-bert"]:
        fail(f"Konten in OpenCloud: {users}, erwartet nur e2e-anna und e2e-bert")
    print(f"OK e2e-anna (admin): Space „{drive['name']}“ angelegt; Konten nur aus dem AD: {users}, kein lokaler Admin")


# --- Dateien über WebDAV ------------------------------------------------------

def webdav(b, method, name, body=None, headers=None):
    return b.request(method, f"https://{host('cloud')}/remote.php/webdav/{urllib.parse.quote(name)}", body,
                     headers)


def wait_ready(b, name, seconds=180):
    """GET, bis der Upload die Nachbearbeitung (Virenscan) hinter sich hat: 425 heißt noch in Bearbeitung."""
    deadline = time.time() + seconds
    while True:
        status, headers, data = webdav(b, "GET", name)
        if status != 425 or time.time() > deadline:
            return status, data
        time.sleep(1)


def docx(text):
    """Kleinstes gültiges Word-Dokument (OOXML) mit einem Absatz."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml",
                   '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                   f'<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>')
    return out.getvalue()


def docx_text(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return re.sub(r"<[^>]+>", "", z.read("word/document.xml").decode())


def step_files(user="e2e-bert"):
    """Hoch- und Herunterladen per WebDAV (Bearer-Token), große Datei, Datei auf dem Dataset."""
    b, _ = login(user)
    small = ("Hallo aus Havora " + secrets.token_hex(8)).encode()
    status, _, data = webdav(b, "PUT", "e2e.txt", small)
    if status not in (201, 204):
        fail(f"PUT e2e.txt: HTTP {status} {data[:200]!r}")
    status, data = wait_ready(b, "e2e.txt")
    if status != 200 or data != small:
        fail(f"GET e2e.txt: HTTP {status}, Inhalt {'gleich' if data == small else 'anders'}")
    big = os.urandom(24 * 1024 * 1024)
    t = time.time()
    status, _, _ = webdav(b, "PUT", "e2e-gross.bin", big)
    up = time.time() - t
    if status not in (201, 204):
        fail(f"PUT e2e-gross.bin: HTTP {status}")
    t = time.time()
    status, data = wait_ready(b, "e2e-gross.bin")
    down = time.time() - t
    if status != 200 or hashlib.sha256(data).digest() != hashlib.sha256(big).digest():
        fail(f"GET e2e-gross.bin: HTTP {status}, Prüfsumme {'gleich' if data == big else 'anders'}")
    status, _, _ = webdav(b, "PUT", "e2e.docx", docx("Havora E2E Ausgangstext"))
    if status not in (201, 204):
        fail(f"PUT e2e.docx: HTTP {status}")
    found = [p for p in Path("/srv/hv/cloud/data").rglob("e2e-gross.bin")]
    if not found or found[0].stat().st_size != len(big):
        fail("e2e-gross.bin nicht als Datei unter /srv/hv/cloud/data (posix-Treiber)")
    print(f"OK {user}: WebDAV hoch/runter (24 MiB in {up:.1f} s / {down:.1f} s inkl. Nachbearbeitung, Prüfsumme gleich), "
          f"Datei liegt unter {found[0].parent}")
    status, _, _ = Browser().request("GET", f"https://{host('cloud')}/remote.php/webdav/e2e.txt")
    if status != 401:
        fail(f"WebDAV ohne Anmeldung: HTTP {status}")
    status, _, _ = Browser().request("GET", f"https://{host('cloud')}/remote.php/webdav/e2e.txt",
                                     headers={"Authorization": "Basic " + base64.b64encode(
                                         f"{user}:{identity.state()['users'][user]}".encode()).decode()})
    if status != 401:
        fail(f"WebDAV mit AD-Passwort (Basic): HTTP {status}, erwartet 401")
    print("OK WebDAV ohne Anmeldung und mit AD-Passwort (Basic Auth) abgewiesen")


# --- Virenscan (havora-antivirus) -------------------------------------------

def in_space(name):
    """Dateien dieses Namens in den Spaces (ohne den Upload-Bereich von OpenCloud)."""
    return [p for p in Path("/srv/hv/cloud/data").rglob(name) if "uploads" not in p.relative_to(
        "/srv/hv/cloud/data").parts[:1]]


def in_uploads(name):
    """Upload-Sitzungen von OpenCloud (Quarantäne) für diesen Dateinamen."""
    found = []
    for info in Path("/srv/hv/cloud/data/uploads").glob("*.info"):
        data = json.loads(info.read_text())
        if data.get("Storage", {}).get("NodeName") == name:
            found.append(data)
    return found


def step_virus(user="e2e-bert", mode="on"):
    """mode on: EICAR kommt nach dem Scan in Quarantäne (für den Nutzer nicht abrufbar), eine
    saubere Datei geht durch. mode delete: EICAR wird gelöscht. mode off: kein Virenscan, beide
    Dateien sind sofort wieder abrufbar."""
    b, _ = login(user)
    name = f"eicar-{secrets.token_hex(3)}.com"
    clean_name = f"sauber-{secrets.token_hex(3)}.txt"
    clean = ("Sauber " + secrets.token_hex(16)).encode() * 1000
    status, _, data = webdav(b, "PUT", name, EICAR)
    if status not in (201, 204):
        fail(f"PUT {name}: HTTP {status} {data[:200]!r}")
    status, _, _ = webdav(b, "PUT", clean_name, clean)
    if status not in (201, 204):
        fail(f"PUT {clean_name}: HTTP {status}")
    if mode == "off":
        status, _, data = webdav(b, "GET", name)
        if status != 200 or data != EICAR:
            fail(f"ohne Virenscan: GET {name} HTTP {status}, erwartet 200 sofort")
        status, _, data = webdav(b, "GET", clean_name)
        if status != 200 or data != clean:
            fail(f"ohne Virenscan: GET {clean_name} HTTP {status}")
        webdav(b, "DELETE", name)
        print(f"OK ohne Virenscan: Uploads sofort abrufbar (keine Nachbearbeitung), {name} wieder gelöscht")
        return
    first, _, _ = webdav(b, "GET", name)
    t = time.time()
    status, data = wait_ready(b, name)
    if status != 404:
        fail(f"EICAR {name} nach dem Scan: HTTP {status} {data[:100]!r}, erwartet 404 (nicht freigegeben)")
    took = time.time() - t
    status, _, _ = webdav(b, "PROPFIND", name, None, {"Depth": "0"})
    if status != 404:
        fail(f"PROPFIND {name}: HTTP {status}, erwartet 404")
    if in_space(name):
        fail(f"EICAR liegt in einem Space: {in_space(name)}")
    held = in_uploads(name)
    if mode == "delete":
        # OpenCloud 9.1 räumt die Upload-Sitzung kurz nach dem 404 auf
        deadline = time.time() + 30
        while (held or list(Path("/srv/hv/cloud").rglob(name))) and time.time() < deadline:
            time.sleep(1)
            held = in_uploads(name)
        if held or [str(p) for p in Path("/srv/hv/cloud").rglob(name)]:
            fail(f"EICAR {name} nicht gelöscht (Upload-Sitzung bzw. Datei noch da)")
        print(f"OK EICAR {name}: direkt nach dem PUT HTTP {first} (425 = in Bearbeitung), nach {took:.1f} s "
              "gelöscht (GET/PROPFIND 404, auch keine Upload-Sitzung mehr)")
    else:
        # Fund und Status schreibt OpenCloud kurz nach dem Ergebnis in die Sitzung
        deadline = time.time() + 30
        while not (held and held[0]["MetaData"].get("scanResult")) and time.time() < deadline:
            time.sleep(1)
            held = in_uploads(name)
        if len(held) != 1 or not held[0]["MetaData"].get("scanResult") or held[0]["MetaData"].get("status") != "failed":
            fail(f"EICAR {name} nicht in Quarantäne: {[h.get('MetaData') for h in held]}")
        blob = Path("/srv/hv/cloud/data/uploads") / held[0]["ID"]
        if blob.read_bytes() != EICAR:
            fail(f"Inhalt in Quarantäne ({blob}) weicht ab")
        print(f"OK EICAR {name}: direkt nach dem PUT HTTP {first} (425 = in Bearbeitung), nach {took:.1f} s "
              f"GET/PROPFIND 404, in keinem Space; in Quarantäne als Upload {held[0]['ID']} "
              f"(Fund {held[0]['MetaData']['scanResult']}, Status failed)")
    status, data = wait_ready(b, clean_name)
    if status != 200 or data != clean:
        fail(f"saubere Datei {clean_name}: HTTP {status}, Inhalt {'gleich' if data == clean else 'anders'}")
    print(f"OK saubere Datei {clean_name} ({len(clean)} Byte) nach dem Scan abrufbar, Inhalt gleich")
    if mode == "on":
        notified(b, name)
        save(last_eicar=name)


def notified(b, name, seconds=60):
    """Benachrichtigung „Virus gefunden“ für den Nutzer (Dienst userlog, Glocke in der Web-Oberfläche)."""
    deadline = time.time() + seconds
    while True:
        status, _, data = b.request("GET", f"https://{host('cloud')}/ocs/v2.php/apps/notifications/api/v1/"
                                    "notifications?format=json")
        text = data.decode(errors="replace")
        hit = [n for n in (json.loads(data).get("ocs", {}).get("data") or [] if status == 200 else [])
               if name in json.dumps(n, ensure_ascii=False)]
        if hit:
            n = hit[0]
            print(f"OK Benachrichtigung an den Nutzer: „{n.get('subject')}“ – „{n.get('message')}“")
            return n
        if time.time() > deadline:
            fail(f"keine Benachrichtigung zu {name}: HTTP {status} {text[:300]}")
        time.sleep(2)


# --- Quarantäne (havora-cloud quarantine) ------------------------------------

def cli(*args, check=True, stdin=None):
    r = subprocess.run(["havora-cloud", "quarantine", *args], capture_output=True, text=True,
                       stdin=stdin if stdin is not None else subprocess.DEVNULL, timeout=120)
    if check and r.returncode != 0:
        fail(f"havora-cloud quarantine {' '.join(args)}: rc {r.returncode} {r.stdout} {r.stderr}")
    return r


def quarantined():
    return json.loads(cli("list", "--json").stdout)


def entry_for(name):
    hits = [e for e in quarantined() if e["file"].endswith("/" + name)]
    if len(hits) != 1:
        fail(f"{name}: {len(hits)} Einträge in havora-cloud quarantine list")
    return hits[0]


def status_line():
    out = subprocess.run(["/usr/lib/check_mk_agent/local/havora"], capture_output=True, text=True,
                         timeout=120).stdout
    lines = [x for x in out.splitlines() if "Quarantäne Dateiablage" in x]
    if len(lines) != 1:
        fail(f"havora status: keine Zeile „Quarantäne Dateiablage“ ({len(lines)})")
    return lines[0]


def journal_has(text):
    out = subprocess.run(["journalctl", "-q", "-t", "havora-cloud-quarantine", "--since", "-30min"],
                         capture_output=True, text=True, timeout=60).stdout
    if text not in out:
        fail(f"Journal (havora-cloud-quarantine) ohne „{text}“: {out[-500:]}")


def upload_eicar(b, path):
    status, _, data = webdav(b, "PUT", path, EICAR)
    if status not in (201, 204):
        fail(f"PUT {path}: HTTP {status} {data[:200]!r}")
    status, data = wait_ready(b, path)
    return status, data


def wait_quarantined(name, seconds=60):
    deadline = time.time() + seconds
    while True:
        hits = [e for e in quarantined() if e["file"].endswith("/" + name)]
        if hits or time.time() > deadline:
            return entry_for(name)
        time.sleep(1)


def step_quarantine(action, user="e2e-bert"):
    """Quarantäne über havora-cloud quarantine (als root auf dem Server):
    list-delete: EICAR in Quarantäne, list und Status WARN mit Anzahl, delete verwirft endgültig.
    release: EICAR in einem Ordner und als neue Fassung einer sauberen Datei, Freigabe nur mit
      Bestätigung, danach für den Nutzer abrufbar (Ordner, Name mit Zusatz „(freigegeben)“).
    expire: Ablauf der Aufbewahrung mit simulierter Zeit (--now).
    keep: EICAR in Quarantäne lassen (vor dem Neustart).
    after-reboot: der Eintrag von keep ist noch da, Status WARN, dann verwerfen.
    clear: alles verwerfen (nach anderen Prüfungen mit EICAR)."""
    if action == "clear":
        found = quarantined()
        for e in found:
            cli("delete", e["id"], "--yes")
        if quarantined():
            fail("Quarantäne nicht leer")
        print(f"OK Quarantäne geleert ({len(found)} verworfen)")
        return
    if action == "after-reboot":
        name = state()["kept"]
        e = entry_for(name)
        line = status_line()
        if not line.startswith('1 "Havora Quarantäne Dateiablage" - 1 Datei in Quarantäne'):
            fail(f"Status nach Neustart: {line}")
        cli("delete", e["id"][:8], "--yes")
        if quarantined() or Path(e["blob"]).exists():
            fail("nach delete noch in Quarantäne")
        print(f"OK nach dem Neustart: {name} weiter in Quarantäne (Status WARN), danach verworfen")
        return
    b, _ = login(user)
    if action == "list-delete":
        before = len(quarantined())
        name = f"eicar-{secrets.token_hex(3)}.com"
        status, _ = upload_eicar(b, name)
        if status != 404:
            fail(f"GET {name}: HTTP {status}, erwartet 404")
        e = wait_quarantined(name)
        if e["user"] != user or not e["finding"] or e["file"] != f"/{name}":
            fail(f"Eintrag: {e}")
        out = cli("list").stdout
        if not all(x in out for x in (e["id"][:8], user, f"/{name}", e["finding"])):
            fail(f"list: {out}")
        line = status_line()
        n = before + 1
        want = f'1 "Havora Quarantäne Dateiablage" - {n} {"Datei" if n == 1 else "Dateien"} in Quarantäne (Nutzer: {user}'
        if not line.startswith(want):
            fail(f"Status: {line}")
        print(f"OK list: {e['id'][:8]} {user} /{name} {e['finding']} {e['time']}")
        print(f"OK Status: {line}")
        show = cli("show", e["id"][:8]).stdout
        if "Fund:" not in show or name not in show:
            fail(f"show: {show}")
        r = cli("delete", e["id"][:8], check=False)
        if r.returncode == 0 or not Path(e["blob"]).exists():
            fail("delete ohne Bestätigung (keine Konsole, ohne --yes) hat verworfen")
        cli("delete", e["id"][:8], "--yes")
        if [x for x in quarantined() if x["id"] == e["id"]] or Path(e["blob"]).exists() or in_uploads(name):
            fail("nach delete noch in Quarantäne")
        journal_has(f"verworfen (durch Admin): /{name} von {user}")
        status, _ = wait_ready(b, name)
        if status != 404:
            fail(f"nach delete: GET {name} HTTP {status}")
        line = status_line()
        if before == 0 and not line.startswith('0 "Havora Quarantäne Dateiablage" - keine Dateien in Quarantäne'):
            fail(f"Status nach delete: {line}")
        print(f"OK delete: ohne --yes und ohne Konsole abgelehnt, mit --yes verworfen (Inhalt und Sitzung weg, "
              f"Journal), Status danach: {line}")
    elif action == "release":
        folder = f"Quarantäne-Test-{secrets.token_hex(2)}"
        status, _, _ = webdav(b, "MKCOL", folder)
        if status != 201:
            fail(f"MKCOL {folder}: HTTP {status}")
        name = f"eicar-{secrets.token_hex(3)}.com"
        status, _ = upload_eicar(b, f"{folder}/{name}")
        if status != 404:
            fail(f"GET {folder}/{name}: HTTP {status}, erwartet 404")
        # Neue Fassung einer vorhandenen Datei: Die vorige bleibt abrufbar
        report = f"bericht-{secrets.token_hex(2)}.txt"
        original = b"Bericht, sauber " + secrets.token_hex(8).encode()
        webdav(b, "PUT", f"{folder}/{report}", original)
        status, data = wait_ready(b, f"{folder}/{report}")
        if status != 200 or data != original:
            fail(f"saubere Datei {report}: HTTP {status}")
        status, data = upload_eicar(b, f"{folder}/{report}")
        if status != 200 or data != original:
            fail(f"nach EICAR als neue Fassung: GET {report} HTTP {status}, "
                 f"{'vorige Fassung' if data == original else 'anderer Inhalt'}")
        e1, e2 = wait_quarantined(name), wait_quarantined(report)
        if e1["file"] != f"/{folder}/{name}" or not e2["replaced"]:
            fail(f"Einträge: {e1} {e2}")
        print(f"OK zwei EICAR in Quarantäne: /{folder}/{name} (neu) und /{folder}/{report} (neue Fassung; "
              "die vorige Fassung bleibt abrufbar)")
        r = cli("release", e1["id"][:8], check=False)
        if r.returncode == 0 or "WARNUNG" not in r.stderr or not Path(e1["blob"]).exists():
            fail(f"release ohne Bestätigung: rc {r.returncode} {r.stderr}")
        warning = r.stderr.strip().splitlines()[0]
        cli("release", e1["id"][:8], "--yes")
        cli("release", e2["id"][:8], "--yes")
        if quarantined():
            fail(f"nach release noch in Quarantäne: {quarantined()}")
        journal_has(f"freigegeben durch Admin (root): /{folder}/{name} von {user}")
        # Der posix-Treiber übernimmt die Dateien beim Auflisten des Ordners
        status, _, listing = webdav(b, "PROPFIND", folder, None, {"Depth": "1"})
        text = urllib.parse.unquote(listing.decode(errors="replace"))
        stem, ext = report.rsplit(".", 1)
        released = f"{stem} (freigegeben).{ext}"
        if status != 207 or name not in text or released not in text:
            fail(f"PROPFIND {folder}: HTTP {status}, {name} bzw. {released} fehlen")
        for path, want in ((f"{folder}/{name}", EICAR), (f"{folder}/{released}", EICAR),
                           (f"{folder}/{report}", original)):
            status, data = wait_ready(b, path, seconds=30)
            if status != 200 or data != want:
                fail(f"nach release: GET {path} HTTP {status}, Inhalt {'gleich' if data == want else 'anders'}")
        status, _, _ = webdav(b, "DELETE", folder)
        print(f"OK release: ohne Bestätigung abgelehnt („{warning}“), mit --yes freigegeben; der Nutzer "
              f"sieht /{folder}/{name} und „{released}“ (Inhalt gleich), {report} behält die saubere Fassung")
    elif action == "expire":
        name = f"eicar-{secrets.token_hex(3)}.com"
        upload_eicar(b, name)
        e = wait_quarantined(name)
        cli("expire")
        if not Path(e["blob"]).exists():
            fail("expire hat einen frischen Fund verworfen")
        days = int(re.search(r"QUARANTINE_DAYS=(\d+)", Path("/srv/hv/cloud/status.env").read_text()).group(1))
        found = datetime.datetime.fromisoformat(e["time"])
        cli("expire", "--now", (found + datetime.timedelta(days=days, seconds=-60)).isoformat())
        if not Path(e["blob"]).exists():
            fail("expire hat vor Ablauf verworfen")
        out = cli("expire", "--now", (found + datetime.timedelta(days=days, seconds=60)).isoformat()).stdout
        if Path(e["blob"]).exists() or in_uploads(name):
            fail(f"expire nach {days} Tagen: noch da ({out})")
        journal_has(f"verworfen (Aufbewahrung von {days} Tagen abgelaufen): /{name} von {user}")
        print(f"OK Aufbewahrung {days} Tage: jetzt und 1 min vor Ablauf behalten, 1 min danach verworfen "
              f"(simulierte Zeit, Journal): {out.strip()}")
    elif action == "keep":
        name = f"eicar-{secrets.token_hex(3)}.com"
        upload_eicar(b, name)
        e = wait_quarantined(name)
        save(kept=name)
        print(f"OK {name} in Quarantäne ({e['id'][:8]}) für den Neustart")
    else:
        fail(f"unbekannte Aktion {action}")


# --- Collabora (WOPI) ---------------------------------------------------------

class WebSocket:
    """Kleiner WebSocket-Client (RFC 6455) für die Sitzung mit coolwsd."""

    def __init__(self, hostname, path):
        sock = socket.create_connection((ADDR, 443), timeout=60)
        self.sock = context().wrap_socket(sock, server_hostname=hostname)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {hostname}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nOrigin: https://{host('cloud')}\r\n"
               "User-Agent: havora-e2e\r\n\r\n")
        self.sock.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(1)
            if not chunk:
                fail(f"WebSocket: Verbindung geschlossen ({head[:200]!r})")
            head += chunk
        if b" 101 " not in head.split(b"\r\n")[0]:
            fail(f"WebSocket: {head.split(b'\r\n')[0]!r}")
        self.buf = b""

    def send(self, text):
        data = text.encode()
        header = bytes([0x81])
        n = len(data)
        if n < 126:
            header += bytes([0x80 | n])
        elif n < 65536:
            header += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            header += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.sock.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        """Nächste Textnachricht (Binärdaten wie Kacheln werden übergangen)."""
        message, opcode = b"", None
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            payload = self._read(n)
            op = b0 & 0x0F
            if op == 9:
                continue
            if op == 8:
                raise EOFError
            if op != 0:
                opcode = op
            message += payload
            if b0 & 0x80:
                if opcode == 1:
                    return message.decode(errors="replace")
                message, opcode = b"", None


def wait_for(ws, predicate, seconds, what):
    deadline = time.time() + seconds
    seen = []
    while time.time() < deadline:
        msg = ws.recv()
        seen.append(msg[:120])
        if os.environ.get("CLOUD_E2E_DEBUG"):
            print("DEBUG", msg[:160])
        if msg.startswith("error:"):
            fail(f"Collabora: {msg[:300]}")
        if predicate(msg):
            return msg
    fail(f"Collabora: {what} nicht binnen {seconds} s; zuletzt {seen[-8:]}")


def step_office(user="e2e-bert"):
    """docx in Collabora öffnen (über /app/open von OpenCloud), Text einfügen, speichern, Ergebnis per WebDAV."""
    cloud = f"https://{host('cloud')}"
    b, _ = login(user)
    body = ('<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">'
            '<d:prop><oc:fileid/></d:prop></d:propfind>')
    status, _, data = webdav(b, "PROPFIND", "e2e.docx", body, {"Depth": "0", "Content-Type": "application/xml"})
    m = re.search(rb"<oc:fileid>([^<]+)</oc:fileid>", data)
    if status != 207 or not m:
        fail(f"PROPFIND e2e.docx: HTTP {status} {data[:200]!r}")
    file_id = m.group(1).decode()
    app = b.json("POST", f"{cloud}/app/open?" + urllib.parse.urlencode(
        {"file_id": file_id, "app_name": "CollaboraOnline", "lang": "de"}))
    url = app["app_url"]
    if not url.startswith(f"https://{host('office')}/browser/"):
        fail(f"app_url zeigt nicht auf Collabora: {url[:120]}")
    wopi_src = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["WOPISrc"][0]
    if not wopi_src.startswith(f"{cloud}/wopi/files/"):
        fail(f"WOPISrc: {wopi_src[:120]}")
    token = app["form_parameters"]["access_token"]
    ttl = app["form_parameters"]["access_token_ttl"]
    # Ohne Unterschrift von Collabora (Proof-Key) weist die Dateiablage
    # WOPI-Aufrufe ab, auch mit gültigem Token
    status, _, _ = Browser().request("GET", f"{wopi_src}?access_token={urllib.parse.quote(token)}")
    if status == 200:
        fail("WOPI CheckFileInfo ohne Proof-Key von Collabora angenommen")
    print(f"OK /app/open liefert Collabora ({host('office')}); WOPI ohne Proof-Key von Collabora abgewiesen "
          f"(HTTP {status})")
    doc = f"{wopi_src}?access_token={urllib.parse.quote(token)}&access_token_ttl={ttl}"
    path = (f"/cool/{urllib.parse.quote(doc, safe='')}/ws?WOPISrc={urllib.parse.quote(wopi_src, safe='')}"
            "&compat=/ws")
    ws = WebSocket(host("office"), path)
    ws.send("coolclient 0.1")
    ws.send(f"load url={urllib.parse.quote(doc, safe='')} lang=de-DE timezone=Europe/Berlin")
    wait_for(ws, lambda m: m.startswith("status:"), 120, "Dokument geladen (status:)")
    print("OK Collabora: Dokument über WOPI geladen (WebSocket, status)")
    ws.send('uno .uno:GoToEndOfDoc')
    ws.send('uno .uno:InsertText {"Text":{"type":"string","value":" ' + MARK + '"}}')
    time.sleep(2)
    ws.send("save dontTerminateEdit=0 dontSaveIfUnmodified=0")
    result = wait_for(ws, lambda m: m.startswith("unocommandresult:") and ".uno:Save" in m, 120, "Speichern")
    if os.environ.get("CLOUD_E2E_DEBUG"):
        print("DEBUG", result[:300])
    # Erst nach dem Hochladen (PutFile, noch mit Sperre) die Sitzung beenden;
    # ein früher Abbruch gäbe die Sperre vor dem Hochladen frei
    deadline = time.time() + 60
    text = ""
    while time.time() < deadline:
        status, _, data = webdav(b, "GET", "e2e.docx")
        if status == 200:
            try:
                text = docx_text(data)
            except zipfile.BadZipFile:
                text = ""
            if MARK in text:
                break
        time.sleep(2)
    ws.sock.close()
    if MARK not in text:
        fail(f"gespeichertes Dokument ohne den neuen Text: {text[:200]!r}")
    print(f"OK Collabora: Text eingefügt und gespeichert (PutFile), Dokument per WebDAV: {text.strip()[:80]!r}")


def step_office_blocked():
    """Collabora von außen: Discovery ja, Admin-Konsole, Metriken, convert-to nein."""
    office = f"https://{host('office')}"
    status, _, data = Browser().request("GET", f"{office}/hosting/discovery")
    if status != 200 or b"<wopi-discovery" not in data:
        fail(f"Discovery: HTTP {status}")
    for path in ("/browser/dist/admin/admin.html", "/cool/getMetrics", "/cool/adminws"):
        status, _, _ = Browser().request("GET", office + path)
        if status != 403:
            fail(f"{path}: HTTP {status}, erwartet 403")
    status, _, _ = Browser().request("POST", f"{office}/cool/convert-to/pdf", b"x",
                                     {"Content-Type": "application/octet-stream"})
    if status != 403:
        fail(f"convert-to: HTTP {status}, erwartet 403")
    print("OK Collabora von außen: Discovery 200; Admin-Konsole, Metriken, convert-to 403")


def step_webfinger():
    """Apps finden Authelia, Client-ID und Scopes (mit groups) per WebFinger."""
    cloud = f"https://{host('cloud')}"
    for platform, client in (("desktop", "opencloud-desktop"), ("ios", "opencloud-ios")):
        q = urllib.parse.urlencode({"resource": cloud, "rel": "http://openid.net/specs/connect/1.0/issuer",
                                    "platform": platform})
        data = Browser().json("GET", f"{cloud}/.well-known/webfinger?{q}")
        text = json.dumps(data)
        if f"https://{host('sso')}" not in text or client not in text or "groups" not in text:
            fail(f"WebFinger {platform}: {text[:300]}")
    conf = Browser().json("GET", f"{cloud}/.well-known/openid-configuration")
    if conf.get("issuer") != f"https://{host('sso')}":
        fail(f"openid-configuration: issuer {conf.get('issuer')}")
    print("OK WebFinger: Desktop/iOS mit Authelia, eigener Client-ID und Scope groups; openid-configuration von Authelia")


# --- Web-Erweiterungen (cloud.extensions) ----------------------------------

def header_csp(headers):
    return dict(d.strip().split(" ", 1) if " " in d.strip() else (d.strip(), "")
                for d in headers.get("content-security-policy", "").split(";") if d.strip())


def step_extensions():
    """config.json: draw-io, unzip, external-sites aus dem Image, kein app-store; draw-io auf draw.<domain>;
    CSP der Dateiablage erlaubt nur draw.<domain> zusätzlich; draw.<domain> mit eigener CSP, nur GET."""
    cloud, draw = f"https://{host('cloud')}", f"https://{host('draw')}"
    conf = Browser().json("GET", f"{cloud}/config.json")
    if "app-store" in conf.get("apps", []):
        fail(f"app-store in apps: {conf['apps']}")
    ext = {a["id"]: a for a in conf.get("external_apps", [])}
    if sorted(ext) != ["draw-io", "external-sites", "unzip"]:
        fail(f"Erweiterungen in config.json: {sorted(ext)}")
    if ext["draw-io"].get("config", {}).get("url") != draw:
        fail(f"draw-io url: {ext['draw-io'].get('config')}")
    sites = ext["external-sites"].get("config", {}).get("sites")
    for app in ext.values():
        status, _, _ = Browser().request("GET", cloud + app["path"])
        if status != 200:
            fail(f"{app['path']}: HTTP {status}")
    status, headers, _ = Browser().request("GET", f"{cloud}/")
    csp = header_csp(headers)
    if f"{draw}/" not in csp.get("frame-src", "") or "diagrams.net" in str(csp) or "githubusercontent" in str(csp):
        fail(f"CSP der Dateiablage: frame-src {csp.get('frame-src')}")
    print(f"OK config.json: Erweiterungen {sorted(ext)}, kein app-store, draw-io → {draw}, "
          f"App-Menü {len(sites or [])} Links; CSP frame-src {csp['frame-src']}")
    status, headers, data = Browser().request("GET", f"{draw}/?embed=1&proto=json")
    dcsp = header_csp(headers)
    if status != 200 or b"js/bootstrap.js" not in data:
        fail(f"draw.io: HTTP {status}")
    if dcsp.get("default-src") != "'none'" or dcsp.get("frame-ancestors") != cloud or "x-frame-options" in headers:
        fail(f"CSP von draw.io: {headers.get('content-security-policy')} XFO {headers.get('x-frame-options')}")
    others = [v for k, v in dcsp.items() for v in v.split() if v not in ("'self'", "'none'", "'unsafe-inline'",
                                                                        "data:", "blob:", cloud)]
    if others:
        fail(f"fremde Quellen in der CSP von draw.io: {others}")
    status, _, data = Browser().request("GET", f"{draw}/js/PreConfig.js")
    if status != 200 or b"Havora Workspace" not in data or b"EXPORT_URL = null" not in data:
        fail(f"PreConfig.js: HTTP {status}")
    for method, path, want in (("GET", "/WEB-INF/web.xml", 404), ("GET", "/../draw-io/manifest.json", 404),
                               ("POST", "/", 405), ("GET", "/js/app.min.js", 200)):
        status, _, _ = Browser().request(method, draw + path, b"x" if method == "POST" else None)
        if status != want:
            fail(f"{method} draw.io {path}: HTTP {status}, erwartet {want}")
    print(f"OK {draw}: draw.io statisch aus dem Image, CSP nur eigener Origin, frame-ancestors {cloud}, "
          "WEB-INF und '..' 404, POST 405")


def tiny_png(size=16):
    """Graues PNG size×size (RGB)."""
    import zlib

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff)
    raw = b"".join(b"\x00" + b"\x80\x80\x80" * size for _ in range(size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def step_office_thumbnails(user="e2e-bert"):
    """Keine Vorschaubilder für Office-Dokumente (OpenCloud 7.2 erzeugt keine, schon gar nicht über
    Collabora): Bild bekommt eins, docx nicht, und bei Collabora kommt in der Zeit keine Anfrage an."""
    b, _ = login(user)
    png = tiny_png()
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    time.sleep(1)
    for name, body in (("e2e-vorschau.png", png), ("e2e-vorschau.docx", docx("Vorschau?"))):
        status, _, _ = webdav(b, "PUT", name, body)
        if status not in (201, 204) or wait_ready(b, name)[0] != 200:
            fail(f"PUT {name}: HTTP {status}")
    caps = b.json("GET", f"https://{host('cloud')}/ocs/v1.php/cloud/capabilities?format=json")
    thumbs = caps.get("ocs", {}).get("data", {}).get("capabilities", {}).get("files", {}).get("thumbnail", {})
    # wie die Web-Oberfläche: Spaces-Pfad des persönlichen Bereichs
    drive = b.json("GET", f"https://{host('cloud')}/graph/v1.0/me/drive")["id"]
    results = {}
    for name in ("e2e-vorschau.png", "e2e-vorschau.docx"):
        for _ in range(20):
            status, headers, _ = b.request("GET", f"https://{host('cloud')}/remote.php/dav/spaces/"
                                           f"{urllib.parse.quote(drive)}/{name}?scalingup=0&preview=1&a=1&x=32&y=32")
            if status != 425:
                break
            time.sleep(1)
        results[name] = (status, headers.get("content-type", ""))
    if results["e2e-vorschau.png"][0] != 200:
        print(f"BEFUND kein Vorschaubild für png: {results['e2e-vorschau.png']}")
    if results["e2e-vorschau.docx"][0] == 200:
        fail(f"Vorschaubild für docx: {results['e2e-vorschau.docx']}")
    time.sleep(2)
    collabora = subprocess.run(["journalctl", "-q", "CONTAINER_NAME=havora-cloud-collabora", "--since", since,
                                "-o", "cat"], capture_output=True, text=True).stdout.splitlines()
    caddy = [line for line in subprocess.run(["journalctl", "-q", "CONTAINER_NAME=havora-proxy-caddy", "--since",
                                              since, "-o", "cat"], capture_output=True, text=True).stdout.splitlines()
             if f'"host":"{host("office")}"' in line]
    if caddy:
        fail(f"Anfragen an {host('office')} während der Vorschau: {len(caddy)}")
    print(f"OK Vorschau: png {results['e2e-vorschau.png']}, docx HTTP {results['e2e-vorschau.docx'][0]} "
          f"(kein Vorschaubild); Thumbnail-Typen laut capabilities: {thumbs.get('supportedMimeTypes', thumbs)}; "
          f"Anfragen an {host('office')}: 0, Zeilen im Journal von Collabora: {len(collabora)}")


# --- Freigaben und Suche (auch für den Umstieg 7.2 → 9.1) ----------------------

SHARE_FILE = "e2e-freigabe.txt"


def ocs_shares(b, query=""):
    data = b.json("GET", f"https://{host('cloud')}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json{query}",
                  headers={"OCS-APIRequest": "true"})
    return data["ocs"]["data"]


def public_get(token, password, name):
    auth = base64.b64encode(f"public:{password}".encode()).decode()
    return Browser().request("GET", f"https://{host('cloud')}/remote.php/dav/public-files/{token}/"
                             f"{urllib.parse.quote(name)}", headers={"Authorization": f"Basic {auth}"})


def step_share(action, user="e2e-bert", other="e2e-anna"):
    """create: Datei hochladen, an <other> freigeben (Lesen) und öffentlicher Link mit Passwort; check: Datei,
    beide Freigaben und der Link (mit Passwort, ohne abgewiesen) sind da. Werte in /root/cloud-e2e.json."""
    b, _ = login(user)
    if action == "create":
        content = ("Freigabe aus Havora " + secrets.token_hex(8)).encode()
        status, _, data = webdav(b, "PUT", SHARE_FILE, content)
        if status not in (201, 204) or wait_ready(b, SHARE_FILE)[0] != 200:
            fail(f"PUT {SHARE_FILE}: HTTP {status} {data[:200]!r}")
        form = urllib.parse.urlencode({"path": f"/{SHARE_FILE}", "shareType": 0, "shareWith": other,
                                       "permissions": 1})
        share = b.json("POST", f"https://{host('cloud')}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json",
                       form, headers={"OCS-APIRequest": "true",
                                      "Content-Type": "application/x-www-form-urlencoded"})["ocs"]["data"]
        password = "E2e-" + secrets.token_urlsafe(12) + "-9x"
        form = urllib.parse.urlencode({"path": f"/{SHARE_FILE}", "shareType": 3, "permissions": 1,
                                       "password": password})
        link = b.json("POST", f"https://{host('cloud')}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json",
                      form, headers={"OCS-APIRequest": "true",
                                     "Content-Type": "application/x-www-form-urlencoded"})["ocs"]["data"]
        save(share_content=content.decode(), share_id=share["id"], link_token=link["token"], link_password=password)
        print(f"OK {user}: {SHARE_FILE} an {other} freigegeben (Lesen), öffentlicher Link mit Passwort")
    data = state()
    status, body = wait_ready(b, SHARE_FILE)
    if status != 200 or body.decode() != data["share_content"]:
        fail(f"{SHARE_FILE} bei {user}: HTTP {status}, Inhalt {'gleich' if body.decode() == data['share_content'] else 'anders'}")
    mine = ocs_shares(b)
    kinds = sorted((int(s["share_type"]), s.get("share_with") or "") for s in mine
                   if s.get("path", "").rstrip("/").endswith(SHARE_FILE))
    if (0, other) not in kinds or not any(k == 3 for k, _ in kinds):
        fail(f"Freigaben von {user} für {SHARE_FILE}: {kinds}")
    o, _ = login(other)
    received = [s for s in ocs_shares(o, "&shared_with_me=true")
                if s.get("file_target", s.get("path", "")).rstrip("/").endswith(SHARE_FILE)]
    if not received:
        fail(f"{other} sieht die Freigabe von {SHARE_FILE} nicht")
    status, _, body = public_get(data["link_token"], data["link_password"], SHARE_FILE)
    if status != 200 or body.decode() != data["share_content"]:
        fail(f"öffentlicher Link mit Passwort: HTTP {status}")
    status, _, _ = public_get(data["link_token"], "falsch-" + secrets.token_hex(4), SHARE_FILE)
    if status == 200:
        fail("öffentlicher Link mit falschem Passwort abrufbar")
    print(f"OK {SHARE_FILE}: Inhalt gleich, Freigabe an {other} (bei {other} sichtbar), öffentlicher Link mit "
          f"Passwort abrufbar, mit falschem abgewiesen (HTTP {status})")


def step_search(user="e2e-bert", name=SHARE_FILE, seconds="300"):
    """Suche wie die Web-Oberfläche (REPORT search-files über /dav/spaces): findet <name> innerhalb von <seconds>."""
    b, _ = login(user)
    body = ('<?xml version="1.0"?><oc:search-files xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">'
            '<d:prop><d:displayname/></d:prop><oc:search>'
            f'<oc:pattern>name:"{name}"</oc:pattern><oc:limit>50</oc:limit></oc:search></oc:search-files>')
    deadline = time.time() + int(seconds)
    t = time.time()
    while True:
        status, _, data = b.request("REPORT", f"https://{host('cloud')}/remote.php/dav/spaces/", body,
                                    {"Content-Type": "application/xml", "Depth": "infinity"})
        if status == 207 and name.encode() in data:
            break
        if time.time() > deadline:
            fail(f"Suche nach {name}: nach {seconds} s nicht gefunden (HTTP {status} {data[:200]!r})")
        time.sleep(5)
    print(f"OK Suche findet {name} ({time.time() - t:.0f} s)")


def main():
    steps = {"login": step_login, "rights": step_rights, "files": step_files, "office": step_office,
             "office-blocked": step_office_blocked, "webfinger": step_webfinger, "virus": step_virus,
             "quarantine": step_quarantine, "extensions": step_extensions,
             "office-thumbnails": step_office_thumbnails, "share": step_share, "search": step_search}
    steps[sys.argv[1]](*sys.argv[2:])


if __name__ == "__main__":
    main()
