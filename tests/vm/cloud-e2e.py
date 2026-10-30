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

def step_virus(user="e2e-bert", mode="on"):
    """mode on: EICAR wird nach dem Scan gelöscht, eine saubere Datei geht durch.
    mode off: kein Virenscan, beide Dateien sind sofort wieder abrufbar."""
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
        fail(f"EICAR {name} nach dem Scan: HTTP {status} {data[:100]!r}, erwartet 404 (gelöscht)")
    took = time.time() - t
    status, _, _ = webdav(b, "PROPFIND", name, None, {"Depth": "0"})
    if status != 404:
        fail(f"PROPFIND {name}: HTTP {status}, erwartet 404")
    left = [str(p) for p in Path("/srv/hv/cloud").rglob(name)]
    if left:
        fail(f"EICAR liegt noch auf dem Dataset: {left}")
    print(f"OK EICAR {name}: direkt nach dem PUT HTTP {first} (425 = in Bearbeitung), nach {took:.1f} s "
          "gelöscht (GET/PROPFIND 404, nicht mehr unter /srv/hv/cloud)")
    status, data = wait_ready(b, clean_name)
    if status != 200 or data != clean:
        fail(f"saubere Datei {clean_name}: HTTP {status}, Inhalt {'gleich' if data == clean else 'anders'}")
    print(f"OK saubere Datei {clean_name} ({len(clean)} Byte) nach dem Scan abrufbar, Inhalt gleich")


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


def main():
    steps = {"login": step_login, "rights": step_rights, "files": step_files, "office": step_office,
             "office-blocked": step_office_blocked, "webfinger": step_webfinger, "virus": step_virus}
    steps[sys.argv[1]](*sys.argv[2:])


if __name__ == "__main__":
    main()
