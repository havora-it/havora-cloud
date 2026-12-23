"""bin/sync: App-Tokens gesperrter AD-Konten löschen (ADR 0034, A7/A8)."""
import base64
import datetime
import http.server
import json
import os
import subprocess
import threading
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SYNC = ROOT / "module" / "bin" / "sync"
STATUS = ROOT / "module" / "bin" / "status"
NOW = datetime.datetime(2026, 11, 6, 12, 0, tzinfo=datetime.timezone.utc)

LDIF = """# record 1
dn: CN=Anna,CN=Users,DC=ad,DC=muster,DC=de
sAMAccountName: anna
userAccountControl: {anna}

dn: CN=Nie,CN=Users,DC=ad,DC=muster,DC=de
sAMAccountName: nie.angemeldet
userAccountControl: 514

dn: CN=Ben,CN=Users,DC=ad,DC=muster,DC=de
sAMAccountName: ben
userAccountControl: 512
"""

# Ersetzt „podman exec havora-cloud-opencloud“: opencloud auth-app create
FAKE_EXEC = """#!/bin/sh
echo "$*" >>"$LOG"
user=$5
if [ "$user" = nie.angemeldet ]; then
	echo "Error: error authenticating user: authsvc: error in Authenticate: error: not found: user not found username $user" >&2
	exit 1
fi
echo "App token created for $user"
echo " token: kurz lebig $user"
"""


class FakeOpenCloud:
    """/auth-app/tokens mit Basic-Auth (Nutzer:App-Token)."""

    def __init__(self, now):
        created = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.tokens = {"anna": [
            {"token": "t-alt", "expiration_date": "2026-12-01T00:00:00Z", "created_date": "2026-11-01T08:00:00Z",
             "label": "Generated via API"},
            {"token": "t-cli", "expiration_date": "2026-11-09T12:00:00Z", "created_date": created,
             "label": "Generated via CLI"},
            {"token": "t-eigen", "expiration_date": (now + datetime.timedelta(minutes=5)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"), "created_date": created, "label": "Generated via CLI"}]}
        self.deleted = []
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def user(self):
                auth = self.headers.get("Authorization", "")
                name, _, token = base64.b64decode(auth.split(" ", 1)[1]).decode().partition(":")
                own = [t for t in fake.tokens.get(name, []) if t["token"] == "t-eigen"]
                return name if token == f"kurz lebig {name}" and own else None

            def reply(self, code, body=b""):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                name = self.user()
                if not name or self.path != "/auth-app/tokens":
                    return self.reply(401)
                self.reply(200, json.dumps(fake.tokens[name]).encode())

            def do_DELETE(self):
                name = self.user()
                if not name:
                    return self.reply(401)
                token = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)["token"][0]
                fake.tokens[name] = [t for t in fake.tokens[name] if t["token"] != token]
                fake.deleted.append(token)
                self.reply(200)

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


@pytest.fixture
def setup(tmp_path):
    fake = FakeOpenCloud(NOW)
    for name, text in (("samba", '#!/bin/sh\necho "$*" >>"$LOG"\ncat "$LDIF"\n'), ("exec", FAKE_EXEC)):
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    (tmp_path / "home").mkdir()
    yield fake, tmp_path
    fake.server.shutdown()
    fake.server.server_close()


def run(setup, anna=514, now=NOW):
    fake, tmp = setup
    (tmp / "ldif").write_text(LDIF.format(anna=anna))
    env = dict(os.environ, HAVORA_SAMBA_EXEC=str(tmp / "samba"), HAVORA_CLOUD_EXEC=str(tmp / "exec"),
               HAVORA_CLOUD_HOME=str(tmp / "home"), HAVORA_CLOUD_STATE=str(tmp / "state"), HAVORA_CLOUD_URL=fake.url, HAVORA_CLOUD_NOW=str(now.timestamp()),
               LDIF=str(tmp / "ldif"), LOG=str(tmp / "log"))
    return subprocess.run([str(SYNC)], capture_output=True, text=True, env=env, timeout=60)


def state(tmp, name):
    return json.loads((tmp / "state" / name).read_text())


def test_revokes_tokens_own_last(setup):
    fake, tmp = setup
    done = run(setup)
    assert done.returncode == 0, done.stderr
    log = (tmp / "log").read_text()
    assert "opencloud auth-app create --user-name anna --expiration 5m" in log
    assert "--user-name ben" not in log      # nicht gesperrt
    # Eigenes Token zuletzt, sonst scheitern die übrigen DELETE
    assert fake.deleted == ["t-alt", "t-cli", "t-eigen"] and fake.tokens["anna"] == []
    result = state(tmp, "state.json")
    assert result["ok"] and result["revoked"] == {"anna": 2} and result["unknown"] == ["nie.angemeldet"]
    assert "anna (2)" in done.stdout
    assert set(state(tmp, "disabled.json")) == {"anna", "nie.angemeldet"}
    assert oct((tmp / "state").stat().st_mode & 0o777) == "0o700"
    assert not (tmp / "home" / ".sync").exists()


def test_watch_window_and_reenable(setup):
    fake, tmp = setup
    assert run(setup).returncode == 0
    first = state(tmp, "disabled.json")["anna"]
    # Nach 25 Stunden: nicht mehr geprüft, Zeitpunkt bleibt
    (tmp / "log").write_text("")
    assert run(setup, now=NOW + datetime.timedelta(hours=25)).returncode == 0
    assert "auth-app" not in (tmp / "log").read_text()
    assert state(tmp, "disabled.json")["anna"] == first
    # Freigegeben: aus der Liste; erneut gesperrt: Frist beginnt neu
    assert run(setup, anna=512, now=NOW + datetime.timedelta(hours=26)).returncode == 0
    assert "anna" not in state(tmp, "disabled.json")
    later = NOW + datetime.timedelta(hours=30)
    fake.tokens["anna"] = [{"token": "t-eigen", "label": "Generated via CLI",
                            "created_date": later.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "expiration_date": (later + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")}]
    (tmp / "log").write_text("")
    assert run(setup, now=later).returncode == 0
    assert "--user-name anna" in (tmp / "log").read_text()
    assert state(tmp, "disabled.json")["anna"] == later.isoformat()


def test_ad_unreachable_changes_nothing(setup):
    fake, tmp = setup
    (tmp / "samba").write_text("#!/bin/sh\necho kein DC >&2\nexit 1\n")
    done = run(setup)
    assert done.returncode == 1 and "AD nicht lesbar" in done.stderr
    assert fake.deleted == [] and not (tmp / "log").exists()
    assert state(tmp, "state.json")["ok"] is False


def test_status_line(tmp_path, monkeypatch):
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("cloud_status_sync", str(STATUS))
    spec = importlib.util.spec_from_loader("cloud_status_sync", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    mod.STATE_DIR = tmp_path
    path = tmp_path / "state.json"
    assert mod.sync_state()[0] == 0
    path.write_text(json.dumps({"time": NOW.isoformat(), "ok": True}))
    monkeypatch.setenv("HAVORA_CLOUD_NOW", str((NOW + datetime.timedelta(minutes=10)).timestamp()))
    assert mod.sync_state()[0] == 0
    monkeypatch.setenv("HAVORA_CLOUD_NOW", str((NOW + datetime.timedelta(hours=2)).timestamp()))
    code, text = mod.sync_state()
    assert code == 1 and "vor 120 min" in text
    path.write_text(json.dumps({"time": NOW.isoformat(), "ok": False, "error": "AD nicht lesbar"}))
    monkeypatch.setenv("HAVORA_CLOUD_NOW", str((NOW + datetime.timedelta(minutes=10)).timestamp()))
    code, text = mod.sync_state()
    assert code == 1 and "AD nicht lesbar" in text
    # Scheitert seit einer Stunde (Zustand ab 0.x mit error_since): CRIT
    path.write_text(json.dumps({"time": (NOW + datetime.timedelta(hours=1)).isoformat(), "ok": False,
                                "error": "OpenCloud nicht erreichbar", "error_since": NOW.isoformat(),
                                "last_ok": None}))
    monkeypatch.setenv("HAVORA_CLOUD_NOW", str((NOW + datetime.timedelta(minutes=59)).timestamp()))
    assert mod.sync_state()[0] == 1
    monkeypatch.setenv("HAVORA_CLOUD_NOW", str((NOW + datetime.timedelta(minutes=61)).timestamp()))
    code, text = mod.sync_state()
    assert code == 2 and "seit 61 min kein erfolgreicher Lauf" in text and "noch nie" in text
    path.write_text(json.dumps({"time": NOW.isoformat(), "ok": False, "error": "x", "error_since": NOW.isoformat(),
                                "last_ok": (NOW - datetime.timedelta(hours=3)).isoformat()}))
    code, text = mod.sync_state()
    assert code == 2 and "letzter Erfolg vor 241 min" in text


def test_failure_keeps_error_since_and_last_ok(setup):
    """Mehrere Fehlschläge hintereinander: error_since bleibt beim ersten, last_ok beim letzten Erfolg.

    Abstände in Minuten wie im Takt der Wiederholung."""
    fake, tmp = setup
    assert run(setup).returncode == 0
    ok_time = state(tmp, "state.json")["time"]
    assert state(tmp, "state.json")["last_ok"] == ok_time
    good = (tmp / "samba").read_text()
    (tmp / "samba").write_text("#!/bin/sh\necho kein DC >&2\nexit 1\n")
    assert run(setup, now=NOW + datetime.timedelta(minutes=1)).returncode == 1
    first = state(tmp, "state.json")
    assert first["ok"] is False and first["last_ok"] == ok_time
    assert first["error_since"] == (NOW + datetime.timedelta(minutes=1)).isoformat()
    assert run(setup, now=NOW + datetime.timedelta(minutes=2)).returncode == 1
    second = state(tmp, "state.json")
    assert second["error_since"] == first["error_since"] and second["last_ok"] == ok_time
    (tmp / "samba").write_text(good)
    # Anna wieder frei: ihre Tokens sind seit dem ersten Lauf weg (die Attrappe antwortet sonst 401)
    assert run(setup, anna=512, now=NOW + datetime.timedelta(minutes=3)).returncode == 0
    back = state(tmp, "state.json")
    assert back["ok"] and "error_since" not in back
    assert back["last_ok"] == (NOW + datetime.timedelta(minutes=3)).isoformat()
