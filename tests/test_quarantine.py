"""Quarantäne der Dateiablage: havora-cloud quarantine und Statusprüfung.

Baut Upload-Sitzungen nach, wie OpenCloud 7.2 sie mit
ANTIVIRUS_INFECTED_FILE_HANDLING=abort hinterlässt (<data>/uploads/<id>
und <id>.info mit scanResult und Status failed). Die xattrs des
posix-Treibers (Space-Wurzel) werden nachgestellt, weil nicht jedes
Dateisystem im CI-Container user.*-Attribute kann.
"""
import datetime
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "sbin" / "havora-cloud"
STATUS = ROOT / "module" / "bin" / "status"
SPACE = "a1b2c3d4-0000-4000-8000-000000000001$0f1e2d3c-1111-4111-8111-111111111111"
EICAR = b"nicht wirklich EICAR"


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture
def qa(tmp_path, monkeypatch):
    """havora-cloud mit Daten unter tmp_path/data, Space-Wurzel users/e2e-bert."""
    mod = load(BIN, "havora_cloud")
    data = tmp_path / "data"
    (data / "uploads").mkdir(parents=True)
    space = data / "users" / "e2e-bert"
    (space / "Ordner").mkdir(parents=True)
    (data / "users" / "andere").mkdir()
    attrs = {(str(space), mod.XATTR_ID): SPACE, (str(space), mod.XATTR_SPACE): SPACE,
             (str(data / "users" / "andere"), mod.XATTR_ID): "x"}
    monkeypatch.setattr(mod, "xattr", lambda p, n: attrs.get((str(p), n)))
    monkeypatch.setattr(mod, "DATA", data)
    monkeypatch.setattr(mod, "HOME", tmp_path)
    logged = []
    monkeypatch.setattr(mod, "journal", lambda m: logged.append(m))
    mod.logged = logged
    mod.space = space
    return mod


def session(data, uid, name="eicar.com", directory=".", finding="Win.Test.EICAR_HDB-1", status="failed",
            scanned="2026-10-31T10:00:00Z", exists=False, user="e2e-bert", body=EICAR):
    info = {"ID": uid, "Size": len(body), "Offset": len(body),
            "MetaData": {"filename": name, "dir": directory, "mtime": "1790000000.250000000", "status": status,
                         "statusMessage": "finished postprocessing step: virusscan"},
            "Storage": {"NodeName": name, "Dir": directory, "SpaceRoot": SPACE, "UserName": user,
                        "UserId": "uuid-" + user, "NodeExists": "true" if exists else "false",
                        "Type": "DecomposedFsStore"}}
    if finding is not None:
        info["MetaData"]["scanResult"] = finding
        info["MetaData"]["scanDate"] = scanned
    (Path(data) / "uploads" / f"{uid}.info").write_text(json.dumps(info))
    (Path(data) / "uploads" / uid).write_bytes(body)


def test_entries_only_finished_findings(qa):
    data = qa.DATA
    session(data, "11111111-aaaa", scanned="2026-10-31T10:00:00Z")
    session(data, "22222222-bbbb", name="b.exe", scanned="2026-10-20T08:00:00Z")
    # sauber, in Bearbeitung, ohne Inhalt: keine Quarantäne
    session(data, "33333333-cccc", finding="")
    session(data, "44444444-dddd", status="processing", finding=None)
    session(data, "55555555-eeee")
    (data / "uploads" / "55555555-eeee").unlink()
    (data / "uploads" / "kaputt.info").write_text("{")
    found = qa.entries()
    assert [e.id for e in found] == ["22222222-bbbb", "11111111-aaaa"]
    e = found[1]
    assert (e.user, e.path, e.finding, e.size) == ("e2e-bert", "/eicar.com", "Win.Test.EICAR_HDB-1", len(EICAR))
    assert e.time == datetime.datetime(2026, 10, 31, 10, tzinfo=datetime.timezone.utc)


def test_no_uploads_dir(tmp_path):
    mod = load(BIN, "havora_cloud")
    assert mod.entries(tmp_path / "fehlt") == []


def test_quarantine_days(tmp_path):
    mod = load(BIN, "havora_cloud")
    assert mod.quarantine_days(tmp_path) == 30
    (tmp_path / "status.env").write_text("# x\nQUARANTINE_DAYS=14\n")
    assert mod.quarantine_days(tmp_path) == 14
    (tmp_path / "status.env").write_text("QUARANTINE_DAYS=kaputt\n")
    assert mod.quarantine_days(tmp_path) == 30


def test_list_and_show(qa, capsys):
    session(qa.DATA, "11111111-aaaa-4aaa-8aaa-aaaaaaaaaaaa", directory="/Ordner")
    assert qa.main(["quarantine", "list"]) == 0
    out = capsys.readouterr().out
    assert "11111111" in out and "e2e-bert" in out and "/Ordner/eicar.com" in out
    assert "Win.Test.EICAR_HDB-1" in out and "1 Datei(en) in Quarantäne" in out and "30 Tagen" in out
    assert qa.main(["quarantine", "list", "--json"]) == 0
    j = json.loads(capsys.readouterr().out)
    assert j[0]["file"] == "/Ordner/eicar.com" and j[0]["expires"].startswith("2026-11-30")
    assert qa.main(["quarantine", "show", "1111"]) == 0
    out = capsys.readouterr().out
    assert "Fund:" in out and "neue Datei" in out and "/Ordner/eicar.com" in out


def test_list_empty(qa, capsys):
    assert qa.main(["quarantine", "list"]) == 0
    assert "Keine Dateien in Quarantäne." in capsys.readouterr().out


def test_find_ambiguous_and_missing(qa, capsys):
    session(qa.DATA, "abcd1111")
    session(qa.DATA, "abcd2222")
    assert qa.main(["quarantine", "show", "abcd"]) == 1
    assert "nicht eindeutig" in capsys.readouterr().err
    assert qa.main(["quarantine", "show", "ffff"]) == 1
    assert "kein Upload in Quarantäne" in capsys.readouterr().err
    assert qa.main(["quarantine", "show", "ab"]) == 1


def test_delete(qa, capsys):
    session(qa.DATA, "11111111-aaaa")
    session(qa.DATA, "22222222-bbbb")
    assert qa.main(["quarantine", "delete", "11111111", "--yes"]) == 0
    assert not (qa.DATA / "uploads" / "11111111-aaaa").exists()
    assert not (qa.DATA / "uploads" / "11111111-aaaa.info").exists()
    assert [e.id for e in qa.entries()] == ["22222222-bbbb"]
    assert qa.logged[-1].startswith("verworfen (durch Admin): /eicar.com von e2e-bert (Upload 11111111-aaaa")


def test_confirmation_required(qa, capsys, monkeypatch):
    session(qa.DATA, "11111111-aaaa")
    monkeypatch.setattr(sys, "stdin", open(os.devnull))
    # Ohne Konsole und ohne --yes: nichts ändern
    assert qa.main(["quarantine", "delete", "11111111"]) == 1
    assert qa.main(["quarantine", "release", "11111111"]) == 1
    assert "WARNUNG" in capsys.readouterr().err
    # Falsche Antwort an der Konsole: nichts ändern
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt: "ja")
    assert qa.main(["quarantine", "release", "11111111"]) == 1
    assert qa.main(["quarantine", "delete", "11111111"]) == 1
    assert len(qa.entries()) == 1 and not qa.logged
    monkeypatch.setattr("builtins.input", lambda prompt: "freigeben")
    assert qa.main(["quarantine", "release", "11111111"]) == 0
    assert (qa.space / "eicar.com").read_bytes() == EICAR


def test_release_into_folder(qa):
    session(qa.DATA, "11111111-aaaa", directory="/Ordner")
    e = qa.find("11111111")
    rel = qa.release(e)
    target = qa.space / "Ordner" / "eicar.com"
    assert rel == Path("Ordner/eicar.com") and target.read_bytes() == EICAR
    assert oct(target.stat().st_mode & 0o777) == "0o644"
    assert target.stat().st_mtime_ns == 1790000000250000000
    assert not list((qa.DATA / "uploads").iterdir())
    assert "freigegeben durch Admin" in qa.logged[-1] and "→ /Ordner/eicar.com" in qa.logged[-1]


def test_release_name_taken_and_missing_folder(qa):
    (qa.space / "eicar.com").write_bytes(b"alt")
    session(qa.DATA, "11111111-aaaa", exists=True)
    assert qa.release(qa.find("11111111")) == Path("eicar (freigegeben).com")
    assert (qa.space / "eicar.com").read_bytes() == b"alt"
    session(qa.DATA, "22222222-bbbb")
    assert qa.release(qa.find("22222222")) == Path("eicar (freigegeben 2).com")
    # Ordner inzwischen gelöscht bzw. Pfad außerhalb des Space: Wurzel des Space
    session(qa.DATA, "33333333-cccc", name="README", directory="/weg")
    assert qa.release(qa.find("33333333")) == Path("README")
    session(qa.DATA, "44444444-dddd", name="x.txt", directory="/../andere")
    assert qa.release(qa.find("44444444")) == Path("x.txt")


def test_release_space_missing(qa, capsys):
    session(qa.DATA, "11111111-aaaa")
    qa.xattr = lambda p, n: None
    assert qa.main(["quarantine", "release", "11111111", "--yes"]) == 1
    assert "nicht gefunden" in capsys.readouterr().err
    assert len(qa.entries()) == 1


def test_expire(qa, capsys):
    (qa.HOME / "status.env").write_text("QUARANTINE_DAYS=30\n")
    session(qa.DATA, "11111111-aaaa", scanned="2026-10-01T10:00:00Z")
    session(qa.DATA, "22222222-bbbb", scanned="2026-10-20T10:00:00Z")
    assert qa.main(["quarantine", "expire", "--now", "2026-10-31T09:59:59Z"]) == 0
    assert len(qa.entries()) == 2
    assert qa.main(["quarantine", "expire", "--now", "2026-10-31T10:00:00Z"]) == 0
    assert [e.id for e in qa.entries()] == ["22222222-bbbb"]
    assert qa.logged == ["verworfen (Aufbewahrung von 30 Tagen abgelaufen): /eicar.com von e2e-bert "
                         f"(Upload 11111111-aaaa, Fund Win.Test.EICAR_HDB-1, {len(EICAR)} Byte)"]
    assert "1 Datei(en) nach 30 Tagen verworfen, 1 weiter in Quarantäne." in capsys.readouterr().out
    assert qa.main(["quarantine", "expire", "--now", "gestern"]) == 1


def test_cli_entrypoint(tmp_path):
    """Als Programm: Hilfe und leere Liste ohne Upload-Bereich."""
    env = dict(os.environ, HAVORA_HOME=str(tmp_path))
    out = subprocess.run([sys.executable, str(BIN), "quarantine", "list"], capture_output=True, text=True,
                         env=env, timeout=30)
    assert out.returncode == 0 and "Keine Dateien in Quarantäne." in out.stdout
    out = subprocess.run([sys.executable, str(BIN), "--help"], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0 and "quarantine" in out.stdout


def status_lines(tmp_path, infected="abort", antivirus="on"):
    (tmp_path / "status.env").write_text(
        "CLOUD_HOST=cloud.muster.de\nOFFICE_HOST=office.muster.de\nOFFICE_EDITION=off\nCLOUD_EDITION=community\n"
        f"ANTIVIRUS={antivirus}\nINFECTED_FILES={infected}\nQUARANTINE_DAYS=30\n")
    out = subprocess.run([sys.executable, str(STATUS)], capture_output=True, text=True, timeout=60,
                         env={"HAVORA_HOME": str(tmp_path), "HAVORA_CLOUD_BIN": str(BIN),
                              "HAVORA_CORE_LIB": os.environ.get("HAVORA_CORE_LIB", "/usr/share/havora-core")})
    assert out.returncode == 0
    return [line for line in out.stdout.splitlines() if '"Quarantäne Dateiablage"' in line]


def test_status_quarantine(tmp_path):
    (tmp_path / "data" / "uploads").mkdir(parents=True)
    assert status_lines(tmp_path) == ['0 "Quarantäne Dateiablage" - keine Dateien in Quarantäne (Aufbewahrung 30 Tage)']
    assert status_lines(tmp_path, infected="delete")[0].startswith(
        '0 "Quarantäne Dateiablage" - leer: infizierte Uploads werden sofort gelöscht')
    session(tmp_path / "data", "11111111-aaaa", scanned="2026-10-31T10:00:00Z")
    session(tmp_path / "data", "22222222-bbbb", user="e2e-anna", scanned="2026-10-30T10:00:00Z")
    line = status_lines(tmp_path)[0]
    assert line.startswith('1 "Quarantäne Dateiablage" - 2 Dateien in Quarantäne (Nutzer: e2e-anna, e2e-bert; '
                           'Funde: Win.Test.EICAR_HDB-1)')
    assert "havora-cloud quarantine list" in line and "die älteste am 2026-11-29" in line
    # Auch mit abgeschaltetem Virenscan bleibt die Quarantäne sichtbar
    assert status_lines(tmp_path, antivirus="off")[0].startswith('1 "Quarantäne Dateiablage" - 2 Dateien')


def test_status_quarantine_without_command(tmp_path):
    (tmp_path / "status.env").write_text("CLOUD_HOST=c\nOFFICE_HOST=o\nOFFICE_EDITION=off\nCLOUD_EDITION=community\n"
                                         "ANTIVIRUS=on\n")
    out = subprocess.run([sys.executable, str(STATUS)], capture_output=True, text=True, timeout=60,
                         env={"HAVORA_HOME": str(tmp_path), "HAVORA_CLOUD_BIN": str(tmp_path / "fehlt")})
    line = [x for x in out.stdout.splitlines() if "Quarantäne" in x][0]
    assert line.startswith('2 "Quarantäne Dateiablage" - nicht erreichbar') or line.startswith("3 ")


# --- Angriffe über Symlinks (havora.safefs): release läuft als root, die
# Daten gehören hv-cloud. Nur als root aussagekräftig (CI-Container).
ATTACKER = 65534  # nobody
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def hand_over(data):
    for p in [data, *data.rglob("*")]:
        os.chown(p, ATTACKER, ATTACKER, follow_symlinks=False)


@needs_root
def test_release_blob_symlink(qa, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("GEHEIM")
    session(qa.DATA, "11111111-aaaa")
    blob = qa.DATA / "uploads" / "11111111-aaaa"
    blob.unlink()
    blob.symlink_to(victim)
    hand_over(qa.DATA)
    with pytest.raises(Exception, match="Symlink"):
        qa.release(qa.find("11111111"))
    st = victim.stat()
    assert victim.read_text() == "GEHEIM" and (st.st_uid, st.st_mode & 0o777) == (0, 0o644)
    assert not (qa.space / "eicar.com").exists()


@needs_root
def test_release_and_expire_in_foreign_tree(qa):
    session(qa.DATA, "11111111-aaaa", directory="/Ordner")
    session(qa.DATA, "22222222-bbbb", scanned="2026-01-01T10:00:00Z")
    hand_over(qa.DATA)
    qa.release(qa.find("11111111"))
    target = qa.space / "Ordner" / "eicar.com"
    st = target.stat()
    assert (st.st_uid, st.st_mode & 0o777) == (ATTACKER, 0o644) and st.st_mtime_ns == 1790000000250000000
    qa.discard(qa.find("22222222"), "Test")
    assert not list((qa.DATA / "uploads").iterdir())
