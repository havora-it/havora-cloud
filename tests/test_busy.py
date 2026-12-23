"""Belegt-Prüfung „documents“ (bin/busy-documents, ADR 0058 Schritt 2).

Prüft die Auswertung der Metriken von coolwsd und den Ablauf ohne echten
Container: systemctl und die HTTP-Abfrage werden ersetzt.
"""
import importlib.machinery
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
SCRIPT = MODULE / "bin" / "busy-documents"
META = yaml.safe_load((MODULE / "module.yaml").read_text())

# Auszug aus /cool/getMetrics (Collabora 26.04.5.2, zwei offene Dokumente)
METRICS = """global_host_system_memory_bytes 63070265344
coolwsd_count 1
kit_count 3
kit_unassigned_count 1
kit_assigned_count 2
document_all_views_all_count_total 2
document_active_views_active_count_total 2

error_bad_request 0
"""


def load():
    loader = importlib.machinery.SourceFileLoader("busy_documents", str(SCRIPT))
    spec = importlib.util.spec_from_loader("busy_documents", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture
def bd():
    return load()


def test_contract():
    """module.yaml: Prüfungen und Verweise der Units (ADR 0058, 3.)."""
    busy = {b["id"]: b for b in META["busy"]}
    assert busy["documents"] == {"id": "documents", "kind": "work", "command": ["bin/busy-documents"],
                                 "timeout": "10s"}
    assert busy["web-activity"] == {"id": "web-activity", "kind": "work", "builtin": "caddy-activity",
                                    "hostnames": ["cloud"], "minutes": 10}
    units = META["restart"]["units"]
    assert units["havora-cloud-collabora"] == {"class": "session", "busy": ["documents"]}
    assert units["havora-cloud-opencloud"] == {"class": "session", "busy": ["web-activity"]}
    assert units["havora-cloud-antivirus"] == {"class": "window"}
    assert SCRIPT.stat().st_mode & 0o111
    # Hostname-Label aus der Erreichbarkeit der Dateiablage
    assert ["cloud"] in [e["hostnames"] for e in META["exposure"]]


def test_parse_metrics(bd):
    m = bd.parse_metrics(METRICS + "# Kommentar 5\nkaputt\nname x\n")
    assert m["kit_assigned_count"] == 2 and m["kit_count"] == 3 and "kaputt" not in m and "name" not in m


@pytest.mark.parametrize("count,code,reason", [
    (0, 0, "keine offenen Dokumente"), (1, 1, "1 offenes Dokument"), (3, 1, "3 offene Dokumente")])
def test_evaluate(bd, count, code, reason):
    got_code, result = bd.evaluate({"kit_assigned_count": count})
    assert got_code == code and result == {"busy": code == 1, "reason": reason, "count": count}


def test_evaluate_without_metric(bd):
    with pytest.raises(bd.CheckError):
        bd.evaluate({"kit_count": 1})
    with pytest.raises(bd.CheckError):
        bd.evaluate({"kit_assigned_count": -1})


def test_parse_env(bd):
    env = bd.parse_env("# x=1\naliasgroup1=https://cloud.muster.de:443\nextra_params=--o:a=b --o:c=d\n"
                       "username=havora-busy\npassword=abc123\n")
    assert env == {"aliasgroup1": "https://cloud.muster.de:443", "extra_params": "--o:a=b --o:c=d",
                   "username": "havora-busy", "password": "abc123"}


def run_main(bd, monkeypatch, capsys, home, active=True, metrics=METRICS, error=None):
    calls = []
    monkeypatch.setenv("HAVORA_HOME", str(home))
    monkeypatch.setenv("HAVORA_USER", "hv-cloud")

    def unit_active(user):
        assert user == "hv-cloud"
        if isinstance(active, Exception):
            raise active
        return active

    def fetch(username, password):
        calls.append((username, password))
        if error:
            raise bd.CheckError(error)
        return metrics

    monkeypatch.setattr(bd, "unit_active", unit_active)
    monkeypatch.setattr(bd, "fetch_metrics", fetch)
    code = bd.main()
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 1
    return code, json.loads(out[0]), calls


@pytest.fixture
def home(tmp_path):
    (tmp_path / "collabora.env").write_text("server_name=office.muster.de\nusername=havora-busy\npassword=pw1\n")
    return tmp_path


def test_main_busy(bd, monkeypatch, capsys, home):
    code, result, calls = run_main(bd, monkeypatch, capsys, home)
    assert code == 1 and result == {"busy": True, "reason": "2 offene Dokumente", "count": 2}
    assert calls == [("havora-busy", "pw1")]


def test_main_free(bd, monkeypatch, capsys, home):
    code, result, _ = run_main(bd, monkeypatch, capsys, home, metrics="kit_assigned_count 0\n")
    assert code == 0 and result["busy"] is False and result["count"] == 0


def test_main_not_running(bd, monkeypatch, capsys, home):
    """Container läuft nicht: frei, ohne Abfrage."""
    code, result, calls = run_main(bd, monkeypatch, capsys, home, active=False)
    assert code == 0 and result["busy"] is False and result["reason"] == "läuft nicht" and calls == []


def test_main_not_configured(bd, monkeypatch, capsys, tmp_path):
    """Office aus (keine collabora.env): frei."""
    code, result, calls = run_main(bd, monkeypatch, capsys, tmp_path)
    assert code == 0 and result["busy"] is False and calls == []


def test_main_failures(bd, monkeypatch, capsys, home, tmp_path):
    """Nicht verlässlich feststellbar: Exit 2, Grund ohne Zugangsdaten."""
    code, result, _ = run_main(bd, monkeypatch, capsys, home, error="Metriken von Collabora: HTTP 401")
    assert code == 2 and result["busy"] is True and result["reason"].startswith("Prüfung gescheitert: ")
    assert "pw1" not in json.dumps(result)
    code, result, _ = run_main(bd, monkeypatch, capsys, home, metrics="<html>Fehler</html>")
    assert code == 2
    code, result, _ = run_main(bd, monkeypatch, capsys, home, active=bd.CheckError("Dienste-Manager"))
    assert code == 2


def test_main_before_first_apply(bd, monkeypatch, capsys, tmp_path):
    """collabora.env ohne Zugangsdaten (vor dem apply, das die Metriken einschaltet): frei, sonst hielte
    gerade dieses apply bis zur Frist auf."""
    (tmp_path / "collabora.env").write_text("server_name=office.muster.de\n")
    code, result, calls = run_main(bd, monkeypatch, capsys, tmp_path)
    assert code == 0 and result["busy"] is False and "apply" in result["reason"] and calls == []


def test_unit_active(bd, monkeypatch):
    """systemctl is-active: active läuft, inactive/failed/activating nicht, sonst Prüfung gescheitert."""
    class Result:
        def __init__(self, out):
            self.stdout, self.stderr = out, ""

    for out, expected in (("active\n", True), ("inactive\n", False), ("failed\n", False), ("activating\n", False)):
        monkeypatch.setattr(bd.subprocess, "run", lambda *a, out=out, **k: Result(out))
        assert bd.unit_active("hv-cloud") is expected
    monkeypatch.setattr(bd.subprocess, "run", lambda *a, **k: Result(""))
    with pytest.raises(bd.CheckError):
        bd.unit_active("hv-cloud")
