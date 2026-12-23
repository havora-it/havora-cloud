"""Modul cloud: Vertrag, Schema, Templates, Quadlets und Statusprüfung.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals und
Filter), aber ohne dessen Paket: Die CI darf das private freehold-core nicht
lesen. Gegen das echte havora-core rendert tests/render.py (lokal).
"""
import base64
import configparser
import copy
import importlib.machinery
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml


def core_at_least(control, minimum):
    """Mindestversion von havora-core in debian/control mindestens minimum (robust gegen Anhebungen)."""
    found = re.search(r"havora-core \(>= ([0-9.]+)\)", control)
    return bool(found) and tuple(map(int, found.group(1).split("."))) >= tuple(map(int, minimum.split(".")))


ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
FACTS = {"service_ip": "10.91.0.185", "wireguard_ip": "10.77.0.1"}
SMTP = {"host": "smtp.example.net", "encryption": "starttls", "username": "sso@muster.de",
        "password": "secret:smtp_password", "sender": "Kanzlei <sso@muster.de>"}
CONFIG = {
    "customer": {"id": "muster", "name": "Muster & Söhne", "timezone": "Europe/Berlin"},
    "domain": {"primary": "muster.de", "hostnames": {}},
    "access": {"wireguard": {"address": "10.77.0.1/24"}, "internal_networks": ["192.168.10.0/24"]},
    "identity": {"authelia": {}},
    "smtp": SMTP,
    "proxy": {},
    "crowdsec": {},
    # havora-antivirus aktiv (Basismodul; Standardwerte wie nach apply_defaults)
    "antivirus": {"enabled": True, "limits": {"max_file_size_mb": 100, "max_scan_size_mb": 400}},
    "cloud": {"edition": "community", "admin_groups": ["Domain Admins"], "space_admin_groups": [],
              "user_groups": ["Domain Users"], "language": "de", "log_level": "warn",
              "office": {"edition": "code"}, "extensions": ["drawio", "unzip", "external_sites"]},
}
EXT_DIRS = ["draw-io", "drawio-webapp", "unzip", "external-sites"]
RULES = ("Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure", "RestartSec=10s", "MemoryHigh=",
         "MemoryMax=", "HealthCmd=", "LogDriver=journald")
QUADLETS = ["havora-cloud-collabora.container", "havora-cloud-opencloud.container", "havora-cloud-antivirus.container"]
AV_WHEN = "config.antivirus is defined and config.antivirus.get('enabled', true)"


def split_sender(text):
    """Wie havora.render.split_sender (havora-core 0.10.3)."""
    match = re.fullmatch(r'\s*"?(.*?)"?\s*<([^<>]+)>\s*', text)
    return (match.group(1).strip(), match.group(2).strip()) if match else ("", text.strip())


def smtp_helper(config, module):
    """Nachbau von smtp() aus havora-core 0.13.2 (Renderer._smtp). havora-mail
    gilt als aktiv, wenn config den Abschnitt mail hat: Dann sendet das Modul
    über Stalwart (Konto havora-smtp-<modul>), sonst direkt über smtp."""
    def smtp(name=None):
        primary = config["domain"]["primary"]
        name = name or (META.get("smtp") or {}).get("name")
        shared = config.get("smtp") or {}
        local = "mail" in config and module != "mail"
        if not shared and not local:
            return None
        if module in shared.get("senders", {}):
            sender_name, address = split_sender(shared["senders"][module])
        else:
            sender_name, address = split_sender(shared.get("sender") or f"noreply@{primary}")
            sender_name = name or sender_name
        common = {"sender": f"{sender_name} <{address}>" if sender_name else address,
                  "sender_name": sender_name, "sender_address": address}
        if local:
            return {"source": "mail", "local": True, "host": f"mail.{primary}", "port": 4587,
                    "encryption": "starttls", "username": f"havora-smtp-{module}@{primary}",
                    "password": f"geheim-smtp_{module}", **common}
        encryption = shared.get("encryption", "starttls")
        password = shared.get("password")
        return {"source": "smtp", "local": False, "host": shared["host"],
                "port": shared.get("port") or {"starttls": 587, "tls": 465, "none": 25}[encryption],
                "encryption": encryption, "username": shared.get("username"),
                "password": f"geheim-{password[7:]}" if password else None, **common}
    return smtp


def fake_visibility(config):
    """Nachbau von visibility() (havora-core >= 0.109.0) für dieses Modul: office und draw
    folgen der Dateiablage (follows), Standard intern; Namen inaktiver Dienste sind ein Fehler."""
    def visibility(label):
        assert label in ("cloud", "office", "draw"), label
        if label == "office":
            assert condition(service("office")["when"], config), "office ist nicht aktiv"
        if label == "draw":
            assert condition(service("draw")["when"], config), "draw ist nicht aktiv"
        return ((config.get("access") or {}).get("exposure") or {}).get("cloud.files", "internal")
    return visibility


def service(sid):
    return next(e for e in META["exposure"] if e["id"] == sid)


def env(directory, config):
    def hostname(name):
        return f"{config['domain']['hostnames'].get(name, name)}.{config['domain']['primary']}"

    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True, autoescape=False)
    e.filters["ip"] = lambda v: str(ipaddress.ip_interface(v).ip)
    e.filters["network"] = lambda v: str(ipaddress.ip_interface(v).network)
    e.filters["b64encode"] = lambda v: base64.b64encode(str(v).encode()).decode()
    e.globals.update(config=config, facts=FACTS, module=META, home="/srv/hv/cloud", hostname=hostname,
                     secret=lambda name: f"geheim-{name}", oidc_clients=[], visibility=fake_visibility(config),
                     smtp=smtp_helper(config, "cloud"), smtp_local=lambda: "mail" in config,
                     # Module mit eigenem Abschnitt gelten als aktiv (wie smtp_local)
                     module_active=lambda name: name in config)
    return e


def render(name, config=None, quadlet=False):
    return env(MODULE / ("quadlet" if quadlet else "templates"), config or CONFIG).get_template(name).render()


def condition(text, config):
    return bool(env(MODULE, config).compile_expression(text)())


def configured(office=None, **cloud):
    config = copy.deepcopy(CONFIG)
    config["cloud"].update(cloud)
    if office is not None:
        config["cloud"]["office"] = office
    return config


def environment(name="opencloud.env.j2", config=None):
    """Env-Datei als dict; prüft das Format von podman --env-file."""
    values = {}
    for line in render(name, config).splitlines():
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        assert sep and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", key), line
        assert key not in values, f"{key} doppelt"
        assert value == value.strip() and not value.startswith(('"', "'")), line
        values[key] = value
    return values


def quadlet(name, config=None):
    text = render(name, config, quadlet=True)
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string(text)
    return parser, text


def test_module_contract():
    assert META["name"] == "cloud" and META["package"] == "havora-cloud" and META["tier"] == "standard"
    assert META["user"] == "hv-cloud"
    assert META["requires"] == ["host", "identity", "proxy"]
    # Namen nur unter exposure (ADR 0042)
    assert "hostnames" not in META and "internal_hostnames" not in META
    assert [(e["id"], e["class"], e["hostnames"]) for e in META["exposure"]] == [
        ("files", "optional", ["cloud"]), ("office", "follows", ["office"]), ("draw", "follows", ["draw"])]
    datasets = {d["name"]: d.get("properties", {}) for d in META["datasets"]}
    assert datasets == {"cloud": {}, "cloud/data": {"recordsize": "1M"}, "cloud/state": {"recordsize": "16K"},
                        "cloud/cache": {"com.sun:auto-snapshot": "false", "bashclub:zsync": "false"}}
    assert META["healthchecks"] == ["havora-cloud-opencloud", "havora-cloud-collabora", "havora-cloud-antivirus"]
    assert META["groups"] == [{"name": "hv-av-scan", "when": AV_WHEN}]
    # Einziges Secret: Anmeldung von bin/busy-documents an den Metriken von Collabora
    assert [s["name"] for s in META["secrets"]] == ["cloud_collabora_metrics"]
    assert {e["template"] for e in META["files"]} == {p.name for p in (MODULE / "templates").iterdir()}
    assert [q["file"] for q in META["quadlets"]] == QUADLETS
    assert {p.name for p in (MODULE / "quadlet").iterdir()} == set(QUADLETS)
    assert META["status_checks"] == [{"run": "bin/status"}]


def test_module_yaml_against_core_schema_shape():
    allowed = {"name", "package", "tier", "user", "groups", "subids", "datasets", "requires", "publish", "hostnames",
               "exposure", "oidc_clients", "databases", "smtp", "secrets", "healthchecks", "notices", "checks", "status_checks",
               "files", "quadlets", "enable", "portal", "hooks",
               "restart", "reload", "busy", "who"}
    assert set(META) <= allowed
    for notice in META["notices"]:
        assert set(notice) <= {"when", "path", "message", "level"} and re.fullmatch(r"[a-z0-9_/-]+", notice["path"])
    for entry in META["files"]:
        assert set(entry) <= {"template", "dest", "mode", "owner", "when", "reload", "check", "daemon_reload",
                              "restart"}


def test_oidc_app_lifespans():
    """Apps (Desktop, Android, iOS): Refresh-Token 90 Tage; die Web-Oberfläche bleibt bei den Vorgaben."""
    clients = {c["id"]: c for c in META["oidc_clients"]}
    for cid in ("opencloud-desktop", "opencloud-android", "opencloud-ios"):
        assert clients[cid]["lifespans"] == {"refresh_token": "90d"}
    assert "lifespans" not in clients["opencloud-web"]


def test_oidc_clients_public():
    clients = {c["id"]: c for c in META["oidc_clients"]}
    assert set(clients) == {"opencloud-web", "opencloud-desktop", "opencloud-android", "opencloud-ios"}
    for c in clients.values():
        assert c["public"] is True and re.fullmatch(r"[a-z0-9-]+", c["id"])
        assert c["scopes"] == ["openid", "profile", "email", "groups", "offline_access"]
    uris = [env(MODULE, CONFIG).from_string(u).render() for u in clients["opencloud-web"]["redirect_uris"]]
    assert uris == ["https://cloud.muster.de/", "https://cloud.muster.de/oidc-callback.html",
                    "https://cloud.muster.de/oidc-silent-redirect.html"]
    assert clients["opencloud-desktop"]["redirect_uris"] == ["http://127.0.0.1", "http://localhost"]
    assert clients["opencloud-ios"]["redirect_uris"] == ["oc://ios.opencloud.eu"]


def test_environment_oidc_and_roles():
    e = environment()
    assert e["OC_URL"] == "https://cloud.muster.de" and e["OC_OIDC_ISSUER"] == "https://sso.muster.de"
    assert e["OC_EXCLUDE_RUN_SERVICES"] == "idp" and e["OC_ADMIN_USER_ID"] == ""
    assert e["PROXY_ENABLE_BASIC_AUTH"] == "false" and e["PROXY_AUTOPROVISION_ACCOUNTS"] == "true"
    assert e["PROXY_ROLE_ASSIGNMENT_DRIVER"] == "oidc" and e["PROXY_ROLE_ASSIGNMENT_OIDC_CLAIM"] == "groups"
    assert e["PROXY_OIDC_ACCESS_TOKEN_VERIFY_METHOD"] == "none" and e["PROXY_TLS"] == "false"
    assert e["WEB_OIDC_CLIENT_ID"] == "opencloud-web" and "groups" in e["WEB_OIDC_SCOPE"].split()
    for app in ("DESKTOP", "ANDROID", "IOS"):
        assert e[f"WEBFINGER_{app}_OIDC_CLIENT_ID"] == f"opencloud-{app.lower()}"
        assert e[f"WEBFINGER_{app}_OIDC_CLIENT_SCOPES"] == "openid,profile,email,groups,offline_access"
    assert e["STORAGE_USERS_POSIX_ROOT"] == "/data" and e["WEBDAV_THUMBNAILS_CACHE_DIR"] == "/cache/thumbnails/cache"
    assert "THUMBNAILS_FILESYSTEMSTORAGE_ROOT" not in e
    assert e["FRONTEND_CHECK_FOR_UPDATES"] == "false" and e["OC_DEFAULT_LANGUAGE"] == "de"
    assert e["OC_SHARING_PUBLIC_SHARE_MUST_HAVE_PASSWORD"] == "true"


def test_environment_collabora():
    e = environment()
    assert e["OC_ADD_RUN_SERVICES"] == "collaboration"
    assert e["COLLABORATION_APP_ADDR"] == "https://office.muster.de"
    assert e["COLLABORATION_WOPI_SRC"] == "https://cloud.muster.de"
    assert e["COLLABORATION_APP_INSECURE"] == "false"
    for edition in ("off", None):
        office = {"edition": edition} if edition else {}
        e = environment(config=configured(office=office))
        assert not any(k.startswith("COLLABORATION_") for k in e) and "OC_ADD_RUN_SERVICES" not in e


def test_environment_hostnames_override():
    config = copy.deepcopy(CONFIG)
    config["domain"]["hostnames"] = {"cloud": "dateien", "office": "buero", "sso": "login"}
    e = environment(config=config)
    assert e["OC_URL"] == "https://dateien.muster.de" and e["OC_OIDC_ISSUER"] == "https://login.muster.de"
    assert e["COLLABORATION_APP_ADDR"] == "https://buero.muster.de"
    c = environment("collabora.env.j2", config)
    assert c["aliasgroup1"] == "https://dateien.muster.de:443" and c["server_name"] == "buero.muster.de"


def test_smtp_direct_and_via_stalwart():
    """smtp() von havora-core 0.13.2: Absender „Dateiablage <smtp.sender>“."""
    e = environment()
    assert e["NOTIFICATIONS_SMTP_HOST"] == "smtp.example.net" and e["NOTIFICATIONS_SMTP_PORT"] == "587"
    assert e["NOTIFICATIONS_SMTP_SENDER"] == "Dateiablage <sso@muster.de>"
    assert e["NOTIFICATIONS_SMTP_ENCRYPTION"] == "starttls" and e["NOTIFICATIONS_SMTP_PASSWORD"] == "geheim-smtp_password"
    assert "AddHost=mail." not in render("havora-cloud-opencloud.container", quadlet=True)
    config = copy.deepcopy(CONFIG)
    config["smtp"] = {"host": "relay.example.net", "encryption": "tls", "senders": {"cloud": "Dateien <cloud@muster.de>"}}
    e = environment(config=config)
    assert e["NOTIFICATIONS_SMTP_ENCRYPTION"] == "ssltls" and e["NOTIFICATIONS_SMTP_PORT"] == "465"
    assert e["NOTIFICATIONS_SMTP_SENDER"] == "Dateien <cloud@muster.de>"
    assert e["NOTIFICATIONS_SMTP_AUTHENTICATION"] == "none" and "NOTIFICATIONS_SMTP_PASSWORD" not in e
    # mit havora-mail: Stalwart über 127.0.0.1, eigenes Konto
    config = dict(CONFIG, mail={})
    e = environment(config=config)
    assert e["NOTIFICATIONS_SMTP_HOST"] == "mail.muster.de" and e["NOTIFICATIONS_SMTP_PORT"] == "4587"
    assert e["NOTIFICATIONS_SMTP_USERNAME"] == "havora-smtp-cloud@muster.de"
    assert e["NOTIFICATIONS_SMTP_PASSWORD"] == "geheim-smtp_cloud"
    assert "AddHost=mail.muster.de:169.254.1.3" in render("havora-cloud-opencloud.container", config, quadlet=True)
    # ohne Relay: keine Mails, Hinweis
    config = copy.deepcopy(CONFIG)
    del config["smtp"]
    off = environment(config=config)
    assert [k for k in off if k.startswith("NOTIFICATIONS_SMTP")] == ["NOTIFICATIONS_SMTP_SENDER"]
    assert off["NOTIFICATIONS_SMTP_SENDER"] == "Dateiablage <noreply@muster.de>"
    missing, declined = [n for n in META["notices"] if n["path"] == "smtp"]
    assert condition(missing["when"], config) and not condition(missing["when"], CONFIG)
    assert "havora smtp off" in missing["message"] and declined["level"] == "info"
    assert condition(declined["when"], dict(config, smtp=False)) and not condition(missing["when"], dict(config, smtp=False))
    with pytest.raises(jinja2.UndefinedError):
        environment(config=dict(CONFIG, smtp=dict(SMTP, username="a\nPROXY_ENABLE_BASIC_AUTH=true")))


def test_role_mapping():
    config = configured(admin_groups=["Domain Admins", "IT"], space_admin_groups=["Projektleitung"],
                        user_groups=["Domain Users", 'Büro "Nord"'])
    roles = yaml.safe_load(render("opencloud-proxy.yaml.j2", config))["role_assignment"]
    assert roles["driver"] == "oidc" and roles["oidc_role_mapper"]["role_claim"] == "groups"
    assert roles["oidc_role_mapper"]["role_mapping"] == [
        {"role_name": "admin", "claim_value": "Domain Admins"}, {"role_name": "admin", "claim_value": "IT"},
        {"role_name": "spaceadmin", "claim_value": "Projektleitung"},
        {"role_name": "user", "claim_value": "Domain Users"}, {"role_name": "user", "claim_value": 'Büro "Nord"'}]


def test_csp():
    # ersetzen statt mit der Vorgabe von OpenCloud zusammenführen
    env = environment()
    assert env["PROXY_CSP_CONFIG_FILE_OVERRIDE_LOCATION"] == "/etc/opencloud/csp.yaml"
    assert "PROXY_CSP_CONFIG_FILE_LOCATION" not in env
    csp = yaml.safe_load(render("csp.yaml.j2"))["directives"]
    assert csp["frame-src"] == ["'self'", "blob:", "https://sso.muster.de/", "https://office.muster.de/",
                                "https://draw.muster.de/"]
    assert csp["connect-src"] == ["'self'", "blob:", "https://sso.muster.de/"]
    assert csp["default-src"] == ["'none'"]
    text = json.dumps(csp)
    assert "githubusercontent" not in text and "openstreetmap" not in text and "diagrams.net" not in text
    off = yaml.safe_load(render("csp.yaml.j2", configured(office={"edition": "off"})))["directives"]
    assert "https://office.muster.de/" not in off["frame-src"] + off["img-src"]
    # draw.io nur mit der Erweiterung und nur aus dem eigenen Image
    for config in (configured(extensions=["unzip"]), configured(edition="enterprise",
                                                                enterprise={"image": "reg.example/oc/ee:7.2"})):
        assert "https://draw.muster.de/" not in yaml.safe_load(render("csp.yaml.j2", config))["directives"]["frame-src"]


def test_collabora_environment():
    c = environment("collabora.env.j2")
    assert c["aliasgroup1"] == "https://cloud.muster.de:443" and c["server_name"] == "office.muster.de"
    params = c["extra_params"].split(" ")
    for p in ("--o:ssl.enable=false", "--o:ssl.termination=true", "--o:admin_console.enable=true",
              "--o:admin_console.logging.metrics_fetch=false",
              "--o:fetch_update_check=0", "--o:welcome.enable=false", "--o:net.frame_ancestors=cloud.muster.de"):
        assert p in params, p
    assert [p for p in params if p.startswith("--o:net.lok_allow")] == [
        f"--o:net.lok_allow.host[{i}]=cloud.muster.de" for i in range(6)]
    post = [p.split("=", 1)[1] for p in params if p.startswith("--o:net.post_allow")]
    assert set(post) == {"127.0.0.1/32", "::1/128"} and len(post) == 5
    # Metriken für die Belegt-Prüfung (ADR 0058): eigener Zugang, nicht ohne Anmeldung
    assert c["username"] == "havora-busy" and c["password"] == "geheim-cloud_collabora_metrics"
    assert not any("enable_metrics_unauthenticated" in p for p in params)


def public(config=None):
    config = copy.deepcopy(config or CONFIG)
    config["access"]["exposure"] = {"cloud.files": "public"}
    return config


@pytest.mark.parametrize("visibility", ["internal", "public"])
def test_proxy_route_follows_exposure(visibility):
    """Standard intern; mit cloud.files public alle drei Sites öffentlich (office, draw folgen)."""
    route = render("proxy.caddy.j2", public() if visibility == "public" else CONFIG)
    for name in ("cloud", "office", "draw"):
        assert f"{name}.muster.de {{\n\timport havora-{visibility}\n" in route
    assert "havora-public" not in route if visibility == "internal" else "havora-internal" not in route


def test_proxy_route():
    route = render("proxy.caddy.j2")
    assert route.startswith("# Von havora verwaltet")
    assert "cloud.muster.de {\n\timport havora-internal\n\treverse_proxy 127.0.0.1:9200\n}" in route
    assert "office.muster.de {\n\timport havora-internal\n" in route and "reverse_proxy 127.0.0.1:9980" in route
    assert "/cool/adminws*" in route and "/cool/convert-to*" in route and "path_regexp ^/browser/[^/]+/admin/" in route
    assert route.count("{") == route.count("}")
    off = render("proxy.caddy.j2", configured(office={}))
    assert "office.muster.de" not in off and "cloud.muster.de" in off
    assert "draw.muster.de" not in render("proxy.caddy.j2", configured(extensions=[]))


def test_proxy_drawio():
    """draw.<domain>: nur das draw.io-Verzeichnis aus dem Image, eigene CSP
    ohne fremde Origins, einbettbar nur von der Dateiablage, nur GET/HEAD."""
    route = render("proxy.caddy.j2")
    block = route[route.index("draw.muster.de {"):]
    assert block.count("{") == block.count("}")
    assert "\timport havora-internal\n" in block
    # rewrite und uri nacheinander (zwei rewrite wären in Caddy eine Gruppe, nur eins griffe)
    assert ("rewrite * /assets/apps/drawio-webapp{uri}\n\t\turi path_regexp ^/assets/apps/drawio-webapp/$ "
            "/assets/apps/drawio-webapp/index.html\n\t\treverse_proxy 127.0.0.1:9200") in block
    assert block.count("rewrite ") == 1
    assert block.index("error @drawio_write") < block.index("reverse_proxy")
    # kein Weg aus dem Verzeichnis heraus (OpenCloud säubert erst hinter dem Präfix)
    assert '@drawio_up expression `{http.request.uri.path}.contains("..")`' in block and block.index("error @drawio_up") < block.index("reverse_proxy")
    csp = re.search(r'Content-Security-Policy "([^"]+)"', block).group(1)
    directives = dict((d.split()[0], d.split()[1:]) for d in csp.split("; "))
    assert directives["default-src"] == ["'none'"]
    assert directives["frame-ancestors"] == ["https://cloud.muster.de"]
    assert directives["connect-src"] == ["'self'", "data:", "blob:"]
    for name, values in directives.items():
        for v in values:
            assert v in ("'self'", "'none'", "'unsafe-inline'", "data:", "blob:",
                         "https://cloud.muster.de"), (name, v)
    assert "-X-Frame-Options" in block and "defer" in block


@pytest.mark.parametrize("name", QUADLETS)
def test_quadlet_rules(name):
    q, text = quadlet(name)
    c, s = q["Container"], q["Service"]
    for rule in RULES:
        assert rule in text, f"{rule} fehlt in {name}"
    assert c["ContainerName"] == name.removesuffix(".container")
    assert re.fullmatch(r"registry\.havora-it\.de/havora-cloud/[a-z]+:\d+\.\d+", c["Image"])
    assert c["AutoUpdate"] == "registry" and c["ReadOnly"] == "true" and c["NoNewPrivileges"] == "true"
    assert c["DropCapability"] == "all" and s["RestartSec"] == "10s"
    assert "geheim-" not in text
    ports = re.findall(r"^PublishPort=(.*)$", text, re.MULTILINE)
    assert all(p.startswith("127.0.0.1:") for p in ports)
    if "antivirus" in name:
        # Netz von OpenCloud: keine eigenen Ports, Namen oder Zertifikate
        assert c["Network"] == "havora-cloud-opencloud.container" and not ports and "AddHost" not in c
        return
    assert len(ports) == (2 if "opencloud" in name else 1)
    loopback = "198.18.0.3" if "collabora" in name else "169.254.1.3"
    assert f"Network=pasta:--map-host-loopback,{loopback}\n" in text
    assert re.findall(r"^AddHost=\S+:(\S+)$", text, re.MULTILINE) and \
        set(re.findall(r"^AddHost=\S+:(\S+)$", text, re.MULTILINE)) == {loopback}
    assert "Volume=/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro" in text


def test_quadlet_opencloud():
    q, text = quadlet("havora-cloud-opencloud.container")
    c = q["Container"]
    assert c["Image"] == "registry.havora-it.de/havora-cloud/opencloud:9.1"
    assert c["User"] == "0:0" and "UserNS" not in c
    assert re.findall(r"^PublishPort=(.*)$", text, re.MULTILINE) == ["127.0.0.1:9200:9200/tcp",
                                                                     "127.0.0.1:9277:9277/tcp"]
    for host in ("sso", "cloud", "office"):
        assert f"AddHost={host}.muster.de:169.254.1.3\n" in text
    for v in ("%h/config:/etc/opencloud", "%h/state:/var/lib/opencloud", "%h/data:/data", "%h/cache:/cache"):
        assert f"Volume={v}\n" in text
    assert "opencloud init --insecure no >/dev/null" in c["Exec"]
    assert f"for a in {' '.join(EXT_DIRS)}; do ln -sfn /usr/share/havora/web-apps/$$a /tmp/web-apps/$$a" in c["Exec"]
    assert "export WEB_ASSET_APPS_PATH=/tmp/web-apps; fi; exec opencloud server" in c["Exec"]
    assert "Wants=havora-cloud-collabora.service" in text
    _, off = quadlet("havora-cloud-opencloud.container", configured(office={"edition": "off"}))
    assert "AddHost=office" not in off and "collabora" not in off.lower().split("[container]")[0].split("description")[1]


def test_quadlet_collabora():
    q, text = quadlet("havora-cloud-collabora.container")
    c = q["Container"]
    assert c["Image"] == "registry.havora-it.de/havora-cloud/collabora:26.04"
    assert "UserNS" not in c and "User" not in c and c["PublishPort"] == "127.0.0.1:9980:9980/tcp"
    assert c["AddCapability"] == "SYS_CHROOT" and "SYS_ADMIN" not in text
    assert json.loads(c["HealthCmd"]) == ["/usr/bin/coolwsd", "--probe", "--use-env-vars"]
    assert "openssl genrsa -traditional" in q["Service"]["ExecStartPre"]


def test_editions_vendor_images_and_auth():
    config = configured(edition="enterprise",
                        enterprise={"image": "registry.opencloud.example/oc/opencloud-ee:7.2",
                                    "registry": {"username": "kunde", "password": "secret:oc_registry"}},
                        office={"edition": "business",
                                "business": {"image": "ghcr.example/collabora/online:25.04"}})
    assert quadlet("havora-cloud-opencloud.container", config)[0]["Container"]["Image"] == \
        "registry.opencloud.example/oc/opencloud-ee:7.2"
    assert quadlet("havora-cloud-collabora.container", config)[0]["Container"]["Image"] == \
        "ghcr.example/collabora/online:25.04"
    auth = json.loads(render("auth.json.j2", config))
    assert auth == {"auths": {"registry.opencloud.example": {
        "auth": base64.b64encode(b"kunde:geheim-oc_registry").decode()}}}
    files = {e["template"]: e for e in META["files"]}
    assert condition(files["auth.json.j2"]["when"], config)
    assert not condition(files["auth.json.j2"]["when"], CONFIG)
    assert files["auth.json.j2"]["mode"] == "0600" and files["auth.json.j2"]["owner"] == "hv-cloud"


def test_office_conditions_and_notices():
    files = {e["template"]: e for e in META["files"]}
    quad = {q["file"]: q for q in META["quadlets"]}
    notices = {n["path"]: n for n in META["notices"]}
    undecided = configured(office={})
    for edition, on in (("code", True), ("business", True), ("off", False), (None, False)):
        config = configured(office={"edition": edition} if edition else {})
        assert condition(files["collabora.env.j2"]["when"], config) is on
        assert condition(quad["havora-cloud-collabora.container"]["when"], config) is on
    assert condition(notices["cloud/office/edition"]["when"], undecided)
    assert not condition(notices["cloud/office/edition"]["when"], CONFIG)
    assert notices["cloud/office/edition"]["level"] == "info"
    assert not condition(notices["cloud/edition"]["when"], CONFIG)
    assert condition(notices["cloud/edition"]["when"], configured(office={"edition": "business"}))


def test_secret_files_private():
    files = {e["template"]: e for e in META["files"]}
    for name in ("opencloud.env.j2", "collabora.env.j2", "auth.json.j2"):
        assert files[name]["mode"] == "0600" and files[name]["owner"] == "hv-cloud", name
    assert files["proxy.caddy.j2"]["dest"] == "/etc/havora/proxy.d/cloud.caddy"
    assert files["proxy.caddy.j2"]["check"] == ["/usr/sbin/havora-proxy", "check"]


def test_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    root = {"$defs": SCHEMA["$defs"], **SCHEMA["properties"]["cloud"]}
    validator = jsonschema.Draft202012Validator(root)
    good = [{}, {"office": {"edition": "code"}}, {"admin_groups": ["IT"], "user_groups": ["Cloud"]},
            {"edition": "enterprise", "enterprise": {"image": "reg.example/oc/ee:7.2",
                                                     "registry": {"username": "u", "password": "secret:x"}}},
            {"office": {"edition": "business", "business": {"image": "reg.example/co/online:25.04"}}}]
    for g in good:
        assert not list(validator.iter_errors(g)), g
    bad = [{"edition": "enterprise"}, {"office": {"edition": "business"}}, {"office": {"edition": "ja"}},
           {"admin_groups": []}, {"user_groups": ["a\nb"]},
           {"edition": "enterprise", "enterprise": {"image": "reg.example/oc/ee:latest"}},
           {"edition": "enterprise", "enterprise": {"image": "reg.example/oc/ee"}},
           {"enterprise": {"image": "reg.example/oc/ee:7.2", "registry": {"username": "u", "password": "klar"}}},
           {"quota": 5}]
    for b in bad:
        assert list(validator.iter_errors(b)), b


def load_status():
    loader = importlib.machinery.SourceFileLoader("cloud_status", str(MODULE / "bin" / "status"))
    spec = importlib.util.spec_from_loader("cloud_status", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_status_env_and_undecided(tmp_path):
    (tmp_path / "status.env").write_text(render("status.env.j2", configured(office={})))
    out = subprocess.run([sys.executable, str(MODULE / "bin" / "status")], capture_output=True, text=True,
                         env={"HAVORA_HOME": str(tmp_path)}, timeout=60)
    assert out.returncode == 0
    lines = out.stdout.splitlines()
    # Ohne laufende Dienste: Dateiablage CRIT, Office WARN (keine Entscheidung)
    assert re.fullmatch(r'2 "Dateiablage" - nicht erreichbar: .*', lines[0])
    assert lines[1].startswith('1 "Office" - Kunde hat nicht entschieden')
    status = load_status()
    status.HOME = tmp_path
    assert status.settings()["CLOUD_HOST"] == "cloud.muster.de"


def test_status_without_env(tmp_path):
    out = subprocess.run([sys.executable, str(MODULE / "bin" / "status")], capture_output=True, text=True,
                         env={"HAVORA_HOME": str(tmp_path)}, timeout=60)
    assert out.returncode == 0 and out.stdout.startswith('3 "Dateiablage" -')


def test_package_install_paths():
    install = (ROOT / "debian" / "havora-cloud.install").read_text().split()
    assert install == ["module/*", "usr/share/havora/modules/cloud", "sbin/havora-cloud", "usr/sbin"]
    assert (ROOT / "debian" / "havora-cloud.manpages").read_text().split() == ["man/havora-cloud.8"]
    control = (ROOT / "debian" / "control").read_text()
    assert core_at_least(control, "0.138.0") and "openssl" in control


# --- Virenscan (havora-antivirus) ------------------------------------------

def antivirus_states():
    """(Konfiguration, aktiv): havora-antivirus aktiv, ohne Entscheidung, aus, nicht installiert."""
    off = copy.deepcopy(CONFIG)
    off["antivirus"]["enabled"] = False
    undecided = copy.deepcopy(CONFIG)
    del undecided["antivirus"]["enabled"]
    missing = copy.deepcopy(CONFIG)
    del missing["antivirus"]
    return [(CONFIG, True), (undecided, True), (off, False), (missing, False)]


def test_antivirus_conditions_and_notice():
    quad = {q["file"]: q for q in META["quadlets"]}
    notices = {n["path"]: n for n in META["notices"]}
    assert quad["havora-cloud-antivirus.container"]["when"] == AV_WHEN
    for config, active in antivirus_states():
        assert condition(META["groups"][0]["when"], config) is active
        assert condition(quad["havora-cloud-antivirus.container"]["when"], config) is active
        # Ohne Virenscanner nur ein Hinweis (info), die WARN kommt von havora-antivirus
        assert condition(notices["cloud/antivirus"]["when"], config) is not active
    assert notices["cloud/antivirus"]["level"] == "info"


def test_antivirus_opencloud_env_and_unit():
    for config, active in antivirus_states():
        e = environment(config=config)
        assert (e.get("POSTPROCESSING_STEPS") == "virusscan") is active
        assert not any(k.startswith("ANTIVIRUS_") for k in e)
        q, text = quadlet("havora-cloud-opencloud.container", config)
        assert ("Wants=havora-cloud-antivirus.service" in text) is active
        assert ("PublishPort=127.0.0.1:9277:9277/tcp" in text) is active
        # Der Scan läuft nie im Prozess von OpenCloud (os.Exit ohne clamd)
        assert "antivirus" not in e.get("OC_ADD_RUN_SERVICES", "")


def antivirus_env(config=None):
    q, text = quadlet("havora-cloud-antivirus.container", config)
    values = {}
    for line in re.findall(r"^Environment=(.*)$", text, re.MULTILINE):
        key, _, value = line.partition("=")
        values[key] = value
    return q, text, values


def test_antivirus_quadlet():
    q, text, e = antivirus_env()
    c, u = q["Container"], q["Unit"]
    assert c["Image"] == "registry.havora-it.de/havora-cloud/opencloud:9.1"
    assert c["Network"] == "havora-cloud-opencloud.container" and u["BindsTo"] == "havora-cloud-opencloud.service"
    assert c["User"] == "0:0" and c["PodmanArgs"] == "--group-add=keep-groups"
    assert "Volume=/run/havora-antivirus:/run/clamav\n" in text and "Volume=%h/config:/etc/opencloud:ro\n" in text
    assert "Volume=%h/data" not in text
    assert c["Exec"] == '-c "exec opencloud antivirus server"'
    assert c["HealthCmd"] == "curl -fsS -o /dev/null http://127.0.0.1:9277/readyz"
    assert e["ANTIVIRUS_SCANNER_TYPE"] == "clamav" and e["ANTIVIRUS_CLAMAV_SOCKET"] == "/run/clamav/clamd.sock"
    # Standard: Quarantäne (abort), nie freigeben
    assert e["ANTIVIRUS_INFECTED_FILE_HANDLING"] == "abort"
    assert e["ANTIVIRUS_MAX_SCAN_SIZE"] == "100MB" and e["ANTIVIRUS_MAX_SCAN_SIZE_MODE"] == "partial"
    assert e["ANTIVIRUS_DEBUG_ADDR"] == "0.0.0.0:9277" and e["ANTIVIRUS_LOG_LEVEL"] == "info"
    assert q["Service"]["MemoryMax"] == "256M"


def test_antivirus_scan_size_follows_clamd():
    """MB bei OpenCloud sind 10^6 Byte, M bei clamd (StreamMaxLength) 2^20: immer darunter."""
    for mb in (1, 25, 100, 4000):
        config = copy.deepcopy(CONFIG)
        config["antivirus"]["limits"]["max_file_size_mb"] = mb
        value = antivirus_env(config)[2]["ANTIVIRUS_MAX_SCAN_SIZE"]
        assert value == f"{mb}MB" and int(value[:-2]) * 10**6 < mb * 2**20


def test_antivirus_infected_files():
    config = configured(antivirus={"infected_files": "delete"})
    assert antivirus_env(config)[2]["ANTIVIRUS_INFECTED_FILE_HANDLING"] == "delete"
    root = {"$defs": SCHEMA["$defs"], **SCHEMA["properties"]["cloud"]}
    validator = jsonschema.Draft202012Validator(root)
    prop = SCHEMA["properties"]["cloud"]["properties"]["antivirus"]
    assert prop["properties"]["infected_files"]["default"] == "abort"
    assert prop["properties"]["quarantine_days"]["default"] == 30
    for good in ({"antivirus": {}}, {"antivirus": {"infected_files": "delete"}},
                 {"antivirus": {"infected_files": "abort", "quarantine_days": 1}},
                 {"antivirus": {"quarantine_days": 365}}):
        assert not list(validator.iter_errors(good)), good
    for bad in ({"antivirus": {"infected_files": "continue"}}, {"antivirus": {"enabled": False}},
                {"antivirus": {"quarantine_days": 0}}, {"antivirus": {"quarantine_days": "30"}},
                {"antivirus": {"quarantine_days": 366}}):
        assert list(validator.iter_errors(bad)), bad


def test_quarantine_days_in_status_env():
    values = dict(line.split("=", 1) for line in render("status.env.j2").splitlines() if "=" in line
                  and not line.startswith("#"))
    assert values["INFECTED_FILES"] == "abort" and values["QUARANTINE_DAYS"] == "30"
    values = dict(line.split("=", 1) for line in render("status.env.j2", configured(
        antivirus={"quarantine_days": 7})).splitlines() if "=" in line and not line.startswith("#"))
    assert values["QUARANTINE_DAYS"] == "7"


def test_quarantine_timer():
    assert META["enable"] == ["havora-cloud-quarantine.timer", "havora-cloud-sync.timer"]
    timer = (ROOT / "debian" / "havora-cloud.havora-cloud-quarantine.timer").read_text()
    service = (ROOT / "debian" / "havora-cloud.havora-cloud-quarantine.service").read_text()
    assert "OnCalendar=daily" in timer and "Persistent=true" in timer
    assert "Unit=havora-cloud-quarantine.service" in timer
    assert "ExecStart=/usr/sbin/havora-cloud quarantine expire" in service
    assert "ConditionPathIsMountPoint=/srv/hv/cloud/data" in service
    rules = (ROOT / "debian" / "rules").read_text()
    assert "--name=havora-cloud-quarantine --no-enable --no-start" in rules


def test_status_antivirus(tmp_path):
    status = load_status()
    status.HOME = tmp_path
    for config, active in antivirus_states():
        (tmp_path / "status.env").write_text(render("status.env.j2", config))
        s = status.settings()
        assert s["ANTIVIRUS"] == ("on" if active else "off") and s["INFECTED_FILES"] == "abort"
    out = subprocess.run([sys.executable, str(MODULE / "bin" / "status")], capture_output=True, text=True,
                         env={"HAVORA_HOME": str(tmp_path)}, timeout=60)
    assert out.stdout.splitlines()[-3].startswith('0 "Virenscan Dateiablage" - aus: havora-antivirus nicht aktiv')
    (tmp_path / "status.env").write_text(render("status.env.j2", CONFIG))
    out = subprocess.run([sys.executable, str(MODULE / "bin" / "status")], capture_output=True, text=True,
                         env={"HAVORA_HOME": str(tmp_path)}, timeout=60)
    # Ohne laufenden Dienst: CRIT
    assert re.fullmatch(r'2 "Virenscan Dateiablage" - nicht erreichbar: .*', out.stdout.splitlines()[-3])
    status.get = lambda host, path, port=None, tls=False: (200, b"ok")
    assert status.antivirus(status.settings()) == (
        0, "Uploads werden über clamd (havora-antivirus) geprüft, infizierte Dateien kommen in Quarantäne")
    status.get = lambda host, path, port=None, tls=False: (503, b'{"clamd":\n "down"}')
    state, text = status.antivirus(status.settings())
    assert state == 2 and "\n" not in text and "HTTP 503" in text


# --- Web-Erweiterungen (cloud.extensions) -----------------------------------

def linked(config):
    _, text = quadlet("havora-cloud-opencloud.container", config)
    return re.search(r"for a in ([^;]*); do", text).group(1).split()


def test_extensions_schema_default_and_enum():
    ext = SCHEMA["properties"]["cloud"]["properties"]["extensions"]
    assert ext["default"] == ["drawio", "unzip", "external_sites"]
    validator = jsonschema.Draft202012Validator({"$defs": SCHEMA["$defs"], **SCHEMA["properties"]["cloud"]})
    for good in ([], ["unzip"], ["drawio", "external_sites"]):
        assert not list(validator.iter_errors({"extensions": good})), good
    # feste Auswahl: nichts nachladbar, keine Doppelten
    for bad in (["maps"], ["app-store"], ["unzip", "unzip"], "unzip", [{"url": "https://x"}]):
        assert list(validator.iter_errors({"extensions": bad})), bad


def test_extensions_linked_in_quadlet():
    assert linked(CONFIG) == EXT_DIRS
    assert linked(configured(extensions=["unzip"])) == ["unzip"]
    assert linked(configured(extensions=["drawio"])) == ["draw-io", "drawio-webapp"]
    assert linked(configured(extensions=[])) == []
    vendor = configured(edition="enterprise", enterprise={"image": "reg.example/oc/ee:7.2"})
    assert linked(vendor) == []


def test_web_yaml_without_app_store():
    web = yaml.safe_load(render("web.yaml.j2"))
    apps = web["web"]["config"]["apps"]
    # Vorgabe von OpenCloud 7.2 (services/web defaultconfig.go) ohne app-store;
    # rclone-crypt aus der Vorgabe von 9.1 nicht (offene Entscheidung)
    assert apps == ["files", "search", "text-editor", "pdf-viewer", "external", "admin-settings", "epub-reader",
                    "preview"]


def test_apps_yaml_drawio_local():
    apps = yaml.safe_load(render("apps.yaml.j2"))
    assert apps["draw-io"]["config"] == {"url": "https://draw.muster.de", "theme": "minimal"}
    assert "diagrams.net" not in json.dumps(apps)
    override = configured()
    override["domain"]["hostnames"] = {"draw": "zeichnen"}
    assert yaml.safe_load(render("apps.yaml.j2", override))["draw-io"]["config"]["url"] == "https://zeichnen.muster.de"


def test_apps_yaml_external_sites_only_active_modules():
    sites = yaml.safe_load(render("apps.yaml.j2"))["external-sites"]["config"]["sites"]
    assert sites == []
    config = copy.deepcopy(CONFIG)
    config.update(mail={}, chat={}, vault={})
    sites = yaml.safe_load(render("apps.yaml.j2", config))["external-sites"]["config"]["sites"]
    assert [(s["name"], s["url"]) for s in sites] == [("Webmail", "https://webmail.muster.de/"),
                                                        ("Chat", "https://chat.muster.de/"),
                                                        ("Passwörter", "https://vault.muster.de/")]
    assert all(s["target"] == "external" and s["icon"] and s["color"].startswith("#") for s in sites)
    config.pop("chat")
    config["cloud"]["language"] = "en"
    sites = yaml.safe_load(render("apps.yaml.j2", config))["external-sites"]["config"]["sites"]
    assert [s["name"] for s in sites] == ["Mail", "Passwords"]


def test_apps_yaml_without_extensions():
    for config in (configured(extensions=[]), configured(extensions=["unzip"]),
                   configured(edition="enterprise", enterprise={"image": "reg.example/oc/ee:7.2"})):
        assert yaml.safe_load(render("apps.yaml.j2", config)) == {}


# --- Erreichbarkeit (ADR 0042) ------------------------------------------------------


def test_exposure_declaration():
    files, office, draw = META["exposure"]
    assert files.get("default", "internal") == "internal"
    assert files["needs"] == ["cloud.office", "cloud.draw", "identity.sso"]
    for entry in META["exposure"]:
        for key in ("label", "reason") + (("if_internal",) if entry["class"] == "optional" else ()):
            assert entry[key]["de"] and entry[key]["en"], (entry["id"], key)
        assert "ports" not in entry
    # F5: Folge bei intern nennt die Freigabelinks
    assert "Freigabelinks an Externe gehen dann nicht" in files["if_internal"]["de"]
    # office nur mit Collabora, draw nur mit der Erweiterung (Community)
    assert condition(office["when"], CONFIG) and not condition(office["when"], configured(office={}))
    assert not condition(office["when"], configured(office={"edition": "off"}))
    assert condition(draw["when"], CONFIG) and not condition(draw["when"], configured(extensions=["unzip"]))
    assert not condition(draw["when"], configured(edition="enterprise"))


def core_state(config):
    """Wirksamer Stand mit dem echten havora-core (HAVORA_CORE_SRC, >= 0.109.0)."""
    import shutil
    import tempfile
    exposure = pytest.importorskip("havora.exposure")
    from havora.modules import load_modules
    work = Path(tempfile.mkdtemp())
    try:
        shutil.copytree(MODULE, work / "cloud")
        state = exposure.compute(copy.deepcopy(config), load_modules(work))
    finally:
        shutil.rmtree(work)
    return {k: v["visibility"] for k, v in state["services"].items()}, \
        {k: v["visibility"] for k, v in state["labels"].items()}


def test_exposure_with_core():
    services, labels = core_state(CONFIG)
    assert services == {"cloud.files": "internal", "cloud.office": "internal", "cloud.draw": "internal"}
    assert labels == {"cloud": "internal", "office": "internal", "draw": "internal"}
    # exposure set cloud.files public öffnet cloud, office und draw
    services, labels = core_state(public())
    assert set(services.values()) == {"public"} and set(labels.values()) == {"public"}
    # Ohne Collabora bzw. Erweiterung keine Namen office bzw. draw (kein DNS-Eintrag)
    services, labels = core_state(public(configured(office={}, extensions=["unzip"])))
    assert services == {"cloud.files": "public"} and labels == {"cloud": "public"}


def test_module_lint_with_core():
    modules = pytest.importorskip("havora.modules")
    assert modules.lint_module(MODULE) == []


def test_reindex_hook_after_upgrade_to_91():
    """Umstieg 7.2 → 9.1: Suchindex neu aufbauen, solange der alte Index (search/bleve) da ist und die Marke fehlt."""
    hook = META["hooks"]["apply"]
    assert hook["run"] == "bin/reindex"
    assert (MODULE / "bin" / "reindex").stat().st_mode & 0o111

    def when(files, config=None):
        e = env(MODULE, config or CONFIG)
        e.globals["exists"] = lambda pattern: pattern in files
        return bool(e.compile_expression(hook["when"])())

    old, mark = "/srv/hv/cloud/state/search/bleve", "/srv/hv/cloud/state/search/.havora-reindex-9.1"
    assert when({old})
    assert not when(set()), "Neuinstallation: kein alter Index"
    assert not when({old, mark}), "nach dem Neuaufbau: Marke da"
    assert not when({old}, configured(edition="enterprise", enterprise={"image": "reg.example/oc/ee:9.1"}))


def test_reindex_script(tmp_path):
    """bin/reindex: wartet auf OpenCloud, stößt den Neuaufbau an, setzt die Marke; Fehler → Exit-Code 1."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "log"
    # Platzhalter für systemctl, systemd-run, install, chown: protokollieren nur
    for name, body in {
        "systemctl": 'echo "systemctl $*" >>"$LOG"; case "$*" in *reindex*) exit "${RUNNING:-3}" ;; esac',
        "systemd-run": 'echo "systemd-run $*" >>"$LOG"; exit "${RC:-0}"',
        "install": 'shift 5; mkdir -p "$1"',
        "chown": "true",
    }.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    home = tmp_path / "home"
    environ = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HAVORA_HOME": str(home), "LOG": str(log)}
    run = subprocess.run([str(MODULE / "bin" / "reindex")], env=environ, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    text = log.read_text()
    assert "systemctl --user -M hv-cloud@ is-active -q havora-cloud-opencloud.service" in text
    assert ("systemd-run --user -M hv-cloud@ --unit=havora-cloud-reindex --collect --quiet" in text
            and "podman exec havora-cloud-opencloud opencloud search index --all-spaces --force-rescan --insecure"
            in text)
    assert (home / "state" / "search" / ".havora-reindex-9.1").read_text().startswith("20")
    (home / "state" / "search" / ".havora-reindex-9.1").unlink()
    run = subprocess.run([str(MODULE / "bin" / "reindex")], env=dict(environ, RC="1"), capture_output=True,
                         text=True)
    assert run.returncode == 1 and "nicht gestartet" in run.stderr
    assert not (home / "state" / "search" / ".havora-reindex-9.1").exists()
    # läuft schon: nicht noch einmal starten, Marke setzen
    log.write_text("")
    run = subprocess.run([str(MODULE / "bin" / "reindex")], env=dict(environ, RUNNING="0"), capture_output=True,
                         text=True)
    assert run.returncode == 0 and "systemd-run" not in log.read_text()
    assert (home / "state" / "search" / ".havora-reindex-9.1").exists()


def test_sync_unit_retries_with_backoff_without_start_limit():
    """Abgleich (Timer): Wiederholung mit wachsendem Abstand, ohne Startlimit (freehold-chat#32).

    Bei der Ersteinrichtung startet der Timer den Abgleich, bevor Samba und
    die Anwendung bereit sind; mit Startlimit stand die Unit danach auf
    failed (start-limit-hit), ohne Restart bis zum nächsten Timer-Lauf."""
    lines = [line.strip() for line in (ROOT / "debian" / "havora-cloud.havora-cloud-sync.service").read_text().splitlines()
             if line.strip() and not line.startswith("#")]
    assert "StartLimitIntervalSec=0" in lines
    assert not [line for line in lines if line.startswith("StartLimitBurst=")]
    for wanted in ("Type=oneshot", "Restart=on-failure", "RestartSec=30s", "RestartSteps=6",
                   "RestartMaxDelaySec=15min"):
        assert wanted in lines, wanted
    timer = (ROOT / "debian" / "havora-cloud.havora-cloud-sync.timer").read_text()
    assert "OnUnitActiveSec=15min" in timer and "WantedBy=timers.target" in timer
