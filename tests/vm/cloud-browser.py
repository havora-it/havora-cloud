#!/usr/bin/python3
"""Web-Erweiterungen im echten Browser (headless Chromium über Selenium) auf
dem Testserver: Anmeldung über Authelia (Sitzung aus dem Python-Ablauf von
cloud-e2e.py), draw.io-Diagramm öffnen, ändern, speichern und wieder öffnen,
ZIP-Archiv mit der Erweiterung unzip entpacken. Alle Anfragen des Browsers
(auch aus dem iframe von draw.io) gehen nur an eigene Adressen; keine
CSP-Meldung zu fremden Adressen.

Braucht chromium, chromium-driver und python3-selenium (Debian). Aufruf auf
dem Testserver als root: CLOUD_ADDR=127.0.0.1 python3 cloud-browser.py <nutzer>
"""
import base64
import importlib.util
import io
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
import zipfile
import zlib

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys

spec = importlib.util.spec_from_file_location("cloud_e2e", "/root/cloud-e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)
identity, host, fail, webdav = e2e.identity, e2e.host, e2e.fail, e2e.webdav

DIAGRAM = "e2e-diagramm.drawio"
ARCHIVE = "e2e-archiv.zip"
MARK = "HavoraTest" + secrets.token_hex(3)
START = ('<mxfile><diagram id="e2e" name="Seite-1"><mxGraphModel><root><mxCell id="0"/>'
         '<mxCell id="1" parent="0"/><mxCell id="2" value="Start" style="rounded=1;whiteSpace=wrap;html=1;" '
         'vertex="1" parent="1"><mxGeometry x="40" y="40" width="160" height="60" as="geometry"/></mxCell>'
         '</root></mxGraphModel></diagram></mxfile>')
REQUESTS, CONSOLE = [], []


def driver():
    o = webdriver.ChromeOptions()
    addr = os.environ.get("CLOUD_ADDR", "127.0.0.1")
    for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--window-size=1400,1000",
              f"--host-resolver-rules=MAP *.{identity.domain()} {addr}, EXCLUDE localhost",
              "--ignore-certificate-errors", "--lang=de-DE",
              # Anfragen des iframes (draw.<domain>) im selben Protokoll
              "--disable-features=IsolateOrigins,site-per-process", "--disable-site-isolation-trials",
              # Chromium selbst soll nichts nachladen (Updates, Vorschläge)
              "--disable-background-networking", "--disable-component-update", "--no-first-run",
              "--disable-sync", "--disable-default-apps", "--disable-domain-reliability"):
        o.add_argument(a)
    o.binary_location = "/usr/bin/chromium"
    o.set_capability("goog:loggingPrefs", {"performance": "ALL", "browser": "ALL"})
    return webdriver.Chrome(options=o, service=Service("/usr/bin/chromedriver"))


def drain(d):
    for entry in d.get_log("performance"):
        msg = json.loads(entry["message"])["message"]
        if msg["method"] == "Network.requestWillBeSent":
            REQUESTS.append(msg["params"]["request"]["url"])
        elif msg["method"] == "Network.webSocketCreated":
            REQUESTS.append(msg["params"]["url"])
    CONSOLE.extend(d.get_log("browser"))


def wait(fn, seconds, what, d=None):
    end = time.time() + seconds
    last = None
    while time.time() < end:
        try:
            r = fn()
            if r:
                return r
        except Exception as e:  # Element noch nicht da, iframe lädt
            last = e
        time.sleep(1)
    if d is not None:
        d.save_screenshot(f"/root/cloud-browser-{re.sub('[^a-z]+', '-', what.lower())[:30]}.png")
    fail(f"Zeitüberschreitung: {what} ({type(last).__name__ if last else 'kein Ergebnis'})")


def drawio_xml(data):
    """Diagramm aus der Datei; draw.io speichert je nach Einstellung komprimiert (deflate, base64, URL-kodiert)."""
    text = data.decode()
    m = re.search(r"<diagram[^>]*>([^<]+)</diagram>", text)
    if m:
        raw = base64.b64decode(m.group(1))
        text += urllib.parse.unquote(zlib.decompress(raw, -15).decode())
    return text


def authelia_cookies(user):
    sso = f"https://{host('sso')}"
    b = e2e.Browser()
    a = b.json("POST", f"{sso}/api/firstfactor", {"username": user, "password": identity.state()["users"][user],
                                                   "keepMeLoggedIn": False})
    if a.get("status") != "OK":
        fail(f"Authelia, erster Faktor: {a}")
    a = b.json("POST", f"{sso}/api/secondfactor/totp", {"token": identity.fresh_totp(identity.state()[f"totp_{user}"])})
    if a.get("status") != "OK":
        fail(f"Authelia, TOTP: {a}")
    return b.cookies


def resource(d, name):
    """Eintrag in der Dateiliste; bestätigt unterwegs die Zustimmung bei Authelia (erste Anmeldung im Browser)."""
    for button in d.find_elements(By.ID, "openid-consent-accept") + d.find_elements(
            By.XPATH, "//button[normalize-space()='Accept' or normalize-space()='ACCEPT' or "
                      "normalize-space()='Akzeptieren' or normalize-space()='AKZEPTIEREN']"):
        if button.is_displayed():
            button.click()
            print("OK Zustimmung bei Authelia im Browser bestätigt")
            return None
    return d.find_element(By.CSS_SELECTOR, f'[data-test-resource-name="{name}"]')


def open_file(d, name):
    d.get(f"https://{host('cloud')}/")
    el = wait(lambda: resource(d, name), 180, f"{name} in der Dateiliste", d)
    el.click()


def editor_frame(d):
    frame = wait(lambda: d.find_element(By.ID, "drawio-editor"), 90, "iframe von draw.io", d)
    if not frame.get_attribute("src").startswith(f"https://{host('draw')}/?"):
        fail(f"draw.io aus {frame.get_attribute('src')[:80]}, erwartet https://{host('draw')}/")
    d.switch_to.frame(frame)
    return frame


def main(user="e2e-bert"):
    b, _ = e2e.login(user)
    for name, body in ((DIAGRAM, START.encode()), (ARCHIVE, None)):
        if body is None:
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as z:
                z.writestr("hallo.txt", "Hallo aus dem Archiv " + MARK)
                z.writestr("ordner/zwei.txt", "zweite Datei")
            body = out.getvalue()
        webdav(b, "DELETE", name)
        status, _, data = webdav(b, "PUT", name, body)
        if status not in (201, 204):
            fail(f"PUT {name}: HTTP {status} {data[:200]!r}")
        if e2e.wait_ready(b, name)[0] != 200:
            fail(f"{name} nicht abrufbar")
    webdav(b, "DELETE", "e2e-archiv")
    cookies = authelia_cookies(user)

    d = driver()
    try:
        d.get(f"https://{host('sso')}/api/health")
        for k, v in cookies.items():
            d.add_cookie({"name": k, "value": v, "path": "/", "secure": True})
        t = time.time()
        open_file(d, DIAGRAM)
        print(f"OK Anmeldung über Authelia im Browser, Dateiliste ({time.time() - t:.1f} s)")
        # Erweiterungen in der Oberfläche: draw-io öffnet .drawio
        t = time.time()
        editor_frame(d)
        wait(lambda: "Start" in d.page_source and d.find_elements(By.CSS_SELECTOR, ".geDiagramContainer"), 120,
             "Diagramm in draw.io", d)
        print(f"OK {DIAGRAM} in draw.io von https://{host('draw')}/ geöffnet ({time.time() - t:.1f} s)")
        canvas = d.find_element(By.CSS_SELECTOR, ".geDiagramContainer")
        ActionChains(d).move_to_element_with_offset(canvas, 5, 5).click().perform()
        keys = ActionChains(d)
        keys.key_down(Keys.CONTROL).send_keys("a").key_up(Keys.CONTROL).perform()
        time.sleep(0.5)
        ActionChains(d).send_keys(Keys.ENTER).perform()
        time.sleep(0.5)
        ActionChains(d).key_down(Keys.CONTROL).send_keys("a").key_up(Keys.CONTROL).send_keys(MARK).perform()
        ActionChains(d).key_down(Keys.CONTROL).send_keys(Keys.ENTER).key_up(Keys.CONTROL).perform()
        time.sleep(1)
        wait(lambda: MARK in d.page_source, 20, "Text im Editor geändert", d)
        ActionChains(d).key_down(Keys.CONTROL).send_keys("s").key_up(Keys.CONTROL).perform()
        d.switch_to.default_content()
        saved = wait(lambda: MARK in drawio_xml(webdav(b, "GET", DIAGRAM)[2]), 60, "Diagramm gespeichert", d)
        print(f"OK Diagramm in draw.io geändert, mit Strg+S gespeichert (WebDAV enthält „{MARK}“)" if saved else "")
        drain(d)
        # wieder öffnen
        open_file(d, DIAGRAM)
        editor_frame(d)
        wait(lambda: MARK in d.page_source, 120, "gespeichertes Diagramm wieder geöffnet", d)
        d.switch_to.default_content()
        print("OK Diagramm wieder geöffnet, Änderung ist da")
        drain(d)
        # unzip: Kontextmenü „Hier entpacken“
        d.get(f"https://{host('cloud')}/")
        row = wait(lambda: resource(d, ARCHIVE), 120, f"{ARCHIVE} in der Dateiliste", d)
        ActionChains(d).context_click(row).perform()
        item = wait(lambda: [e for e in d.find_elements(By.CSS_SELECTOR, ".action-menu-item")
                             if re.search(r"ntpacken|Extract", e.text) and e.is_displayed()], 30,
                    "Aktion Hier entpacken im Kontextmenü", d)[0]
        label = item.text.strip()
        item.click()
        got = wait(lambda: e2e.wait_ready(b, "e2e-archiv/hallo.txt", 5)[1] if webdav(
            b, "GET", "e2e-archiv/hallo.txt")[0] == 200 else None, 90, "entpackte Datei", d)
        if MARK.encode() not in got or webdav(b, "GET", "e2e-archiv/ordner/zwei.txt")[0] != 200:
            fail("entpackte Dateien unvollständig")
        print(f"OK {ARCHIVE} mit „{label}“ entpackt: e2e-archiv/hallo.txt, e2e-archiv/ordner/zwei.txt")
        time.sleep(3)
        drain(d)
    finally:
        d.quit()

    own = {host(n) for n in ("cloud", "draw", "sso")}
    hosts = sorted({urllib.parse.urlsplit(u).hostname or urllib.parse.urlsplit(u).scheme + ":" for u in REQUESTS})
    foreign = sorted({u for u in REQUESTS if urllib.parse.urlsplit(u).scheme in ("http", "https", "ws", "wss")
                      and urllib.parse.urlsplit(u).hostname not in own})
    csp = [c["message"] for c in CONSOLE if "Content Security Policy" in c["message"] or "Refused to" in c["message"]]
    csp_foreign = [m for m in csp if any(urllib.parse.urlsplit(u).hostname not in own
                                         for u in re.findall(r"https?://[^\s'\"]+", m))]
    print(f"MESSUNG Browser: {len(REQUESTS)} Anfragen an {', '.join(hosts)}")
    for m in csp[:10]:
        print("       CSP:", m[:240])
    if foreign:
        fail(f"Anfragen an fremde Adressen: {foreign[:10]}")
    if csp_foreign:
        fail(f"CSP-Meldungen zu fremden Adressen: {csp_foreign[:5]}")
    print(f"OK Browser lädt nur von {', '.join(sorted(own))} ({len(REQUESTS)} Anfragen, auch aus dem iframe), "
          f"keine CSP-Meldung zu fremden Adressen ({len(csp)} CSP-Meldungen insgesamt)")


if __name__ == "__main__":
    main(*sys.argv[1:])
