# havora-cloud

Repo `freehold-cloud` (interner Codename, siehe `freehold-docs/architektur/repos.md`).

Dateiablage und Office im Browser von Havora Workspace, Modul `cloud` für `havora` (optional: `havora module enable cloud`). Grundlage sind OpenCloud (Image `havora-cloud/opencloud`) und Collabora Online (Image `havora-cloud/collabora`, Collabora Online Development Edition) aus `freehold-images`. Collabora ist ein unveränderter Spiegel. `havora-cloud/opencloud` ist ab havora-cloud 0.9.0 kein reiner Spiegel mehr: Es baut auf dem Upstream-Image (per Digest, OpenCloud selbst unverändert) und bringt zusätzlich die Web-Erweiterungen draw-io, unzip und external-sites sowie draw.io als statische Dateien mit, alles per SHA-256 geprüft und von Havora signiert (siehe „Web-Erweiterungen“). Prototyp nach ADR 0024 (Dateien und Office: OpenCloud + Collabora, jeweils Community- und Bezahlfassung). „OpenCloud“ und „Collabora Online“ sind Marken ihrer Hersteller; havora-cloud ist von keinem der beiden.

Stand 0.3.0:
- OpenCloud läuft rootless im Container `havora-cloud-opencloud`, Collabora in `havora-cloud-collabora`, beide beim Dienstnutzer `hv-cloud`, nur auf `127.0.0.1:9200` bzw. `127.0.0.1:9980`.
- Unter `cloud.<domain>` (Dateiablage), `office.<domain>` (Collabora) und `draw.<domain>` (draw.io, nur mit der Erweiterung) über havora-proxy. Standard **intern** (WireGuard, internes Netz), siehe „Erreichbarkeit“.
- Anmeldung nur per SSO über Authelia (havora-identity, 2FA Pflicht). Kein lokales Konto, kein Admin-Konto in OpenCloud, keine Anmeldung mit Passwort (WebDAV nur mit Token).
- Konten entstehen bei der ersten Anmeldung eines AD-Nutzers aus den Claims, Rollen kommen aus seinen AD-Gruppen.
- **Gesperrte AD-Konten** (ADR 0034, A7/A8): Authelia lässt ein gesperrtes Konto nicht mehr an; App-Tokens (WebDAV, Sync mit Token) prüft OpenCloud aber nicht gegen das AD. `bin/sync` (`havora-cloud-sync.timer`, alle 15 min, root) liest die Nutzerkonten aus dem AD und löscht für jedes gesperrte Konto alle App-Tokens: `opencloud auth-app create --user-name <name> --expiration 5m` im Container (die CLI stellt mit dem Dienstkonto von OpenCloud ein kurzlebiges Token für den Nutzer aus, ein Admin-Konto braucht es nicht), damit `GET`/`DELETE /auth-app/tokens` über 127.0.0.1:9200, das eigene Token zuletzt. Gesperrte Konten prüft der Abgleich 24 Stunden lang bei jedem Lauf (`/var/lib/havora-cloud/disabled.json`, root 0700; bis 0.6.1 unter `/srv/hv/cloud/.sync`, das der erste Lauf nach dem Update übernimmt – nur Dateien von root ohne Symlinks, sonst Neuabgleich – und entfernt), danach nicht mehr; eine erneute Sperre nach Freigabe beginnt von vorn. Gelöschte Tokens kommen nach einer Freigabe nicht zurück. Konto, Dateien und Freigaben bleiben unverändert. Sitzungen im Browser und in den Apps hängen an Authelia (Access-Token, Refresh-Token); das Konto selbst sperrt der Abgleich nicht (`accountEnabled` bräuchte ein Admin-Konto in OpenCloud, offen). Ergebnis in `/var/lib/havora-cloud/state.json`, Dienst „Dateiablage Abgleich“ in `havora status`.
- Collabora öffnet Dokumente per WOPI nur aus der Dateiablage; Admin-Konsole, Metriken und REST-Schnittstellen am Proxy gesperrt.
- Belegt-Prüfungen vor einem Neustart (ADR 0058): Collabora wartet auf offene Dokumente (`bin/busy-documents`, `kit_assigned_count` aus `/cool/getMetrics` über 127.0.0.1:9980, Anmeldung `havora-busy` mit dem Secret `cloud_collabora_metrics`; dafür ist die Admin-Schnittstelle von coolwsd an, nach außen gesperrt), OpenCloud auf Zugriffe der letzten 10 min (`caddy-activity`).
- Neue Uploads prüft clamd von havora-antivirus, solange es aktiv ist (Container `havora-cloud-antivirus`); infizierte Dateien kommen in Quarantäne (`havora-cloud quarantine`, nach 30 Tagen verworfen).

## Was `havora apply` einrichtet

| Was | Wo |
|---|---|
| Home von `hv-cloud`: Umgebungen, Konfiguration von OpenCloud (`config/opencloud.yaml` mit den Dienst-Secrets aus `opencloud init`, `config/proxy.yaml` Rollen, `config/csp.yaml`, `config/web.yaml` eingebaute Apps, `config/apps.yaml` Web-Erweiterungen), Proof-Key von Collabora, Podman-Speicher | `<pool>/hv/cloud` → `/srv/hv/cloud` |
| Dateien der Nutzer und Spaces (Treiber `posix`: echte Dateien, Metadaten in xattrs) | `<pool>/hv/cloud/data` (recordsize 1M) → `/data` |
| Zustand ohne Dateien: Konten und Gruppen (internes Verzeichnis), Ereignisse (NATS), Metadaten-Speicher, Suchindex | `<pool>/hv/cloud/state` (recordsize 16K) → `/var/lib/opencloud` |
| Vorschaubilder (Wegwerfdaten: ohne Update-Snapshots, `com.sun:auto-snapshot=false`, und ohne Replikation, `bashclub:zsync=false`) | `<pool>/hv/cloud/cache` → `/cache` |
| Einstellungen als Umgebung (0600, enthält das SMTP-Passwort) | `/srv/hv/cloud/opencloud.env`, `/srv/hv/cloud/collabora.env` |
| Quadlets | `/etc/containers/systemd/users/<UID>/havora-cloud-{opencloud,collabora,antivirus}.container` |
| `hv-cloud` in der Gruppe `hv-av-scan` (Socket von clamd; nur mit aktivem havora-antivirus, havora-core ≥ 0.10.2) | `/etc/group` |
| Routen bei havora-proxy | `/etc/havora/proxy.d/cloud.caddy` |
| Öffentliche OIDC-Clients `opencloud-web`, `-desktop`, `-android`, `-ios` (ohne Secret, PKCE; havora-core ≥ 0.10.1, havora-identity ≥ 0.7.0) | Konfiguration von havora-identity |
| Refresh-Token der Apps (`-desktop`, `-android`, `-ios`) 90 Tage gleitend statt 90 min (`lifespans`, ab 0.10.0; havora-core ≥ 0.121.0, wirksam mit havora-identity ≥ 0.45.0) | Konfiguration von havora-identity |
| Anmeldung an der Registry des Herstellers (nur Bezahlfassungen) | `/srv/hv/cloud/.config/containers/auth.json` (0600) |
| Dienste in `havora status`: „Dateiablage“, „Office“, „Office in der Dateiablage“, „Virenscan Dateiablage“, „Quarantäne Dateiablage“ | `module/bin/status`, Adressen aus `/srv/hv/cloud/status.env` |
| Timer `havora-cloud-quarantine.timer` (täglich: abgelaufene Quarantäne verwerfen; aus dem Paket, aktiviert von `apply`) | `/usr/lib/systemd/system`, Befehl `/usr/sbin/havora-cloud` |

Replikation (bashclub-zsync) und Update-Snapshots erfassen `cloud`, `cloud/data` und `cloud/state` mit; `havora snapshot` legt sie atomar zusammen an.

**Container:**
- Images `registry.havora-it.de/havora-cloud/opencloud:9.1` (bis 0.12.0 `:7.2`, Umstieg siehe unten) und `…/collabora:26.04`, `AutoUpdate=registry`.
- Beide `ReadOnly=true`, `NoNewPrivileges`, `DropCapability=all`. Collabora braucht zusätzlich `SYS_CHROOT` für die Jails der Dokumente (nur im Namensraum des Dienstnutzers; die Jails selbst baut coolwsd mit Mount-Namensräumen). Upstream setzt `SYS_ADMIN` und `seccomp=unconfined`, beides ist hier nicht nötig (lokal und auf der VM geprüft).
- OpenCloud läuft als root im Container (= `hv-cloud` auf dem Host, ohne Capabilities), damit ihm die Datasets gehören; Collabora als UID 1001 des Images (ein subuid). Kein `UserNS=keep-id`: Podman kopiert dafür beim ersten Start alle Schichten des Images, bei Collabora (1,3 GB) auf ZFS über fünf Minuten (auf der VM gemessen, Start lief in den Timeout).
- Grenzen: je `MemoryHigh=1G`, `MemoryMax=1536M` (Messwerte siehe unten).
- Healthchecks `curl …/status.php` (OpenCloud) und `coolwsd --probe` (Collabora) mit `Notify=healthy`, `HealthOnFailure=kill`, `Restart=on-failure`, `RestartSec=10s`.
- **Wege über den Proxy:** OpenCloud holt die OIDC-Konfiguration von `sso.<domain>` und die WOPI-Discovery von `office.<domain>`, Collabora ruft WOPI unter `cloud.<domain>/wopi` auf. Beide erreichen dafür havora-proxy auf dem Host über `Network=pasta:--map-host-loopback,<adresse>` und `AddHost=…:<adresse>`: OpenCloud wie havora-vault mit `169.254.1.3`, Collabora mit `198.18.0.3`, weil Collabora Verbindungen zu link-local-Adressen sperrt (Schutz vor Zugriffen auf Metadaten-Dienste der Cloud-Anbieter; `198.18.0.0/15` ist für Messungen reserviert und wird nicht geroutet). Zertifikate: `/etc/ssl/certs/ca-certificates.crt` des Hosts; nach einem Wechsel der eigenen Wurzeln (`update-ca-certificates`) beide Container neu starten.
- **WOPI:** OpenCloud prüft die Unterschrift von Collabora (Proof-Key, `/srv/hv/cloud/collabora/proof_key`, beim ersten Start erzeugt); WOPI-Aufrufe ohne sie weist es auch mit gültigem Token ab. Collabora nimmt WOPI nur von `cloud.<domain>` an (`aliasgroup1`), externe Inhalte in Dokumenten nur von dort, REST-Aufrufe nur von 127.0.0.1.
- Logs ins Journal (`LogDriver=journald`, Kennungen `opencloud` und `coolwsd`).

## Erreichbarkeit (ADR 0042, ab 0.11.0)

Die Namen stehen in `module.yaml` unter `exposure`, nicht mehr unter `hostnames`:

| Dienst | Klasse | Namen | Bedingung |
|---|---|---|---|
| `cloud.files` | `optional`, Standard intern; `needs` `cloud.office`, `cloud.draw`, `identity.sso` | `cloud` | – |
| `cloud.office` | `follows` | `office` | `cloud.office.edition` ist `code` oder `business` |
| `cloud.draw` | `follows` | `draw` | Erweiterung `drawio` in `cloud.extensions`, Community-Fassung |

- Öffentlich schalten: `havora exposure set cloud.files public`. Dann sind auch `office` und `draw` (falls vorhanden) und das SSO öffentlich.
- Intern: Dateiablage, Sync-Client und Apps nur im Büro bzw. über VPN. **Freigabelinks an Externe gehen dann nicht** (ADR 0042, F5).
- Die Caddy-Blöcke nutzen `import havora-{{ visibility('…') }}`. Interne Namen stehen nicht im öffentlichen DNS; unbound beantwortet sie (Split-DNS).
- Ohne Collabora bzw. Erweiterung gibt es den Dienst nicht: kein Name im DNS-Soll, keine Site.

## Antwortdatei

```yaml
modules: {optional: [cloud]}
domain:
  primary: muster-stb.de
  hostnames: {cloud: dateien, office: buero}   # optional (Standard cloud, office)
cloud:
  edition: community             # community | enterprise (OpenCloud-Abo des Kunden)
  admin_groups: [Domain Admins]  # Rolle Admin
  space_admin_groups: []         # Rolle Space-Admin
  user_groups: [Domain Users]    # Rolle User; Standard: alle AD-Nutzer
  language: de
  log_level: warn                # error | warn | info | debug
  office:
    edition: code                # code | business | off; ohne Angabe bleibt Collabora aus
  extensions: [drawio, unzip, external_sites]   # Standard; [] = keine
  antivirus:
    infected_files: abort        # abort = Quarantäne (Standard) | delete
    quarantine_days: 30          # Aufbewahrung in Quarantäne (1–365)
```

- **Rollen:** OpenCloud vergibt die Rolle aus dem Claim `groups` von Authelia (`PROXY_ROLE_ASSIGNMENT_DRIVER=oidc`), die erste passende Gruppe gilt (Admin vor Space-Admin vor User). Wer in keiner der Gruppen ist, wird bei der Anmeldung abgewiesen. `Domain Users` steht seit havora-identity 0.7.0 für jeden AD-Nutzer im Claim (im AD die primäre Gruppe, nicht in `member`). Eine eigene Gruppe, etwa „Dateiablage“, beschränkt die Nutzung auf deren Mitglieder (Lizenzzählung bei Bezahlfassungen).
- **Konten:** entstehen bei der ersten Anmeldung (`PROXY_AUTOPROVISION_ACCOUNTS`), Name = `preferred_username` (sAMAccountName), dazu Mail, Anzeigename und Gruppen aus den Claims. Kolleginnen, die sich noch nie angemeldet haben, findet die Freigabe-Suche noch nicht (siehe Offen).
- **Apps:** Desktop-, Android- und iOS-App holen Client-ID und Scopes (mit `groups`) per WebFinger; die Desktop-App kann das ab 4.0, ältere Apps nutzen feste Client-IDs, die hier nicht eingetragen sind.
- **Öffentliche Links** nur mit Passwort.
- **Benachrichtigungen per Mail** über `smtp()` von havora-core (≥ 0.13.2), Absender „Dateiablage <`smtp.sender`>“ bzw. `smtp.senders.cloud`: Ist havora-mail aktiv, über das lokale Stalwart (Submission `mail.<domain>:4587` über 127.0.0.1, `AddHost` im Container, Konto `havora-smtp-cloud` mit App-Passwort, DKIM durch Stalwart), sonst direkt über den Abschnitt `smtp` der Antwortdatei. Ohne beides keine Mails; `validate` und `status` warnen (`smtp`). Das frühere Feld `cloud.smtp` gibt es nicht mehr (`validate` meldet einen Fehler).

### Editionen (Lizenznehmer ist der Kunde, ADR 0024)

| Schalter | Community (Standard) | Bezahlfassung |
|---|---|---|
| `cloud.edition` | `community`: OpenCloud aus `registry.havora-it.de` | `enterprise`: `cloud.enterprise.image` (Image des Herstellers mit Tag auf der Linie) und `cloud.enterprise.registry` (`username`, `password: secret:…`) |
| `cloud.office.edition` | `code`: Collabora Online Development Edition, laut Hersteller nicht für den Produktivbetrieb empfohlen; die Angabe ist die Bestätigung des Kunden (Typ B) | `business`: `cloud.office.business.image` und `.registry` |

Bezahlfassungen werden nicht gespiegelt und nicht von Havora signiert; der Server zieht sie mit den Zugangsdaten des Kunden direkt vom Hersteller (`auth.json` von podman). Wechsel ohne Datenmigration: Daten und Konfiguration bleiben, nur das Image wechselt. **Ungetestet**, bis ein Test-Schlüssel der Hersteller vorliegt: welches Image und welche Registry OpenCloud bzw. Collabora ausliefern, ob ein Lizenzschlüssel zusätzlich in die Konfiguration muss (Collabora: Bauanleitung mit Kundenschlüssel; OpenCloud: Funktionen der Stufen Professional/Premium). Die Felder sind darauf vorbereitet, ein Schlüsselfeld kommt mit der Herstellerangabe dazu.

## Web-Erweiterungen (`cloud.extensions`)

Entscheidung Thorsten 2026-11-10. Die Erweiterungen kommen fest aus dem Image `havora-cloud/opencloud` (`/usr/share/havora/web-apps`, Versionen und Prüfsummen in `images.yaml` von freehold-images); zur Laufzeit lässt sich nichts nachladen, die Auswahl ist eine feste Liste:

| Wert | Erweiterung | Was | Fremde Dienste |
|---|---|---|---|
| `drawio` | draw-io 2.2.1 (Fassung für Web 8) | `.drawio`-Diagramme anlegen und bearbeiten, `.vsdx` importieren | keine: draw.io (jgraph/drawio, statisch) kommt aus demselben Image und läuft unter `draw.<domain>` |
| `unzip` | unzip 2.2.3 | ZIP-Archive im Browser in den Ordner entpacken (entpackte Dateien sind normale Uploads und laufen durch den Virenscan) | keine |
| `external_sites` | external-sites 2.2.0 | App-Menü mit Links (neuer Tab) zu Webmail, Chat und Passwörtern, nur für aktive Module (`module_active`) | keine |

- **Welche geladen werden:** Das Quadlet legt beim Start unter `/tmp/web-apps` Verweise auf die gewählten Verzeichnisse an und setzt `WEB_ASSET_APPS_PATH` darauf. `disabled` in `apps.yaml` wirkt in OpenCloud 7.2.4 und 9.1.1 nicht: `apps.go` übernimmt danach `disabled` aus der `config.json` des App-Verzeichnisses, auch wenn es keine gibt, also immer `false` (im Kurztest von freehold-images bestätigt).
- **Einstellungen:** `config/apps.yaml` (draw.io-Adresse, Links), `config/web.yaml` (eingebaute Apps ohne `app-store`: der lädt seinen Katalog von GitHub, die CSP sperrt das).
- **draw.io lokal:** Die Erweiterung bettet draw.io im iframe ein und prüft dabei, dass Nachrichten genau vom Origin aus `config.url` kommen. Ein Pfad unter `cloud.<domain>` geht deshalb nicht; draw.io bekommt den eigenen Namen `draw.<domain>` (übersteuerbar mit `domain.hostnames.draw`). Das hält den großen Code von draw.io zugleich aus dem Origin der Dateiablage heraus. havora-proxy schreibt jeden Pfad auf `/assets/apps/drawio-webapp/…` um und reicht ihn an OpenCloud (127.0.0.1:9200), das die Dateien aus dem Image ausliefert: kein eigener Container, keine Anmeldung (nur Programmcode, das Diagramm kommt per postMessage aus der Dateiablage), nur GET/HEAD. Eigene CSP: alles nur vom eigenen Origin, einbettbar nur von `cloud.<domain>`. Die CSP der Dateiablage erlaubt `frame-src https://draw.<domain>/`. Nach ADR 0042 folgt `draw` der Dateiablage (`follows`).
- **draw.io ohne Server:** Ohne den Java-Teil von draw.io (aus dem Image entfernt) fehlen Import über URL (Proxy), PDF-Export auf dem Server (PDF geht über den Druckdialog des Browsers; PNG, SVG, XML und VSDX-Import laufen im Browser), Speichern bei Google Drive, OneDrive, Dropbox, GitHub, GitLab und Trello, Fehlerberichte an draw.io. `js/PreConfig.js` ist ersetzt: kein Export-Server, keine Plugins, keine Webfonts; die Erweiterung setzt ohnehin `embed=1&stealth=1`.
- **Bezahlfassung** (`cloud.edition: enterprise`): Das Image des Herstellers hat die Erweiterungen nicht; sie bleiben aus, `draw.<domain>` entfällt.
- **Später:** Volltextsuche mit Tika (Schalter, Container), json-viewer, Karten nur mit eigenem Kacheldienst, Erweiterungen für Web 8 (Excalidraw) mit dem Wechsel der Produktionslinie.

## Umstieg von OpenCloud 7.2 auf 9.1 (ab 0.13.0)

Freigabe Thorsten 2026-11-27. OpenCloud 9.1 ist die Produktionslinie nach 7.2; laut Upgrade-Anleitung („Upgrade 9.1.x“) geht es direkt von 7.2.x, ohne 8.x. Anlass war GHSA-5j99-3p8p-vpjm (DoS am Theme-Endpoint) ohne Fix für 7.2.

- **Wie er ausrollt:** wie jedes Paket-Update. `podman auto-update` bleibt auf der Linie (`:7.2`), erst havora-cloud 0.13.0 setzt das Quadlet auf `:9.1`. unattended-upgrades installiert das Paket, `havora apply-auto` wendet es nach `updates.apply` an (Standard im Wartungsfenster) mit Snapshot `update-apply-…` über System und Daten vorher. Der Neustart von OpenCloud mit dem neuen Image ist die einzige Unterbrechung (etwa eine Minute).
- **Daten:** keine Migration der Dateien, Freigaben und Konten (posix-Treiber, Share-Manager jsoncs3 mit denselben Migrationen in 7.2 und 9.1). `config/opencloud.yaml` (aus `opencloud init`) bleibt unverändert: 9.1 startet damit, neue Schlüssel (`auth_guest.service_account`) braucht nur der Gastzugang, der aus ist. Bewusst kein `opencloud init --diff` mit Patch wie in der Anleitung: Er entfernte `thumbnails.thumbnail.transfer_secret`, das 7.2 nach einem Rückfall braucht, und brächte nur Schlüssel für den Gastzugang. Kommt der Gastzugang, ergänzt havora den Abschnitt `auth_guest` (nur hinzufügen).
- **Suchindex:** 9.1 legt einen neuen, versionierten Index an (`state/search/bleve-v5`). `hooks.apply` (`bin/reindex`) stößt nach dem Umstieg einmal `opencloud search index --all-spaces --force-rescan` an (Unit `havora-cloud-reindex` beim Dienstnutzer, Fortschritt im Journal) und setzt die Marke `state/search/.havora-reindex-9.1`. Bis der Neuaufbau durch ist, findet die Suche ältere Dateien nicht vollständig. Der alte Index `state/search/bleve` bleibt für einen Rückfall liegen und wird in einer späteren Version entfernt.
- **Vorschaubilder:** Den Cache führt jetzt der Dienst webdav (`WEBDAV_THUMBNAILS_CACHE_DIR=/cache/thumbnails/cache`); er beginnt leer. `cache/thumbnails/files` von 7.2 bleibt liegen (Wegwerfdaten, ohne Snapshot).
- **Web:** OpenCloud 9.1 bringt Web 8.2; die Erweiterungen kommen in der Fassung für Web 8 aus dem Image (freehold-images). CSP: `blob:` zusätzlich für `media-src` und `style-src` wie in der Vorgabe von 9.1. `rclone-crypt` (Tresore) aus der neuen Vorgabe ist nicht in `web.yaml` (offen).
- **Neu in 9.1, nicht eingeschaltet:** Gastzugang per Mail (`OC_ENABLE_GUEST_LINKS`), gemeinsames Bearbeiten im Texteditor (Yjs), Tresore (rclone-crypt). Jeweils offene Entscheidung.
- **Rückfall (ADR 0049, Abschnitt 3):** Die Vorversion 0.12.0 (OpenCloud 7.2.6) startet mit den Daten von 9.1; Dateien und Freigaben, auch die unter 9.1 angelegten, bleiben (Upgrade-/Downgrade-E2E). Die Datenstandsmarke steigt nicht, kein Migrationsfenster nötig.
- **Bezahlfassung:** Image und Linie wählt der Kunde (`cloud.enterprise.image`); der Hook läuft dort nicht. Beim Wechsel auf 9.x den Suchindex von Hand neu aufbauen (`podman exec havora-cloud-opencloud opencloud search index --all-spaces --force-rescan --insecure` als `hv-cloud`).

## Virenscan (havora-antivirus)

Aktiv, solange havora-antivirus läuft (`antivirus.enabled` nicht `false`); ein eigener Schalter in `cloud` ist nicht nötig. Ist es aus oder nicht installiert, läuft die Dateiablage ohne Prüfung weiter, `havora validate`/`apply` zeigen einen **Hinweis** (Stufe info, `cloud/antivirus`) und `havora status` „Virenscan Dateiablage“ mit 0 („aus“). Die eine WARN zur fehlenden Entscheidung kommt von havora-antivirus selbst.

- **Ablauf:** OpenCloud schickt jeden Upload durch die Nachbearbeitung `virusscan` (`POSTPROCESSING_STEPS`). Bis zum Ergebnis ist er in Bearbeitung und lässt sich nicht herunterladen (HTTP 425). Der Dienst `antivirus` von OpenCloud holt ihn vom Datenserver und schickt ihn per `INSTREAM` an clamd (`/run/havora-antivirus/clamd.sock`).
- **Eigener Container** `havora-cloud-antivirus` (Image von OpenCloud, `opencloud antivirus server`) im Netz von `havora-cloud-opencloud` (`Network=havora-cloud-opencloud.container`: NATS und Datenserver auf dessen `127.0.0.1`), `BindsTo=` OpenCloud, dort `Wants=`. Grund: Erreicht der Dienst clamd beim Start nicht, beendet er sich mit `os.Exit` (OpenCloud 7.2, `services/antivirus/pkg/command/server.go`); im Prozess von OpenCloud (`OC_ADD_RUN_SERVICES=antivirus`, wie in opencloud-compose) fiele damit die ganze Dateiablage aus, z. B. nach einem Neustart, solange clamd noch Signaturen lädt. So startet nur der Scan-Container neu, bis clamd antwortet.
- **Zugriff auf den Socket:** `hv-cloud` in `hv-av-scan` (module.yaml `groups`), Bind-Mount `/run/havora-antivirus:/run/clamav`, `--group-add=keep-groups` wie bei havora-mail. Nur dieser Container sieht den Socket.
- **Infizierte Dateien: Quarantäne (`abort`, Standard).** Der Upload wird nie freigegeben, siehe [Quarantäne](#quarantäne). `cloud.antivirus.infected_files: delete` löscht ihn stattdessen sofort und unwiederbringlich. Beide Male bekommt der Nutzer eine Benachrichtigung, im Journal (`CONTAINER_NAME=havora-cloud-antivirus`) stehen Datei, Nutzer, Fund und Ergebnis (`outcome abort` bzw. `delete`). `continue` (Datei mit Markierung freigeben) wird nicht angeboten.
- **clamd nicht erreichbar:** Der Scan-Container startet neu (Healthcheck `/readyz`: NATS und clamd), Uploads warten. Fehler beim Scan wiederholt OpenCloud mit wachsendem Abstand (14 Versuche, ab 5 s, zusammen knapp einen Tag) und bricht danach ab (wie `abort`). Ungeprüft wird nichts freigegeben.
- **Größe:** geprüft werden die ersten `antivirus.limits.max_file_size_mb` MB (Standard 100), größere Dateien nur bis dahin (`ANTIVIRUS_MAX_SCAN_SIZE_MODE=partial`, nicht `skip`). Die Grenze folgt `StreamMaxLength` von clamd: OpenCloud rechnet MB als 10^6 Byte, clamd M als 2^20, jeder Scan bleibt also darunter; sonst bräche clamd mit „INSTREAM size limit exceeded“ ab und der Upload hinge in den Wiederholungen. Der Scan streamt in Blöcken, der Container braucht wenig Speicher (`MemoryMax=256M`).
- **Nicht geprüft** werden Dateien, die schon vor dem Einschalten da waren (OpenCloud 7.2 kennt keinen Scan auf Anforderung), und Dateien von 0 Byte.
- **havora status** „Virenscan Dateiablage“: `127.0.0.1:9277/readyz` (PublishPort bei OpenCloud, nur Loopback); CRIT, wenn NATS oder clamd nicht erreichbar sind.

## Quarantäne

Geprüft am Quellcode von OpenCloud 7.2.4 (`services/antivirus`, `services/postprocessing`, reva `pkg/storage/pkg/decomposedfs`) und auf der VM.

**Was bei `abort` passiert:** Der Dienst antivirus meldet den Fund mit `outcome abort`. Die Nachbearbeitung endet (`PostprocessingFinished`), der Speicher gibt den Upload nicht frei: Bei einer neuen Datei entfernt er den Eintrag aus dem Space, beim Überschreiben stellt er die vorige Fassung wieder her. Inhalt und Beschreibung der Upload-Sitzung bleiben im Upload-Bereich von OpenCloud: `/srv/hv/cloud/data/uploads/<id>` (Inhalt) und `<id>.info` (JSON mit Nutzer, Ordner, Dateiname, `scanResult` = Fund, `scanDate`, `status: failed`). Der Bereich gehört zum Dataset `cloud/data` (nicht `cloud/state`, wie es in 0.2.0 hier stand). OpenCloud räumt ihn nie selbst auf (kein Ablauf der Sitzungen) und übersteht damit Neustarts. Die Nachbearbeitung merkt sich den Upload als abgeschlossen.

**Was der Nutzer sieht:** Direkt nach dem Hochladen „in Bearbeitung“ (WebDAV-GET 425), danach ist die Datei weg (404), beim Überschreiben bleibt die alte Fassung. Der Dienst userlog legt eine Benachrichtigung an (Glocke in der Web-Oberfläche, `/ocs/v2.php/apps/notifications/…`): „Virus gefunden – In <datei> wurde potenziell schädlicher Code gefunden. Das Hochladen wurde abgebrochen. Grund: <fund>“. Eine Mail verschickt OpenCloud dafür nicht (der Dienst notifications kennt das Ereignis nicht), Activity-Einträge gibt es auch keine. Desktop-Clients versuchen den Upload bei der nächsten Synchronisation womöglich erneut; jeder Versuch landet als eigener Eintrag in der Quarantäne (nicht geprüft).

**Freigeben mit Mitteln von OpenCloud geht nicht:** `opencloud postprocessing resume` übergeht abgeschlossene Uploads, `restart` (bzw. `opencloud storage-users uploads sessions --id … --restart`) startet die Nachbearbeitung samt Virenscan neu, der denselben Fund wieder abweist; bei einer neuen Datei ist zudem der Eintrag im Space schon entfernt, sodass OpenCloud die Sitzung dann verwirft. Endgültig verwerfen kann OpenCloud selbst (`opencloud storage-users uploads sessions --id <id> --clean` löscht Inhalt und Beschreibung).

**Deshalb `havora-cloud quarantine`** (`man havora-cloud`, als root), ohne eigene Kopie und ohne eigenes Dataset:

| Befehl | Wirkung |
|---|---|
| `list [--json]` | Uploads mit Fund und Status `failed`: Kurz-ID, Zeit des Funds, Nutzer, Datei (Pfad im Space), Fund |
| `show <id>` | Einzelheiten, Ablaufdatum, Pfade |
| `release <id>` | Warnung und Rückfrage (Eingabe „freigeben“, ohne Konsole nur mit `--yes`). Die Datei wird ohne erneuten Scan in den Ordner des Uploads im Space verschoben (gleiches Dataset: `rename`, Besitzer wie der Ordner, 0644, Änderungszeit des Uploads), bei belegtem Namen als „<name> (freigegeben).<endung>“; gibt es den Ordner nicht mehr, in die Wurzel des Space. Der posix-Treiber übernimmt sie beim nächsten Auflisten des Ordners (Assimilation, ohne Nachbearbeitung), spätestens beim nächsten Start von OpenCloud; erst dann ändert sich das ETag, Sync-Clients sehen sie also, sobald jemand den Ordner geöffnet hat |
| `delete <id>` | Rückfrage („verwerfen“ bzw. `--yes`), dann wie `--clean` |
| `expire` | verwirft alles, dessen Fund älter als `cloud.antivirus.quarantine_days` ist; täglich über `havora-cloud-quarantine.timer` |

Jede Freigabe und jedes Verwerfen steht im Journal: `journalctl -t havora-cloud-quarantine`. **havora status** „Quarantäne Dateiablage“: WARN mit Anzahl, Nutzern, Funden und dem Ablaufdatum des ältesten, solange etwas in Quarantäne liegt (auch bei abgeschaltetem Virenscan), sonst OK.

**Aufbewahrung 30 Tage** (`cloud.antivirus.quarantine_days`, 1–365): lang genug, dass ein Nutzer einen Fehlalarm meldet und ein Admin auch nach Urlaub oder Krankheit entscheiden kann; kürzer brächte Zeitdruck ohne Gewinn, länger nur mehr Schadsoftware auf dem Server ohne Nutzen. Echte Funde braucht niemand länger.

**Snapshots und Replikation:** Die Quarantäne liegt in `cloud/data` und damit in dessen Snapshots und in der Replikation (bashclub-zsync) wie jeder andere Upload: gespeichert, nie ausgeführt oder ausgeliefert. Nach `delete` bzw. Ablauf verschwindet sie aus älteren Snapshots erst mit deren Ablauf. Ein eigenes Dataset `cloud/quarantine` ohne Snapshots und Replikation hieße, die Sitzungen aus dem Upload-Bereich von OpenCloud zu verschieben; das ist nicht nötig, weil OpenCloud sie selbst sauber festhält.

## CrowdSec

Für OpenCloud und Collabora gibt es keine Collection im Hub (Stand 2026-10-30, gesucht nach opencloud, ocis, owncloud, collabora, wopi). Es reichen die Szenarien von havora-proxy (`crowdsecurity/caddy`, HTTP-Szenarien auf alle Zugriffe über Caddy) und von havora-identity (Fehlanmeldungen an Authelia, denn angemeldet wird nur dort). Deshalb keine eigene Erfassung des Journals. Offen: Fehlversuche bei passwortgeschützten öffentlichen Links (eigener Parser), Fehlalarme der HTTP-Szenarien bei Sync-Clients beobachten (im E2E keine Sperre).

## Bauen und testen

```
tests/run-in-container.sh                            # SUITE=trixie (Standard)
python3 tests/render.py <arbeitsbereich> <ausgabe>   # gegen das echte havora-core, identity, proxy, crowdsec
python3 ../freehold-ci/lint/quadlet-lint.py --dryrun module/quadlet
```

**`tests/ci.sh`** (auch in der Forgejo-CI): Lint (shellcheck, pyflakes3, gitleaks), pytest (Modulvertrag, öffentliche Clients, Schema, Umgebungen, Rollen, CSP, Collabora-Parameter, Routen, Quadlet-Regeln, Editionen, Statusprüfung), Paketbau, lintian, Installationstest. Danach der Quadlet-Lint aus freehold-ci.

### E2E auf der VM

```
tests/vm/eingabe.sh <arbeitsbereich> <eingabe>   # lokal: Pakete bauen (core, firewall, crowdsec, proxy, identity, valkey, antivirus, cloud)
tests/vm/run-e2e.sh <eingabe> [--keep]           # auf dem Proxmox der Sandbox, VM 9285 (10.91.0.185), 16 GB RAM; VMID/IP/MAC/PORT übersteuerbar
ALT_CLOUD_REF=origin/main tests/vm/eingabe.sh …  # zusätzlich <eingabe>/alt/: run-e2e.sh prüft dann Umstieg alt → neu und Rückfall
```

Umstieg (ab 0.13.0, ADR 0049 Abschnitt 3): Mit `<eingabe>/alt/` richtet `run-e2e.sh` zuerst das alte Paket ein, legt Dateien, eine Freigabe an e2e-anna, einen öffentlichen Link mit Passwort und ein bearbeitetes docx an, aktualisiert auf das neue Paket (`apply`, Hook Suchindex), prüft alles erneut (auch die Suche nach der alten Datei) und installiert am Ende wieder das alte Paket (Rückfall des Systems mit den neuen Daten) mit denselben Prüfungen. `opencloud-image.tar` aus der Eingabe wird beim Umstieg erst vor dem Update geladen (Tag aus dem neuen Quadlet).

Aufbau wie havora-vault (Pebble, Knot, Namespace `extern` mit 192.0.2.7 als öffentlicher Client, Test-SMTP, AD-Nutzer mit TOTP). `tests/vm/cloud-e2e.py` prüft: Anmeldung per SSO (Passwort + TOTP, Code-Flow mit PKCE ohne Secret), Konto und Rolle aus der AD-Gruppe, Nicht-Admin ohne Admin-Rechte, WebDAV hoch/runter (auch 24 MiB), WebDAV ohne Token bzw. mit AD-Passwort abgewiesen, WebFinger für die Apps, docx über `/app/open` in Collabora öffnen, per WebSocket Text einfügen und speichern (PutFile) und das Ergebnis per WebDAV lesen, Admin-Konsole/Metriken/convert-to von außen 403, nmap von außen, Neustart mit Tang, Speicherverbrauch.

**VM-Test** auf dem Proxmox der Sandbox (VM 9285, bashclub OS aus der testing-ISO, 4 vCPU, 16 GB RAM, 2026-10-30) ✅ 43 Prüfungen, 0 Fehler; mit havora-core 0.10.1 und havora-identity 0.7.0 (Branches der PRs), sonst `main`:
- `validate` ohne Warnung zu cloud, `apply`, Idempotenz, OpenCloud und Collabora healthy, Datasets mit recordsize und Eigenschaften, Ports nur auf `127.0.0.1`, read-only, Capabilities (OpenCloud keine, Collabora nur `SYS_CHROOT`), Status grün („Dateiablage“, „Office“, „Office in der Dateiablage“).
- Anmeldung per SSO mit Passwort und TOTP aus dem Namespace `extern`: e2e-bert Rolle user (Gruppen `Domain Users`), e2e-anna Rolle admin (`Domain Admins`); e2e-bert darf keinen Space anlegen und keine Nutzer auflisten (403), e2e-anna schon; in OpenCloud nur die beiden AD-Konten, kein lokaler Admin.
- WebDAV hoch/runter (24 MiB, Prüfsumme gleich, Datei als echte Datei unter `/srv/hv/cloud/data/users/…`), ohne Token und mit AD-Passwort abgewiesen.
- docx über `/app/open` in Collabora geladen, Text eingefügt, gespeichert; das Dokument per WebDAV enthält den Text. WOPI ohne Proof-Key abgewiesen. Collabora von außen: Discovery 200, Admin-Konsole, Metriken, `convert-to` 403.
- nmap von außen (IPv4 und IPv6, alle TCP-Ports): offen nur 80 und 443. Keine CrowdSec-Sperre für den Nutzer nach Dateiablage und Office.
- Neustart: Entsperren über Tang, beide Container healthy, Status grün, `apply -n` leer, Anmeldung, Dateien und Office wieder.

**VM-Test Virenscan** (havora-cloud 0.2.0, VM 9288, 2026-10-31) ✅ 62 Prüfungen, 0 Fehler; Minimalausstattung plus havora-antivirus 0.3.1 und havora-cloud, sonst `main` (havora-core 0.10.2):
- `hv-cloud` in `hv-av-scan`, `havora-cloud-antivirus` healthy im Netz von OpenCloud mit dem Socket von havora-antivirus, read-only, ohne Capabilities, `MemoryMax=256M`; Port 9277 nur auf `127.0.0.1`. Nach einem Neustart von OpenCloud kommt der Virenscan wieder.
- EICAR per WebDAV (extern): direkt nach dem PUT 425 bzw. schon 404, danach gelöscht (GET/PROPFIND 404, nicht mehr unter `/srv/hv/cloud`), Fund im Journal (`infected`, `outcome delete`). Eine saubere Datei geht durch; 24 MiB hoch und runter samt Scan in etwa 2 s.
- `antivirus.enabled: false`: `validate` meldet nur `HINWEIS cloud/antivirus`, keine WARNUNG zu cloud. `apply` entfernt den Container und `virusscan`, der Status bleibt grün („Virenscan Dateiablage“ 0, „aus“), Uploads sind sofort abrufbar, `apply -n` leer. Wieder eingeschaltet: healthy, EICAR wieder gelöscht.
- Neustart mit Tang: alle drei Container healthy, Status grün, EICAR wird gelöscht, eine saubere Datei geht durch. Speicher des Scan-Containers 39–52 MiB.

**VM-Test Quarantäne** (havora-cloud 0.3.0, VM 9288, 2026-10-31) ✅ 80 Prüfungen, 0 Fehler; Minimalausstattung plus havora-antivirus 0.3.1 und havora-cloud, sonst `main`:
- EICAR per WebDAV (extern): GET/PROPFIND 404, in keinem Space, als Upload-Sitzung mit Fund und Status `failed` unter `cloud/data/uploads`, Journal `outcome abort`; Benachrichtigung „Virus gefunden … Das Hochladen wurde abgebrochen. Grund: Eicar-Test-Signature“. Saubere Datei geht durch.
- `list` zeigt Kurz-ID, Nutzer, Datei, Zeit und Fund; Status „Quarantäne Dateiablage“ WARN „1 Datei in Quarantäne …“. `delete` ohne `--yes` und ohne Konsole abgelehnt, mit `--yes` verworfen (Inhalt und Sitzung weg, Journal), Status danach OK.
- `release` mit echtem EICAR (geht, weil die Freigabe nicht neu scannt): ohne Bestätigung abgelehnt, mit `--yes` freigegeben; eine neue Datei im Ordner und eine neue Fassung einer sauberen Datei (die saubere Fassung bleibt, die freigegebene heißt „… (freigegeben).txt“), beide nach dem Auflisten des Ordners für den Nutzer abrufbar, Inhalt gleich.
- Ablauf: `expire` jetzt und 1 min vor Ablauf behält den Fund, `--now` 1 min nach 30 Tagen verwirft ihn (Journal); `havora-cloud-quarantine.service` läuft durch, Timer aktiv, `apply -n` leer.
- `infected_files: delete`: EICAR gelöscht (auch keine Upload-Sitzung), Status „leer: … sofort gelöscht“; zurück auf `abort` healthy.
- Neustart mit Tang: Eintrag in Quarantäne bleibt erhalten, Status WARN, danach verworfen und grün; neuer EICAR kommt wieder in Quarantäne.

**Speicher** (MemoryCurrent der Units; VM mit 16 GB, gesamt inkl. ARC):

| Zeitpunkt | OpenCloud | Collabora | Server gesamt belegt | ARC |
|---|---|---|---|---|
| nach dem Start | 100 MiB | 403 MiB | 4263 MiB | 2582 MiB |
| nach Bearbeiten eines Dokuments | 131 MiB | 415 MiB | 4398 MiB | 2617 MiB |
| nach Neustart, Anmeldung, Office | 299 MiB | 568 MiB | 2410 MiB | 668 MiB |

Die Grenzen (je `MemoryHigh=1G`, `MemoryMax=1536M`) lassen Luft für mehrere gleichzeitig geöffnete Dokumente (Collabora braucht je Dokument etwa 50–150 MiB zusätzlich); unter Last nachmessen.

## Offen

- **Verzeichnis:** OpenCloud kennt Nutzer erst nach ihrer ersten Anmeldung. Eine Anbindung an Samba per LDAP (nur lesen, `objectGUID`) würde alle AD-Nutzer und -Gruppen für Freigaben anbieten; braucht ein Dienstkonto in havora-identity.
- **Virenscan vorhandener Dateien** nach dem Einschalten: OpenCloud 7.2 prüft nur neue Uploads.
- **Mobil-Apps** mit fester Client-ID (ältere Versionen) und die Android-App mit WebFinger sind nicht geprüft.
- **Bezahlfassungen** erst mit Test-Schlüssel der Hersteller (siehe Editionen).

Lizenz: AGPL-3.0-or-later.

## Dashboard

Ab 0.5.0 meldet das Modul Kacheln für das Dashboard unter `start.<domain>/portal/` an (`portal` in `module.yaml`, Modulvertrag aus havora-core 0.67.0, Darstellung havora-proxy 0.17.0): Dateien und Office (Dienste), OpenCloud Desktop (Apps). Gäste sehen keine Kacheln.

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).
