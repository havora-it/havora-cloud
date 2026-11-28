#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-cloud auf dem Proxmox der Sandbox (als root dort): frische VM
# mit bashclub OS aus der ISO (16 GB RAM), Minimalausstattung (core, host,
# firewall, crowdsec, identity, proxy, antivirus) plus havora-cloud mit
# Collabora CODE aus <eingabe>, havora apply, Container healthy, Anmeldung
# per SSO mit TOTP als AD-Nutzer, Rollen aus AD-Gruppen, Dateien per
# WebDAV, Virenscan der Uploads (EICAR in Quarantäne, saubere Datei geht
# durch; Quarantäne mit havora-cloud quarantine list/show/delete/release,
# Ablauf mit simulierter Zeit, Status WARN; infected_files: delete;
# antivirus aus und wieder an), docx in Collabora bearbeiten und speichern,
# Collabora-Verwaltung gesperrt, nmap von außen, Speicherverbrauch,
# Neustart mit Tang. Web-Erweiterungen: config.json, CSP, draw.<domain>,
# Office ohne Vorschaubilder, im Browser (headless Chromium) draw.io-Diagramm
# ändern, speichern, wieder öffnen und ZIP entpacken, nur eigene Adressen;
# Auswahl per cloud.extensions. Freigaben (an Nutzer, öffentlicher Link mit
# Passwort) und Suche. Danach VM löschen (--keep: behalten).
#
# Umstieg (Upgrade-/Downgrade-E2E nach ADR 0049, Abschnitt 3): liegt unter
# <eingabe>/alt/ ein älteres havora-cloud_*.deb (eingabe.sh mit
# ALT_CLOUD_REF), wird zuerst dieses eingerichtet (Image der Test-Registry),
# Dateien, Freigaben und ein bearbeitetes docx angelegt, dann auf das Paket
# aus <eingabe> aktualisiert (havora apply, Hook Suchindex) und alles erneut
# geprüft; am Ende wieder das alte Paket (Rückfall des Systems mit den neuen
# Daten) und die Prüfungen ein drittes Mal.
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: aus tests/vm/eingabe.sh; liegt dort opencloud-image.tar (podman
#   save eines noch nicht veröffentlichten havora-cloud/opencloud), ersetzt es
#   das Image aus der Test-Registry (Tag aus dem installierten Quadlet; beim
#   Umstieg erst vor dem Update des Pakets)
# E2E_QUICK=1: ohne Virenscan-, Quarantäne-, Firewall- und Neustart-Teil
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
set -u
input=$(cd "$1" && pwd)
keep=${2:-}
vmid=${VMID:-9285}
ip=${IP:-10.91.0.185}
mac=${MAC:-52:54:00:91:01:85}
infra=10.91.0.20
domain=e2e.example.org
failed=0
upgrade=0
[ -d "$input/alt" ] && upgrade=1
out=/tmp/e2e-cloud-$vmid
: >"$out-messung.txt"
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
sut() { timeout 900 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -15
		failed=$((failed + 1))
	fi
	grep '^MESSUNG ' "$out-check.txt" | sed 's/^MESSUNG //' >>"$out-messung.txt"
}
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
pc() { sut "E2E_DOMAIN=$domain bash /root/e2e/checks.sh $*"; }
ext() { sut "ip netns exec extern env CLOUD_ADDR=192.0.2.1 python3 /root/cloud-e2e.py $*"; }
loc() { sut "CLOUD_ADDR=127.0.0.1 python3 /root/cloud-e2e.py $*"; }
id_e2e() { sut "python3 /root/identity-e2e.py $*"; }
healthy() {
	sut "havora status --json" | python3 -c '
import json, sys
for c in json.load(sys.stdin)["containers"]:
    if c["service"] == sys.argv[1] and not c["oneshot"]:
        print(c["component"], c["active_state"], c["health"], c["image"])' "$1" >"$out-containers.txt" || return 1
	cat "$out-containers.txt"
	for c in $2; do
		grep -q "^$c active healthy registry.havora-it.de/havora-$1/" "$out-containers.txt" || return 1
	done
	[ "$(wc -l <"$out-containers.txt")" -eq "$(echo $2 | wc -w)" ]
}
# Noch nicht veröffentlichtes Image (Pull-Request in freehold-images),
# unsigniert: nur für diesen Import ohne Signaturprüfung (policy.json des
# Servers verlangt sie sonst auch für docker-archive). Tag wie im Quadlet
load_image() {
	sut "install -m 0644 /root/e2e/opencloud-image.tar /tmp/oc.tar && cd /tmp && printf '{\\\"default\\\":[{\\\"type\\\":\\\"insecureAcceptAnything\\\"}]}' >/tmp/oc-policy.json && ref=\$(runuser -u hv-cloud -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-cloud) podman pull -q --signature-policy /tmp/oc-policy.json docker-archive:/tmp/oc.tar) && rm -f /tmp/oc.tar /tmp/oc-policy.json && img=\$(grep -o 'registry.havora-it.de/havora-cloud/opencloud:[0-9.]*' /usr/share/havora/modules/cloud/quadlet/havora-cloud-opencloud.container) && echo \"Tag \$img\" && runuser -u hv-cloud -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-cloud) podman tag \$ref \$img"
}
oc_version() {
	sut "u=\$(id -u hv-cloud); runuser -u hv-cloud -- env XDG_RUNTIME_DIR=/run/user/\$u DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$u/bus podman exec havora-cloud-opencloud opencloud version --skip-services 2>/dev/null" | tee /dev/stderr | grep -q "^Version: $1"
}
data_checks() {
	check "Dateien und Freigaben erhalten ($1)" ext share check e2e-bert
	check "Dateien hoch- und herunterladen ($1)" ext files e2e-bert
	check "Suche findet die Datei ($1)" ext search e2e-bert
}
# Ausgenommen: Artefakte der Testumgebung (kein Backup-Ziel, Signaturen der
# Test-Registry älter als 48 h, cloud.files absichtlich öffentlich)
status_green() { sut "! /usr/lib/check_mk_agent/local/havora | grep -v -e 'Havora Backup' -e 'Havora Wiederherstellung' -e 'Havora Virensignaturen' -e 'Havora Schutzfunktionen' | grep -E '^[123] '"; }
identity_ready() { sut "timeout 600 sh -c 'until systemctl --user -M hv-identity@ is-active -q havora-identity-samba.service && systemctl --user -M hv-identity@ is-active -q havora-identity-authelia.service; do sleep 5; done'"; }
memory() {
	sut "for u in opencloud collabora antivirus; do echo MESSUNG Speicher \$u: \$((\$(systemctl --user -M hv-cloud@ show -P MemoryCurrent havora-cloud-\$u.service 2>/dev/null || echo 0) / 1048576)) MiB; done
		echo MESSUNG Speicher $1 gesamt: \$(LC_ALL=C free -m | awk '/^Mem:/ {print \$3 \" MiB belegt, \" \$7 \" MiB verfügbar von \" \$2}')
		echo MESSUNG ARC $1: \$((\$(awk '/^size/ {print \$3}' /proc/spl/kstat/zfs/arcstats) / 1048576)) MiB
		echo MESSUNG Container $1: \$(havora status --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)[\"containers\"]))')"
}
nmap_extern() {
	sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y nmap >/dev/null
		ip netns exec extern nmap -n -Pn -sS -p- --min-rate 5000 -oG - -S 192.0.2.7 192.0.2.1 >/tmp/nmap4.txt 2>&1
		ip netns exec extern nmap -n -Pn -6 -sS -p- --min-rate 5000 -oG - 2001:db8:e2e::1 >/tmp/nmap6.txt 2>&1
		rc=0
		for f in 4 6; do
			open=\$(grep -o '[0-9]*/open/tcp' /tmp/nmap\$f.txt | cut -d/ -f1 | sort -n | xargs)
			echo \"MESSUNG nmap IPv\$f TCP offen: \$open\"
			[ \"\$open\" = '443' ] || rc=1
		done
		exit \$rc"
}

echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
PORT=${PORT:-8185} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
# Referenz-Hardware: 16 GB RAM (bashclub-os-sut.sh legt 6 GB an)
qm stop "$vmid" >/dev/null 2>&1
qm set "$vmid" --memory 16384 --cores 4 >/dev/null
qm start "$vmid"
wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }

thp=$(infra "sudo tang-show-keys" | head -1)
disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
sut "mkdir -p /root/e2e"
scp $ssh_opts -q -r "$input"/* "root@$ip:/root/e2e/"
sut "cp /root/e2e/crowdsec-apt-source.sh /root/e2e/havora-thirdparty.asc /root/e2e/identity-e2e.py /root/e2e/smtp-sink.py /root/e2e/cloud-e2e.py /root/e2e/cloud-browser.py /root/"
sut "cat /root/e2e/staende.txt" | sed 's/^/       Stand: /'
check "Installer-Ersatz (rpool/hv, Tang, Test-Registry)" sut "sh /root/e2e/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
check "Testnetz: Pebble, Knot, Namespace extern" pc testnetz
sut "systemctl stop e2e-backend.service"
sut "printf 'smtp_password: e2e-platzhalter-smtp\n' >>/root/secrets.yaml && sed 's/__TANG_THP__/$thp/' /root/e2e/havora.yaml >/root/havora.yaml"
check "Antwortdatei mit Wurzel der ACME-CA" pc antwortdatei
if [ "$upgrade" = 1 ]; then
	check "Pakete installieren (havora-cloud in der alten Fassung)" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y \$(ls /root/e2e/*.deb | grep -v /havora-cloud_) /root/e2e/alt/havora-cloud_*.deb"
	sut "dpkg-query -W havora-cloud" | sed 's/^/       Stand: /'
else
	check "Pakete installieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/e2e/*.deb"
fi
# Standardmodul (ADR 0045, ab 0.12.0): Nach dem ersten apply (sut-prepare)
# kommen neue Standardmodule nur per module enable, sonst trägt die Migration
# modul-stufen es in modules.disabled ein
check "havora module enable cloud (ohne apply)" sut "havora module enable cloud --no-apply --no-input"
[ "$failed" -eq 0 ] || { echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"; exit 1; }

echo "== Einrichtung"
check "havora validate (keine WARNUNG zu cloud)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^OK' && ! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q 'WARNUNG cloud'"
check "havora apply -n: Umgebungen ohne Inhalt, Quadlets, Route" sut "havora apply -n >/tmp/plan.txt; grep -q 'opencloud.env: neu, 0600 hv-cloud (enthält Secrets' /tmp/plan.txt && grep -q 'havora-cloud-opencloud.container' /tmp/plan.txt && grep -q 'havora-cloud-collabora.container' /tmp/plan.txt && grep -q 'proxy.d/cloud.caddy' /tmp/plan.txt"
sut "cat /tmp/plan.txt" >"$out-plan.txt" 2>&1
if [ -f "$input/opencloud-image.tar" ] && [ "$upgrade" = 0 ]; then
	# Noch nicht veröffentlichtes Image: apply bricht beim Ziehen ab, legt aber
	# vorher hv-cloud an; dann das Image laden und noch einmal
	check "Vorlauf: havora apply bis zum Ziehen des Images (Dienstnutzer hv-cloud)" sut "havora apply >/tmp/apply-vor.txt 2>&1; id hv-cloud"
	check "Image havora-cloud/opencloud aus der Eingabe geladen" load_image
fi
check "havora apply" sut "havora apply"
check "Idempotenz: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
check "OpenCloud, Collabora und Virenscan healthy (havora status --json)" healthy cloud "opencloud collabora antivirus"
check "hv-cloud in hv-av-scan, Virenscan im Netz von OpenCloud, Socket von havora-antivirus" sut "id -nG hv-cloud | grep -qw hv-av-scan && export XDG_RUNTIME_DIR=/run/user/\$(id -u hv-cloud); runuser -u hv-cloud -- env XDG_RUNTIME_DIR=\$XDG_RUNTIME_DIR podman inspect -f '{{.HostConfig.NetworkMode}} {{range .Mounts}}{{.Source}} {{end}}' havora-cloud-antivirus | tee /dev/stderr | grep -q '^container:.* /run/havora-antivirus ' && grep -qx POSTPROCESSING_STEPS=virusscan /srv/hv/cloud/opencloud.env"
check "Samba, Authelia, SAMADCON, Einladungen healthy" healthy identity "samba authelia samadcon invite invite-helper"
check "Caddy healthy" healthy proxy caddy
check "Zertifikat *.$domain von der ACME-CA" pc zertifikat
# Nur Test: Wurzel der Test-CA in den Zertifikatsspeicher des Hosts (wie
# eine eigene CA beim Selfhosting), den die Container einbinden; OpenCloud
# liest die WOPI-Discovery von Collabora erst danach
check "Wurzel der Test-CA im Host, OpenCloud und Collabora neu gestartet" sut "cp /root/e2e-acme-root.pem /usr/local/share/ca-certificates/e2e-acme.crt && update-ca-certificates >/dev/null && systemctl --user -M hv-cloud@ restart havora-cloud-collabora.service havora-cloud-opencloud.service"
if [ -f "$input/opencloud-image.tar" ] && [ "$upgrade" = 0 ]; then
	check "Erweiterungen aus dem geladenen Image da" sut "curl -fsk --resolve cloud.$domain:443:127.0.0.1 https://cloud.$domain/config.json | grep -q draw-io"
fi
# BindsTo: Der Virenscan endet mit OpenCloud und kommt mit ihm wieder (Wants)
check "Virenscan nach dem Neustart von OpenCloud wieder aktiv" sut "timeout 300 sh -c 'until systemctl --user -M hv-cloud@ is-active -q havora-cloud-antivirus.service; do sleep 3; done'"
check "Datasets cloud/data (1M), cloud/state (16K), cloud/cache (ohne Snapshot, ohne zsync)" sut "zfs get -H -o value recordsize rpool/hv/cloud/data | grep -qx 1M && zfs get -H -o value recordsize rpool/hv/cloud/state | grep -qx 16K && zfs get -H -o value com.sun:auto-snapshot,bashclub:zsync rpool/hv/cloud/cache | tr '\\n' ' ' | grep -qx 'false false ' && test \$(stat -c %U /srv/hv/cloud/data) = hv-cloud && test -s /srv/hv/cloud/config/opencloud.yaml"
check "Ports 9200, 9277, 9980 nur auf 127.0.0.1" sut "ss -Htln | awk '{print \$4}' | grep -E ':(9200|9277|9980)\$' | sort | tr '\\n' ' ' | grep -qx '127.0.0.1:9200 127.0.0.1:9277 127.0.0.1:9980 '"
check "Ports 9200, 9277, 9980 von außen zu" sut "! ip netns exec extern timeout 3 bash -c '</dev/tcp/192.0.2.1/9200' && ! ip netns exec extern timeout 3 bash -c '</dev/tcp/192.0.2.1/9277' && ! ip netns exec extern timeout 3 bash -c '</dev/tcp/192.0.2.1/9980'"
check "Container: read-only, Capabilities (OpenCloud und Virenscan keine, Collabora nur SYS_CHROOT), Speichergrenzen" sut "export XDG_RUNTIME_DIR=/run/user/\$(id -u hv-cloud); runuser -u hv-cloud -- env XDG_RUNTIME_DIR=\$XDG_RUNTIME_DIR podman inspect -f '{{.Name}} {{.HostConfig.ReadonlyRootfs}} {{.EffectiveCaps}}' havora-cloud-opencloud havora-cloud-collabora havora-cloud-antivirus | tee /dev/stderr | tr '\\n' ';' | grep -qx 'havora-cloud-opencloud true \\[\\];havora-cloud-collabora true \\[CAP_SYS_CHROOT\\];havora-cloud-antivirus true \\[\\];' && test \$(systemctl --user -M hv-cloud@ show -P MemoryMax havora-cloud-opencloud.service) = 1610612736 && test \$(systemctl --user -M hv-cloud@ show -P MemoryMax havora-cloud-antivirus.service) = 268435456"
sut "systemd-run --unit=e2e-smtp-sink python3 /root/smtp-sink.py 10.77.0.1 1025 /root/smtp-sink" >/dev/null 2>&1
check "Status ohne WARN/CRIT (Dateiablage, Office, WOPI, Virenscan)" status_green
check "Status: Virenscan Dateiablage aktiv" sut "/usr/lib/check_mk_agent/local/havora | grep -E '^0 .*Virenscan Dateiablage.* - Uploads werden über clamd'"
sut "havora status" >"$out-status.txt" 2>&1
sed 's/^/       /' "$out-status.txt"
check "Speicher nach dem Start" memory "nach Start"

echo "== AD-Nutzer und 2FA (Authelia)"
check "AD-Nutzer e2e-anna (Domain Admins), e2e-bert" id_e2e users
check "TOTP für e2e-anna (Code per Mail)" id_e2e totp
check "TOTP für e2e-bert (Code per Mail)" id_e2e totp-bert

echo "== Dateiablage"
check "WebFinger und openid-configuration für die Apps" ext webfinger
check "e2e-bert: Anmeldung per SSO mit TOTP (extern), Rolle user" ext login e2e-bert user
check "e2e-anna: Anmeldung per SSO mit TOTP (extern), Rolle admin" ext login e2e-anna admin
check "Rechte: Nicht-Admin ohne Admin-Rechte, Admin mit" ext rights
check "Dateien hoch- und herunterladen (WebDAV)" ext files e2e-bert
check "Freigaben: an e2e-anna (Lesen), öffentlicher Link mit Passwort" ext share create e2e-bert
check "Suche findet die Datei" ext search e2e-bert
check "Client-Adresse im Log von Caddy (192.0.2.7)" sut "journalctl -q CONTAINER_NAME=havora-proxy-caddy --since -10min | grep -q '\"host\":\"cloud.$domain\".*' && journalctl -q CONTAINER_NAME=havora-proxy-caddy --since -10min | grep 'cloud.$domain' | grep -q '192.0.2.7'"

if [ "$upgrade" = 1 ]; then
echo "== Umstieg: havora-cloud alt → neu"
old=$(sut "dpkg-query -W -f '\${Version}' havora-cloud")
check "docx in Collabora bearbeiten (alte Fassung)" ext office e2e-bert
sut "u=\$(id -u hv-cloud); runuser -u hv-cloud -- env XDG_RUNTIME_DIR=/run/user/\$u DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$u/bus podman exec havora-cloud-opencloud opencloud version --skip-services 2>/dev/null" | sed 's/^/       vorher: /'
check "Paket havora-cloud aktualisieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/e2e/havora-cloud_*.deb"
sut "dpkg-query -W havora-cloud" | sed 's/^/       Stand: /'
check "havora apply -n: Quadlet und Hook Suchindex geplant" sut "havora apply -n >/tmp/plan-up.txt; grep -q 'havora-cloud-opencloud.container' /tmp/plan-up.txt && grep -q 'Hook cloud: bin/reindex' /tmp/plan-up.txt"
sut "cat /tmp/plan-up.txt" >"$out-plan-up.txt" 2>&1
if [ -f "$input/opencloud-image.tar" ]; then
	# Quadlet erst nach apply neu: Tag aus dem Paket (Vorlage) lesen und das Image vorher laden
	check "Image der neuen Linie geladen" sut "img=\$(grep -o 'registry.havora-it.de/havora-cloud/opencloud:[0-9.]*' /usr/share/havora/modules/cloud/quadlet/havora-cloud-opencloud.container) && install -m 0644 /root/e2e/opencloud-image.tar /tmp/oc.tar && printf '{\\\"default\\\":[{\\\"type\\\":\\\"insecureAcceptAnything\\\"}]}' >/tmp/oc-policy.json && ref=\$(runuser -u hv-cloud -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-cloud) podman pull -q --signature-policy /tmp/oc-policy.json docker-archive:/tmp/oc.tar) && rm -f /tmp/oc.tar /tmp/oc-policy.json && runuser -u hv-cloud -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-cloud) podman tag \$ref \$img && echo \"OK Tag \$img\""
fi
check "havora apply (Umstieg)" sut "havora apply >/tmp/apply-up.txt 2>&1; rc=\$?; tail -n 30 /tmp/apply-up.txt; [ \$rc = 0 ] && grep -q 'Suchindex von OpenCloud 9.1 wird neu aufgebaut' /tmp/apply-up.txt"
check "OpenCloud, Collabora und Virenscan healthy (neu)" healthy cloud "opencloud collabora antivirus"
check "OpenCloud 9.1 läuft" oc_version 9.1
check "Marke des Suchindex, alter Index bleibt" sut "test -s /srv/hv/cloud/state/search/.havora-reindex-9.1 && test -d /srv/hv/cloud/state/search/bleve && ls -d /srv/hv/cloud/state/search/bleve-v*"
check "Idempotenz: apply -n leer (nach Umstieg)" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
sut "journalctl -q _SYSTEMD_USER_UNIT=havora-cloud-reindex.service -n 5 -o cat" | sed 's/^/       Neuaufbau: /'
check "Samba und Authelia bereit (nach Umstieg)" identity_ready
data_checks "nach dem Umstieg"
check "Samba und Authelia bereit (vor Office)" identity_ready
check "docx in Collabora bearbeiten (neu)" ext office e2e-bert
check "Status ohne WARN/CRIT (nach Umstieg)" status_green
check "Speicher nach dem Umstieg" memory "nach Umstieg"
fi

echo "== Web-Erweiterungen (cloud.extensions)"
check "config.json, CSP der Dateiablage, draw.<domain> (extern)" ext extensions
check "Office ohne Vorschaubilder, keine Anfrage an Collabora (png bekommt eins)" loc office-thumbnails e2e-bert
check "Browser-Werkzeuge (chromium, chromium-driver, python3-selenium)" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y --no-install-recommends chromium chromium-driver python3-selenium fonts-dejavu-core >/dev/null"
check "Browser: draw.io anlegen, speichern, wieder öffnen; ZIP entpacken; nur eigene Adressen" sut "CLOUD_ADDR=127.0.0.1 timeout 900 python3 /root/cloud-browser.py e2e-bert"
sut "sed -i 's/^  office: {edition: code}/  office: {edition: code}\\n  extensions: [unzip]/' /var/lib/havora/havora.yaml"
check "havora apply (nur unzip)" sut "havora apply && grep -q 'for a in unzip; do' /etc/containers/systemd/users/\$(id -u hv-cloud)/havora-cloud-opencloud.container && ! grep -q https://draw /srv/hv/cloud/config/csp.yaml"
check "Nur unzip in config.json, draw.<domain> ohne draw.io" sut "timeout 300 sh -c 'until curl -fsk --resolve cloud.$domain:443:127.0.0.1 https://cloud.$domain/config.json >/tmp/cfg.json; do sleep 3; done'; python3 -c 'import json; e=[a[\"id\"] for a in json.load(open(\"/tmp/cfg.json\")).get(\"external_apps\", [])]; assert e == [\"unzip\"], e' && ! curl -fsk --resolve draw.$domain:443:127.0.0.1 https://draw.$domain/js/PreConfig.js >/dev/null"
sut "sed -i '/^  extensions: \\[unzip\\]/d' /var/lib/havora/havora.yaml"
check "havora apply (wieder alle)" sut "havora apply"
check "OpenCloud healthy, alle Erweiterungen wieder da" sh -c "ssh $ssh_opts root@$ip 'timeout 300 sh -c \"until systemctl --user -M hv-cloud@ is-active -q havora-cloud-opencloud.service; do sleep 3; done\"' && ssh $ssh_opts root@$ip 'cd /; ip netns exec extern env CLOUD_ADDR=192.0.2.1 python3 /root/cloud-e2e.py extensions'"
check "Idempotenz: apply -n leer (Erweiterungen)" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
check "Speicher nach dem Browser-Test" memory "nach Erweiterungen"

if [ "${E2E_QUICK:-0}" != 1 ]; then
echo "== Virenscan (havora-antivirus)"
check "EICAR per WebDAV in Quarantäne (nicht abrufbar), Benachrichtigung, saubere Datei geht durch" ext virus e2e-bert on
check "   Fund im Journal (opencloud-antivirus: infected, outcome abort)" sut "journalctl -q CONTAINER_NAME=havora-cloud-antivirus --since -10min | grep '\"infected\":true' | grep -q '\"outcome\":\"abort\"'"
check "Keine Sperre für den normalen Nutzer (192.0.2.7) nach dem Virenscan" sut "! cscli decisions list -o raw | grep -q '192.0.2.7'"

echo "== Quarantäne (havora-cloud quarantine)"
check "Quarantäne leeren (EICAR aus der vorigen Prüfung)" loc quarantine clear
check "Timer havora-cloud-quarantine aktiv, Befehl und Handbuch installiert" sut "systemctl is-enabled -q havora-cloud-quarantine.timer && systemctl is-active -q havora-cloud-quarantine.timer && test -x /usr/sbin/havora-cloud && test -f /usr/share/man/man8/havora-cloud.8.gz"
check "list zeigt den EICAR-Upload, Status WARN mit Anzahl, delete verwirft" loc quarantine list-delete e2e-bert
check "release: zwei EICAR nach Bestätigung freigegeben, für den Nutzer abrufbar" loc quarantine release e2e-bert
check "Ablauf der Aufbewahrung (simulierte Zeit)" loc quarantine expire e2e-bert
check "havora-cloud-quarantine.service läuft durch" sut "systemctl start havora-cloud-quarantine.service && test \$(systemctl show -P Result havora-cloud-quarantine.service) = success && journalctl -q -u havora-cloud-quarantine.service --since -5min | grep -q 'weiter in Quarantäne'"
check "Status ohne WARN/CRIT nach den Quarantäne-Prüfungen" status_green
check "Idempotenz: apply -n leer (Quarantäne)" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

echo "== Infizierte Uploads löschen (cloud.antivirus.infected_files: delete)"
sut "sed -i 's/^  office: {edition: code}/  office: {edition: code}\\n  antivirus: {infected_files: delete}/' /var/lib/havora/havora.yaml"
check "havora apply (delete)" sut "havora apply && grep -q 'ANTIVIRUS_INFECTED_FILE_HANDLING=delete' /etc/containers/systemd/users/\$(id -u hv-cloud)/havora-cloud-antivirus.container"
check "Virenscan healthy (delete)" healthy cloud "opencloud collabora antivirus"
check "EICAR gelöscht (keine Quarantäne), saubere Datei geht durch" ext virus e2e-bert delete
check "   Fund im Journal (outcome delete), Status Quarantäne leer" sut "journalctl -q CONTAINER_NAME=havora-cloud-antivirus --since -5min | grep '\"infected\":true' | grep -q '\"outcome\":\"delete\"' && /usr/lib/check_mk_agent/local/havora | grep -q '^0 \"Havora Quarantäne Dateiablage\" - leer: infizierte Uploads werden sofort gelöscht'"
sut "sed -i '/^  antivirus: {infected_files: delete}/d' /var/lib/havora/havora.yaml"
check "havora apply (wieder abort)" sut "havora apply && grep -q 'ANTIVIRUS_INFECTED_FILE_HANDLING=abort' /etc/containers/systemd/users/\$(id -u hv-cloud)/havora-cloud-antivirus.container"
check "Virenscan healthy (abort)" healthy cloud "opencloud collabora antivirus"

echo "== Virenscan aus (antivirus.enabled: false)"
sut "sed -i 's/^antivirus: {enabled: true}/antivirus: {enabled: false}/' /var/lib/havora/havora.yaml"
check "havora validate: Hinweis cloud/antivirus (info), keine WARNUNG zu cloud" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^HINWEIS cloud/antivirus' && ! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q 'WARNUNG cloud'"
check "havora apply (Virenscan aus)" sut "havora apply"
check "Container havora-cloud-antivirus entfernt, OpenCloud ohne virusscan" sut "! systemctl --user -M hv-cloud@ is-active -q havora-cloud-antivirus.service && ! test -e /etc/containers/systemd/users/\$(id -u hv-cloud)/havora-cloud-antivirus.container && ! grep -q POSTPROCESSING_STEPS /srv/hv/cloud/opencloud.env"
check "OpenCloud und Collabora healthy (ohne Virenscan)" healthy cloud "opencloud collabora"
check "Status ohne WARN/CRIT, Virenscan Dateiablage aus (0)" sh -c "ssh $ssh_opts root@$ip '/usr/lib/check_mk_agent/local/havora' | tee /dev/stderr | grep -E '^0 .*Virenscan Dateiablage.* - aus: havora-antivirus nicht aktiv' && ! ssh $ssh_opts root@$ip '/usr/lib/check_mk_agent/local/havora' | grep -v -e 'Havora Backup' -e 'Havora Wiederherstellung' -e 'Havora Virensignaturen' -e 'Havora Schutzfunktionen' | grep -E '^[123] '"
check "Dateiablage ohne Virenscan: Uploads sofort abrufbar" ext virus e2e-bert off
check "Dateien hoch- und herunterladen (WebDAV, ohne Virenscan)" ext files e2e-bert
check "Idempotenz: apply -n leer (Virenscan aus)" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

echo "== Virenscan wieder an"
sut "sed -i 's/^antivirus: {enabled: false}/antivirus: {enabled: true}/' /var/lib/havora/havora.yaml"
check "havora apply (Virenscan an)" sut "havora apply"
check "OpenCloud, Collabora und Virenscan healthy" healthy cloud "opencloud collabora antivirus"
check "EICAR in Quarantäne, saubere Datei geht durch (wieder an)" ext virus e2e-bert on
check "Quarantäne leeren" loc quarantine clear
check "Idempotenz: apply -n leer (Virenscan an)" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

fi

echo "== Office (Collabora)"
check "docx in Collabora öffnen, bearbeiten, speichern (WOPI, extern)" ext office e2e-bert
check "Collabora: Verwaltung und REST von außen gesperrt" ext office-blocked
check "Speicher nach dem Bearbeiten" memory "nach Bearbeiten"

if [ "${E2E_QUICK:-0}" != 1 ]; then
echo "== Firewall und CrowdSec"
check "nmap von außen: nur 443 (TCP, IPv4 und IPv6; Port 80 seit havora-proxy ADR 0042 von außen zu)" nmap_extern
check "Keine Sperre für den normalen Nutzer (192.0.2.7) nach Dateiablage und Office" sut "! cscli decisions list -o raw | grep -q '192.0.2.7'"
check "Idempotenz nach den Prüfungen" sut "havora apply -n | grep -qx 'Keine Änderungen.'"

echo "== Neustart"
check "EICAR in Quarantäne für den Neustart" loc quarantine keep e2e-bert
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
# Testnetz neu (veth überlebt den Neustart nicht): 192.0.2.1 und
# 2001:db8:e2e::1 sind eigene Adressen des Servers (facts.server_addresses,
# havora-internal im Caddyfile), sonst wären Status und apply -n danach nicht leer
check "Namespaces extern und lan neu" sut "E2E_DOMAIN=$domain bash /root/e2e/checks.sh externnetz && E2E_DOMAIN=$domain bash /root/e2e/checks.sh lannetz"
check "rpool/hv entsperrt (Tang)" sut "timeout 120 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "OpenCloud, Collabora und Virenscan nach Neustart aktiv" sut "timeout 600 sh -c 'until systemctl --user -M hv-cloud@ is-active -q havora-cloud-opencloud.service && systemctl --user -M hv-cloud@ is-active -q havora-cloud-collabora.service && systemctl --user -M hv-cloud@ is-active -q havora-cloud-antivirus.service; do sleep 5; done'"
check "Authelia und Caddy nach Neustart aktiv" sut "timeout 420 sh -c 'until systemctl --user -M hv-identity@ is-active -q havora-identity-authelia.service && systemctl --user -M hv-proxy@ is-active -q havora-proxy-caddy.service; do sleep 5; done'"
check "OpenCloud, Collabora und Virenscan healthy" healthy cloud "opencloud collabora antivirus"
check "Quarantäne nach Neustart erhalten, Status WARN, danach verworfen" loc quarantine after-reboot
check "Status nach Neustart ohne WARN/CRIT" sh -c "for i in \$(seq 12); do ssh $ssh_opts root@$ip \"! /usr/lib/check_mk_agent/local/havora | grep -v -e 'Havora Backup' -e 'Havora Wiederherstellung' -e 'Havora Virensignaturen' -e 'Havora Schutzfunktionen' | grep -E '^[123] '\" && exit 0; sleep 10; done; ssh $ssh_opts root@$ip /usr/lib/check_mk_agent/local/havora | grep -v -e 'Havora Backup' -e 'Havora Wiederherstellung' -e 'Havora Virensignaturen' -e 'Havora Schutzfunktionen' | grep -E '^[123] '; exit 1"
check "apply -n nach Neustart leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
# Namespace extern ist nach dem Neustart weg: vom Server selbst
check "Anmeldung per SSO nach Neustart, Dateien erhalten, Office" sh -c "ssh $ssh_opts root@$ip 'cd /; CLOUD_ADDR=127.0.0.1 python3 /root/cloud-e2e.py login e2e-bert user && CLOUD_ADDR=127.0.0.1 python3 /root/cloud-e2e.py office e2e-bert'"
check "EICAR in Quarantäne, saubere Datei geht durch (nach Neustart)" sh -c "ssh $ssh_opts root@$ip 'cd /; CLOUD_ADDR=127.0.0.1 python3 /root/cloud-e2e.py virus e2e-bert on'"
check "Quarantäne nach Neustart: list, delete" sh -c "ssh $ssh_opts root@$ip 'cd /; CLOUD_ADDR=127.0.0.1 python3 /root/cloud-e2e.py quarantine clear && /usr/lib/check_mk_agent/local/havora | grep -q \"^0 .Havora Quarantäne Dateiablage. - keine\"'"
check "Speicher nach Neustart" memory "nach Neustart"
fi

if [ "$upgrade" = 1 ]; then
echo "== Rückfall: altes Paket mit den neuen Daten (ADR 0049, Abschnitt 3)"
check "Paket havora-cloud $old wieder installieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y --allow-downgrades /root/e2e/alt/havora-cloud_*.deb"
check "havora apply (Rückfall)" sut "havora apply >/tmp/apply-down.txt 2>&1; rc=\$?; tail -n 20 /tmp/apply-down.txt; [ \$rc = 0 ]"
check "OpenCloud, Collabora und Virenscan healthy (Rückfall)" healthy cloud "opencloud collabora antivirus"
check "OpenCloud 7.2 läuft wieder" oc_version 7.2
check "Anmeldung per SSO (Rückfall)" ext login e2e-bert user
data_checks "nach dem Rückfall"
check "docx in Collabora bearbeiten (Rückfall)" ext office e2e-bert
check "Status ohne WARN/CRIT (Rückfall)" status_green
fi

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1
	qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Messwerte"
sed 's/^/       /' "$out-messung.txt"
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
