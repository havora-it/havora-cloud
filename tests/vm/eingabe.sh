#!/bin/sh
# Eingabe für tests/vm/run-e2e.sh zusammenstellen (lokal, mit podman):
# Pakete aus den Repos bauen (debian:trixie), Testdateien dazulegen.
#
# Aufruf: eingabe.sh <arbeitsbereich> <ziel>
#   <arbeitsbereich>: Verzeichnis mit freehold-core, freehold-firewall,
#     freehold-crowdsec, freehold-proxy, freehold-identity, freehold-valkey,
#     freehold-antivirus, freehold-vm (Git-Repos); gebaut wird je
#     REF_<REPO> (Standard origin/main), dieses Repo im aktuellen Stand
#   REF_CORE, REF_FIREWALL, REF_CROWDSEC, REF_PROXY, REF_IDENTITY, REF_VALKEY,
#     REF_ANTIVIRUS, REF_VM: andere Stände
#   ALT_CLOUD_REF: zusätzlich havora-cloud aus diesem Stand dieses Repos
#     (z. B. origin/main) nach <ziel>/alt/ bauen; run-e2e.sh prüft dann den
#     Umstieg alt → Arbeitsstand und den Rückfall
set -eu
ws=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Mit den Build-Abhängigkeiten von havora-core (Tests im Paketbau)
image=localhost/havora-debbuild:trixie-py

if ! podman image exists "$image"; then
	printf 'FROM docker.io/library/debian:trixie\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends build-essential debhelper fakeroot dh-python python3 python3-jinja2 python3-jsonschema python3-yaml >/dev/null\n' |
		podman build -q -t "$image" -f - "$work" >/dev/null
fi

build() {
	mkdir -p "$work/deb-$1"
	podman run --rm -v "$2:/src:ro,Z" -v "$work/deb-$1:/out:Z" "$image" sh -c '
		set -e
		cp -a /src /b && cd /b && dpkg-buildpackage -us -uc -b >/tmp/bau.log 2>&1 || { tail -20 /tmp/bau.log; exit 1; }
		cp ../*.deb /out/'
	cp "$work/deb-$1"/*.deb "$out/"
}

export_ref() {
	d="$work/src-$1"
	mkdir -p "$d"
	git -C "$ws/$1" archive "$2" | tar -x -C "$d"
	echo "$d"
}

rm -f "$out"/*.deb
: >"$out/staende.txt"
for r in core firewall crowdsec proxy identity valkey antivirus vm; do
	case $r in
	core) ref=${REF_CORE:-origin/main} ;;
	firewall) ref=${REF_FIREWALL:-origin/main} ;;
	crowdsec) ref=${REF_CROWDSEC:-origin/main} ;;
	proxy) ref=${REF_PROXY:-origin/main} ;;
	identity) ref=${REF_IDENTITY:-origin/main} ;;
	valkey) ref=${REF_VALKEY:-origin/main} ;;
	antivirus) ref=${REF_ANTIVIRUS:-origin/main} ;;
	vm) ref=${REF_VM:-origin/main} ;;
	esac
	src=$(export_ref "freehold-$r" "$ref")
	echo "freehold-$r $ref $(git -C "$ws/freehold-$r" rev-parse --short "$ref")" >>"$out/staende.txt"
	case $r in
	vm) cp "$src/proxmox/sut-prepare.sh" "$src/proxmox/bashclub-os-sut.sh" "$out/" ;;
	*) build "$r" "$src" ;;
	esac
	case $r in
	crowdsec)
		cp "$src/upstream/apt-source.sh" "$out/crowdsec-apt-source.sh"
		cp "$src/share/keyrings/havora-thirdparty.asc" "$out/"
		;;
	proxy) cp "$src/tests/vm/checks.sh" "$src/tests/vm/backend.py" "$out/" ;;
	identity) cp "$src/tests/vm/identity-e2e.py" "$src/tests/vm/smtp-sink.py" "$out/" ;;
	esac
done
build cloud "$repo"
echo "freehold-cloud Arbeitsstand $(git -C "$repo" rev-parse --short HEAD)" >>"$out/staende.txt"
rm -rf "${out:?}/alt"
if [ -n "${ALT_CLOUD_REF:-}" ]; then
	d="$work/src-cloud-alt"
	mkdir -p "$d" "$work/deb-cloud-alt"
	git -C "$repo" archive "$ALT_CLOUD_REF" | tar -x -C "$d"
	podman run --rm -v "$d:/src:ro,Z" -v "$work/deb-cloud-alt:/out:Z" "$image" sh -c '
		set -e
		cp -a /src /b && cd /b && dpkg-buildpackage -us -uc -b >/tmp/bau.log 2>&1 || { tail -20 /tmp/bau.log; exit 1; }
		cp ../*.deb /out/'
	mkdir -p "$out/alt"
	cp "$work/deb-cloud-alt"/havora-cloud_*.deb "$out/alt/"
	echo "freehold-cloud alt $ALT_CLOUD_REF $(git -C "$repo" rev-parse --short "$ALT_CLOUD_REF")" >>"$out/staende.txt"
fi
cp "$here/havora.yaml" "$here/cloud-e2e.py" "$here/cloud-browser.py" "$out/"
ls "$out"
cat "$out/staende.txt"
