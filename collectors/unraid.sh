#!/bin/sh
# shellcheck disable=SC2154 # Variablen aus der Versionsdatei des Systems
# LabLantern collector for Unraid: version, Slackware packages and running Docker containers.
# Image SBOMs only if syft is installed (otherwise the image scan shows n/a). Setup: the command from
# "+ Add host → Other device", run with LL_DIR=/boot/config/lablantern (/etc does not survive a reboot).
# Cron: User Scripts plugin, custom schedule "23 * * * *", script: sh /boot/config/lablantern/unraid.sh
set -eu
D=${LL_DIR:-/boot/config/lablantern}
# shellcheck source=/dev/null # setzt version
. /etc/unraid-version

TAB=$(printf '\t')
CR=$(printf '\r')
esc() { sed "s/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g; s/${TAB}/\\\\t/g; s/${CR}//g"; }

containers() {   # höchstens 50, wie die API erlaubt
	command -v docker >/dev/null 2>&1 || return 0
	n=0
	for id in $(docker ps -q 2>/dev/null | head -n 50); do
		info=$(docker inspect -f '{{.Name}} {{.Config.Image}} {{.Image}}' "$id" 2>/dev/null) || continue
		# shellcheck disable=SC2086 # Name, Image und ID trennen
		set -- $info
		[ $# -ge 3 ] || continue
		digests=$(docker image inspect -f '{{range .RepoDigests}}{{.}}
{{end}}' "$3" 2>/dev/null | esc | awk 'NF {printf "%s\"%s\"", (i++ ? "," : ""), $0}')
		[ "$n" -gt 0 ] && printf ','
		printf '{"name":"%s","image":"%s","image_id":"%s","repo_digests":[%s]' \
			"$(printf %s "${1#/}" | esc)" "$(printf %s "$2" | esc)" "$(printf %s "$3" | esc)" "$digests"
		if command -v syft >/dev/null 2>&1; then
			sbom=$(syft -q "docker:$3" -o cyclonedx-json 2>/dev/null || true)
			[ -n "$sbom" ] && printf ',"sbom":%s' "$sbom"
		fi
		printf '}'
		n=$((n + 1))
	done
}

H=$(mktemp)
trap 'rm -f "$H"' EXIT
printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$(cat "$D/token")" > "$H"
{
	printf '{"schema":"v1","os":{"id":"unraid","name":"Unraid","version":"%s"},"packages":[' "$(printf %s "$version" | esc)"
	# /var/log/packages/<name>-<version>-<arch>-<build>
	# shellcheck disable=SC2012 # Paketnamen haben keine Leerzeichen
	(ls /var/log/packages 2>/dev/null || true) | esc | awk -F- 'NF >= 4 {n = $1; for (i = 2; i <= NF - 3; i++) n = n "-" $i
		printf "%s{\"ecosystem\":\"slackware\",\"name\":\"%s\",\"version\":\"%s-%s-%s\"}", (k++ ? "," : ""), n, $(NF-2), $(NF-1), $NF}'
	printf '],"containers":['
	containers
	printf ']}'
} | curl -fsS --max-time 300 --cacert "$D/ca.crt" -H @"$H" --data-binary @- "$(cat "$D/url")/api/collector/v1/report"
