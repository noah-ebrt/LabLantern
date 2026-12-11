#!/bin/sh
# LabLantern collector for UGREEN NAS (UGOS Pro, Debian-based): OS version, Debian packages (dpkg) and running
# containers (Docker app). The packages are checked against Debian's advisories. Image SBOMs only if syft is installed.
# Run as root (sudo -i after SSH login; enable SSH under Control Panel → Terminal). Setup: the command from
# "+ Add host → Other device". Keep the script on a data volume, a firmware update may reset the system disk:
#   export LL_DIR=/volume1/lablantern   (before the setup command, and in the cron line)
# Cron (crontab -e as root):
#   17 * * * * LL_DIR=/volume1/lablantern sh /volume1/lablantern/ugreen.sh
set -eu
D=${LL_DIR:-/etc/lablantern-collector}
# shellcheck source=/dev/null # setzt ID, VERSION_ID, PRETTY_NAME
. /etc/os-release
os_id=$(printf %s "${ID:-debian}" | tr -cd 'a-z0-9._-')

TAB=$(printf '\t')
CR=$(printf '\r')
esc() { sed "s/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g; s/${TAB}/\\\\t/g; s/${CR}//g"; }

PKG_AWK='
function enc(s,   i, c, o) {
	o = ""
	for (i = 1; i <= length(s); i++) {
		c = substr(s, i, 1)
		o = o (c ~ /[A-Za-z0-9._~-]/ ? c : hex[c])
	}
	return o
}
BEGIN {
	for (i = 33; i < 127; i++) hex[sprintf("%c", i)] = sprintf("%%%02X", i)
	ns = ENVIRON["LL_NS"]; distro = ENVIRON["LL_DISTRO"]
}
$1 == "" || $2 == "" || $0 ~ /["\\]/ || $6 !~ / installed$/ { next }
{
	up = ""
	if ($4 != "" && ($4 != $1 || ($5 != "" && $5 != $2))) up = ($5 != "" && $5 != $2) ? $4 "@" $5 : $4
	printf "%s{\"ecosystem\":\"deb\",\"name\":\"%s\",\"version\":\"%s\"", (n++ ? "," : ""), $1, $2
	if (ns != "" && ($1 $2 $3 up) ~ /^[!-~]*$/) {
		purl = "pkg:deb/" enc(ns) "/" enc($1) "@" enc($2) "?" ($3 != "" ? "arch=" enc($3) "&" : "") \
			"distro=" enc(distro) (up != "" ? "&upstream=" enc(up) : "")
		if (length(purl) <= 500) printf ",\"purl\":\"%s\"", purl
	}
	printf "}"
}'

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

ugos=$(cat /etc/ugreen-version 2>/dev/null || true)   # UGOS-Version, falls das System sie dort ablegt
H=$(mktemp)
trap 'rm -f "$H"' EXIT
printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$(cat "$D/token")" > "$H"
{
	printf '{"schema":"v1","os":{"id":"%s","name":"%s","version":"%s"},"packages":[' \
		"$os_id" "$(printf 'UGOS Pro%s (%s)' "${ugos:+ $ugos}" "${PRETTY_NAME:-Debian}" | esc)" \
		"$(printf %s "${VERSION_ID:-?}" | esc)"
	# shellcheck disable=SC2016 # Platzhalter von dpkg-query, keine Shell-Variablen
	dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${Status}\n' |
		LC_ALL=C LL_NS=$os_id LL_DISTRO=$os_id${VERSION_ID:+-$VERSION_ID} awk -F'\t' "$PKG_AWK"
	printf '],"containers":['
	containers
	printf ']}'
} | curl -fsS --max-time 300 --cacert "$D/ca.crt" -H @"$H" --data-binary @- "$(cat "$D/url")/api/collector/v1/report"
