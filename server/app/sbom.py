"""SBOM aus den vom Agenten gemeldeten Paketen. Die PURLs folgen Syfts Schema (Distro-Namespace, Architektur,
Quellpaket als `upstream`): Ohne Quellpaket matcht Grype die Binärpakete nicht gegen die Distro-Advisories
und verpasst den Großteil der Funde (gemessen auf einem Ubuntu-24.04-Host: 675 statt 5181 CVEs)."""
from typing import Any
from urllib.parse import quote


def _enc(value: str) -> str:
    return quote(value, safe="")


def purl_for(pkg: dict[str, Any], os_id: str, os_version_id: str) -> str | None:
    kind = pkg.get("type")
    if kind not in ("deb", "rpm") or not pkg.get("name") or not pkg.get("version"):
        return None
    name, version = pkg["name"], pkg["version"]
    qualifiers: dict[str, str] = {}
    if pkg.get("arch"):
        qualifiers["arch"] = pkg["arch"]
    if os_id:
        qualifiers["distro"] = f"{os_id}-{os_version_id}" if os_version_id else os_id
    source = pkg.get("source") or ""
    if kind == "deb":
        source_version = pkg.get("source_version") or ""
        if source and (source != name or (source_version and source_version != version)):
            if source_version and source_version != version:
                qualifiers["upstream"] = f"{source}@{source_version}"
            else:
                qualifiers["upstream"] = source
    elif source and source != "(none)":
        qualifiers["upstream"] = source
    query = "&".join(f"{k}={_enc(v)}" for k, v in sorted(qualifiers.items()))
    namespace = f"{_enc(os_id)}/" if os_id else ""
    return f"pkg:{kind}/{namespace}{_enc(name)}@{_enc(version)}" + (f"?{query}" if query else "")


def build_cyclonedx(system_name: str, os_id: str, os_version_id: str, os_name: str,
                    packages: list[dict[str, Any]]) -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    if os_id:
        components.append({"type": "operating-system", "name": os_id, "version": os_version_id,
                           "description": os_name})
    for pkg in packages:
        purl = purl_for(pkg, os_id, os_version_id)
        if purl is None:
            continue
        components.append({"type": "library", "name": pkg["name"], "version": pkg["version"], "purl": purl})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "operating-system", "name": system_name, "version": os_name}},
        "components": components,
    }


# Collector-API (PLAN-extensions C): nur diese PURL-Typen gleichen Grype oder OSV gegen eine Datenbank ab. Pakete
# anderer Ökosysteme (opkg, Slackware, Synology …) landen nicht in der SBOM; die Matrix zeigt sie als n/a mit Grund.
SCANNABLE_PURL_TYPES = ("deb", "rpm", "apk", "npm", "pypi", "golang", "cargo", "gem", "nuget", "composer", "maven")
_LANGUAGE = ("npm", "pypi", "golang", "cargo", "gem", "nuget", "composer")
# Distro-Pakete nur für Distributionen mit Advisories in Grypes Datenbank; sonst hieße es "0 Funde" statt n/a
_DISTROS = {
    "deb": ("debian", "ubuntu", "raspbian", "kali", "linuxmint", "pop", "devuan"),
    "rpm": ("rhel", "centos", "rocky", "almalinux", "ol", "amzn", "sles", "opensuse-leap", "fedora", "photon",
            "mariner", "azurelinux"),
    "apk": ("alpine", "wolfi", "chainguard"),
}


def collector_purl(pkg: dict[str, Any], os_id: str, os_version: str) -> str | None:
    if pkg.get("purl"):
        kind = pkg["purl"].removeprefix("pkg:").split("/", 1)[0]
        if kind in _DISTROS and os_id not in _DISTROS[kind]:
            return None
        return pkg["purl"] if kind in SCANNABLE_PURL_TYPES else None
    eco, name, version = pkg["ecosystem"], pkg["name"], pkg["version"]
    if eco in _DISTROS and os_id not in _DISTROS[eco]:
        return None
    if eco in ("deb", "rpm"):
        return purl_for({"type": eco, "name": name, "version": version}, os_id, os_version)
    if eco == "apk":
        distro = f"{os_id}-{os_version}" if os_version else os_id
        return f"pkg:apk/{_enc(os_id)}/{_enc(name)}@{_enc(version)}?distro={_enc(distro)}"
    if eco in _LANGUAGE:
        return f"pkg:{eco}/{_enc(name)}@{_enc(version)}"
    return None


def packages_to_sbom(system_name: str, os_id: str, os_name: str, os_version: str,
                     packages: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, list[int]]]:
    """CycloneDX wie beim Agenten, dazu je Ökosystem [gemeldet, abgleichbar]. Die SBOM entsteht immer, auch ohne
    abgleichbares Paket: Dann findet der Scan eben nichts, und die Matrix sagt n/a statt eines Fehlers."""
    sbom = build_cyclonedx(system_name, os_id, os_version, os_name, [])
    ecosystems: dict[str, list[int]] = {}
    for pkg in packages:
        purl = collector_purl(pkg, os_id, os_version)
        count = ecosystems.setdefault(pkg["ecosystem"], [0, 0])
        count[0] += 1
        if purl is None:
            continue
        count[1] += 1
        sbom["components"].append({"type": "library", "name": pkg["name"], "version": pkg["version"], "purl": purl})
    return sbom, ecosystems


# Windows installed programs -> CPE 2.3 mapping so Grype can match well-known apps against NVD/KEV/EPSS.
_WINDOWS_CPE_RULES: tuple[tuple[str, str, str], ...] = (
    ("7-zip", "7-zip", "7-zip"),
    ("google chrome", "google", "chrome"),
    ("mozilla firefox", "mozilla", "firefox"),
    ("mozilla thunderbird", "mozilla", "thunderbird"),
    ("vlc media player", "videolan", "vlc_media_player"),
    ("notepad++", "notepad-plus-plus", "notepad\\+\\+"),
    ("putty", "putty", "putty"),
    ("winscp", "winscp", "winscp"),
    ("wireshark", "wireshark", "wireshark"),
    ("filezilla", "filezilla-project", "filezilla_client"),
    ("git", "git-scm", "git"),
    ("python 3", "python", "python"),
    ("node.js", "nodejs", "node.js"),
    ("docker desktop", "docker", "docker_desktop"),
    ("tailscale", "tailscale", "tailscale"),
    ("visual studio code", "microsoft", "visual_studio_code"),
    ("openssl", "openssl", "openssl"),
    ("teamviewer", "teamviewer", "teamviewer"),
    ("anydesk", "anydesk", "anydesk"),
    ("adobe acrobat", "adobe", "acrobat_reader"),
    ("zoom", "zoom", "zoom"),
    ("keepass", "keepass", "keepass"),
    ("bitwarden", "bitwarden", "bitwarden"),
    ("openvpn", "openvpn", "openvpn"),
    ("wireguard", "wireguard", "wireguard"),
    ("winrar", "rarlab", "winrar"),
    ("gimp", "gimp", "gimp"),
    ("libreoffice", "libreoffice", "libreoffice"),
    ("obs studio", "obsproject", "obs_studio"),
    ("curl", "haxx", "curl"),
)


def windows_cpe_for(name: str, version: str) -> str | None:
    """Maps a Windows DisplayName + DisplayVersion to a CPE 2.3 string for well-known software."""
    import re
    clean_name = (name or "").strip().lower()
    clean_ver = re.sub(r"[^0-9A-Za-z._+-]", "", (version or "").strip())
    if not clean_name or not clean_ver or not any(ch.isdigit() for ch in clean_ver):
        return None
    for prefix, vendor, product in _WINDOWS_CPE_RULES:
        if clean_name == prefix or clean_name.startswith(prefix + " ") or clean_name.startswith(prefix + "-"):
            return f"cpe:2.3:a:{vendor}:{product}:{clean_ver}:*:*:*:*:*:*:*"
    return None


def windows_software_to_sbom(system_name: str, os_name: str, os_version: str,
                             software: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Builds a CycloneDX 1.5 SBOM with CPEs for recognized Windows applications; None if none matched."""
    components: list[dict[str, Any]] = []
    seen = set()
    for app in software or []:
        name = (app.get("name") or "").strip()
        version = (app.get("version") or "").strip()
        cpe = windows_cpe_for(name, version)
        if not cpe or cpe in seen:
            continue
        seen.add(cpe)
        components.append({"type": "application", "name": name, "version": version, "cpe": cpe})
    if not components:
        return None
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "operating-system", "name": system_name, "version": os_name or os_version}},
        "components": [
            {"type": "operating-system", "name": "windows", "version": os_version, "description": os_name},
            *components,
        ],
    }
