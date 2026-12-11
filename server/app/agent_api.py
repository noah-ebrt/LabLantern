import hashlib
import ipaddress
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import and_, or_, select, update

from . import auth
from .connectors import connector_exposed
from .containers import container_diff, exposed_names, learn_baseline, running_names, set_expected
from .context import Context
from .coverage import SCANNER_SOURCES
from .earlywarning import recheck_after_report
from .guards import Guards, client_ip
from .models import AgentCommand, EnrollmentToken, Finding, ImageSbom, ScanRun, System
from .sbom import build_cyclonedx, windows_software_to_sbom
from .storage import from_agent
from .scanrun import (ACTIVE, IMAGE_ID, advance_collecting_runs, agent_should_report, image_sbom_path, remove_system_files,
                      sbom_path, system_images)
from .trust import ca_fingerprint
from .util import atomic_write_text, extract_bearer, version_tuple as _version

ARCHES = ("amd64", "arm64")
# Ausgelieferte Dateien: Pakete (.deb/.rpm) für Installation und Update, rohe Binaries nur zum Herunterladen.
PACKAGES = tuple(f"{a}.{p}" for a in ARCHES for p in ("deb", "rpm"))
# Windows: eine einzelne .exe je Architektur, die ihren Dienst selbst einrichtet (ab Agent 0.20)
WINDOWS_FILES = tuple(f"windows-{a}.exe" for a in ARCHES)
DOWNLOADS = ARCHES + PACKAGES + WINDOWS_FILES
WINDOWS = "windows"   # host_type des Windows-Agenten: meldet Version, Updates und Neustart, keine Pakete
WINDOWS_UNINSTALL = '& "$env:ProgramFiles\\LabLantern\\lablantern-agent.exe" uninstall'
ERROR_KEYS = ("packages", "containers", "security_updates")
# gleiche Liste im Agenten (collector): Traefik-Router ja, Middlewares und Services nie (Basic-Auth …)
SAFE_LABEL_PREFIXES = ("com.docker.compose.", "org.opencontainers.", "traefik.http.routers.", "traefik.tcp.routers.")
SAFE_LABEL_KEYS = frozenset({"traefik.enable"})
INIT_WINDOW = 180.0     # so lange darf ein frisch freigegebener Agent bis zum ersten Report brauchen
INIT_WINDOW_WINDOWS = 900.0   # Windows fragt für den Report erst Windows Update, das dauert Minuten
STALE_HOURS = 24
ONLINE_WINDOW = 120.0   # letzter Long-Poll jünger als das: verbunden
MAX_HOST_SBOM_BYTES = 2 << 30   # alle Image-SBOMs eines Hosts zusammen: ein übernommener Agent füllt nicht die Platte

log = logging.getLogger(__name__)


def system_state(ctx: Context, r: System) -> str:
    """pending | revoked | initializing | error (kein erster Report) | offline (veraltet) | online"""
    if r.status == "connector":   # TrueNAS/Home Assistant: letzter API-Abruf gelungen und frisch
        fresh = r.last_seen is not None and (datetime.now(timezone.utc) - r.last_seen).total_seconds() <= STALE_HOURS * 3600
        return "online" if fresh and "connector" not in json.loads(r.collection_errors or "{}") else "offline"
    if r.status != "active":
        return r.status
    if r.awaiting_report_since is not None:
        window = INIT_WINDOW_WINDOWS if r.host_type == "windows" else INIT_WINDOW
        return "initializing" if ctx.clock() - r.awaiting_report_since < window else "error"
    seen = r.last_seen
    if seen is None:
        return "error"
    return "offline" if (datetime.now(timezone.utc) - seen).total_seconds() > STALE_HOURS * 3600 else "online"


def has_agent(r: System) -> bool:
    """Connectors (TrueNAS, Home Assistant) und Collector-Geräte haben keinen Agenten zum Aktualisieren."""
    return r.status != "connector" and r.host_type != "collector"


def is_connected(ctx: Context, r: System) -> bool:
    return r.last_contact is not None and ctx.clock() - r.last_contact < ONLINE_WINDOW


SIGNED_TYPES = ("reboot", "update_agent", "uninstall")
COMMAND_TTL = 300.0     # nicht abgeholte Befehle verfallen nach 5 min
SENT_TIMEOUT = 900.0    # abgeholt, aber nach 15 min keine Antwort: gescheitert (Update braucht am längsten)


def pending_actions(ctx: Context, s) -> dict[int, str]:
    """Laufende gefährliche Aktion je System. Solange eine läuft, nimmt der Server keine weitere an."""
    now = ctx.clock()
    rows = s.execute(select(AgentCommand.system_id, AgentCommand.type).where(
        AgentCommand.type.in_(SIGNED_TYPES),
        or_(and_(AgentCommand.status == "queued", AgentCommand.created_at >= now - COMMAND_TTL),
            and_(AgentCommand.status == "sent", AgentCommand.sent_at >= now - SENT_TIMEOUT)))).all()
    return {sid: typ for sid, typ in rows}


def live_snapshot(ctx: Context) -> dict:
    """Zeitabhängige Anzeige je System; ändert sie sich, meldet der Live-Wächter „systems“."""
    with ctx.session_factory() as s:
        actions = pending_actions(ctx, s)
        return {r.id: (system_state(ctx, r), is_connected(ctx, r), actions.get(r.id))
                for r in s.scalars(select(System))}


class EnrollIn(BaseModel):
    enrollment_token: str = Field(min_length=1, max_length=100)
    hostname: str = Field(min_length=1, max_length=100)
    ip: str = Field(default="", max_length=64)
    host_type: str = Field(default="linux", max_length=20)
    agent_version: str = Field(default="0.1.0", max_length=32)


class ContainerInfo(BaseModel):
    id: str = Field(default="", max_length=80)
    name: str = Field(default="", max_length=200)
    image: str = Field(default="", max_length=500)
    image_id: str = Field(default="", max_length=200)
    repo_digests: list[str] = Field(default_factory=list, max_length=50)
    ports: list[int] = Field(default_factory=list, max_length=200)
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("labels")
    @classmethod
    def _harmless_labels(cls, v: dict[str, str]) -> dict[str, str]:
        # Labels tragen oft Zugangsdaten (Traefik-Basic-Auth, OAuth …); gespeichert wird nur Unverfängliches.
        return {k: val for k, val in v.items() if k in SAFE_LABEL_KEYS or k.startswith(SAFE_LABEL_PREFIXES)}
    created: str = Field(default="", max_length=40)
    state: str = Field(default="running", max_length=40)
    runtime: Literal["docker", "podman"] = "docker"   # ab Agent 0.17; ältere melden nur Docker
    privileged: bool = False
    network_mode: str = Field(default="", max_length=40)
    docker_socket: bool = False
    readonly_rootfs: bool = False
    user: str = Field(default="", max_length=80)


class PackageIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(min_length=1, max_length=200)
    arch: str = Field(default="", max_length=40)
    source: str = Field(default="", max_length=300)
    source_version: str = Field(default="", max_length=200)
    type: str = Field(default="deb", max_length=16)


class UpdateIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    to: str = Field(default="", max_length=200)
    from_: str = Field(default="", max_length=200, alias="from")


class StoragePoolIn(BaseModel):
    name: str = Field(max_length=100)
    kind: str = Field(default="", max_length=40)
    vdevs: list[str] = Field(default_factory=list, max_length=100)
    status: str = Field(default="", max_length=40)
    size: int = Field(default=0, ge=0)
    alloc: int = Field(default=0, ge=0)
    disks: list[str] = Field(default_factory=list, max_length=500)


class StorageDiskIn(BaseModel):
    name: str = Field(max_length=100)
    model: str = Field(default="", max_length=200)
    serial: str = Field(default="", max_length=100)
    size: int = Field(default=0, ge=0)
    type: str = Field(default="", max_length=10)
    status: str = Field(default="", max_length=40)
    smart: str = Field(default="", max_length=20)
    temp: int | None = Field(default=None, ge=-50, le=200)
    pool: str = Field(default="", max_length=100)
    detail: str = Field(default="", max_length=300)


class StorageIn(BaseModel):
    pools: list[StoragePoolIn] = Field(default_factory=list, max_length=200)
    disks: list[StorageDiskIn] = Field(default_factory=list, max_length=500)
    error: str = Field(default="", max_length=300)


class SoftwareIn(BaseModel):
    name: str = Field(max_length=300)
    version: str = Field(default="", max_length=100)
    publisher: str = Field(default="", max_length=200)


class ProtectionIn(BaseModel):
    antivirus: str = Field(default="unknown", pattern=r"^(on|off|unknown)$")
    antivirus_name: str = Field(default="", max_length=200)
    signature_age_days: int | None = Field(default=None, ge=0, le=1_000_000)
    antivirus_outdated: bool = False
    firewall: str = Field(default="unknown", pattern=r"^(on|off|unknown)$")
    firewall_off: list[str] = Field(default_factory=list, max_length=10)
    detail: str = Field(default="", max_length=500)


class GpuIn(BaseModel):
    name: str = Field(default="", max_length=200)
    driver: str = Field(default="", max_length=120)
    driver_version: str = Field(default="", max_length=120)
    driver_date: str = Field(default="", max_length=20)


class DriverUpdateIn(BaseModel):
    name: str = Field(max_length=400)
    kind: str = Field(default="", max_length=120)
    current: str = Field(default="", max_length=120)
    available: str = Field(default="", max_length=120)


class HardwareIn(BaseModel):
    """Hardware und angebotene Treiber/Firmware (ab 0.22). Großzügige Grenzen: Der Agent kürzt darunter, ein 422
    würde den ganzen Bericht verwerfen."""
    vendor: str = Field(default="", max_length=200)
    model: str = Field(default="", max_length=200)
    virtual: bool = False
    bios_vendor: str = Field(default="", max_length=200)
    bios_version: str = Field(default="", max_length=200)
    bios_date: str = Field(default="", max_length=20)
    cpu: str = Field(default="", max_length=200)
    cpu_threads: int = 0
    memory_bytes: int = 0
    gpus: list[GpuIn] = Field(default_factory=list, max_length=20)
    cpu_flaws: dict[str, str] = Field(default_factory=dict, max_length=80)
    updates: list[DriverUpdateIn] = Field(default_factory=list, max_length=200)
    updates_source: str = Field(default="", pattern=r"^(windows-update|fwupd)?$")
    updates_error: str = Field(default="", max_length=500)
    error: str = Field(default="", max_length=500)


class LoginIn(BaseModel):
    user: str = Field(default="", max_length=120)
    origin: str = Field(default="", max_length=120)
    method: str = Field(default="ssh", pattern=r"^(ssh|rdp)$")
    auth: str = Field(default="", max_length=60)
    at: int = 0


class StatsIn(BaseModel):
    """Kennzahlen zum Zeitpunkt des Berichts (ab 0.22): nur zur Anzeige."""
    boot_time: int = 0
    load_avg: list[float] = Field(default_factory=list, max_length=3)
    memory_available: int = 0
    disk_total: int = 0
    disk_free: int = 0
    last_login: LoginIn | None = None


class HostPostureIn(BaseModel):
    firewall: str = Field(default="unknown", pattern=r"^(on|off|unknown)?$")
    firewall_tool: str = Field(default="", max_length=40)
    ssh_permit_root: str = Field(default="", max_length=40)
    ssh_password_auth: str = Field(default="", max_length=40)
    auto_updates: str = Field(default="unknown", pattern=r"^(on|off|unknown)?$")


class AgentReportIn(BaseModel):
    agent_version: str = Field(default="0.1.0", max_length=32)
    os_name: str = Field(default="", max_length=200)
    os_id: str = Field(default="", max_length=40, pattern=r"^[a-z0-9._-]*$")
    os_version_id: str = Field(default="", max_length=40, pattern=r"^[A-Za-z0-9._-]*$")
    kernel: str = Field(default="", max_length=100)
    arch: str = Field(default="", max_length=40)
    security_updates_count: int = Field(default=0, ge=0, le=1_000_000)
    security_updates_known: bool = True
    security_updates: list[UpdateIn] = Field(default_factory=list, max_length=2000)   # welche (ab 0.15)
    reboot_required: bool = False
    containers: list[ContainerInfo] = Field(default_factory=list, max_length=5000)
    host_ports: list[int] = Field(default_factory=list, max_length=2000)   # Dienste des Hosts (ab 0.14)
    packages: list[PackageIn] = Field(default_factory=list, max_length=100_000)
    storage: StorageIn | None = None   # Laufwerke und Pools, nur auf echter Hardware (ab 0.18)
    software: list[SoftwareIn] = Field(default_factory=list, max_length=5000)   # Programme, nur Windows (ab 0.21)
    protection: ProtectionIn | None = None   # Virenschutz und Firewall, nur Windows (ab 0.21)
    hardware: HardwareIn | None = None   # ab 0.22
    stats: StatsIn | None = None   # ab 0.22
    posture: HostPostureIn | None = None   # Linux-Härtung (Firewall, SSH, Auto-Updates)
    collection_errors: dict[str, str] = Field(default_factory=dict)


def resolve_removed_packages(s, system_id: int, sbom: dict, now: datetime) -> None:
    """Scanner-Funde des Hosts, deren Paket in dieser Version nicht mehr installiert ist, gleich mit dem Bericht
    erledigen statt erst im nächsten Lauf: Nach `apt purge` oder einem Update stand sonst stundenlang ein Befehl da,
    der nichts mehr findet. Nicht während eines Laufs: Der gleicht selbst ab, und ein Ergebnis aus der älteren SBOM
    käme sonst als „neu“ zurück. Ein Fehler hier darf den Bericht nie scheitern lassen."""
    try:
        if s.scalar(select(ScanRun.id).where(ScanRun.status.in_(ACTIVE)).limit(1)) is not None:
            return
        installed = {(c["name"], c["version"]) for c in sbom["components"] if c["type"] == "library"}
        scope = (Finding.system_id == system_id, Finding.target == "host", Finding.status.in_(("open", "accepted")),
                 Finding.source.in_(SCANNER_SOURCES))
        pairs = s.execute(select(Finding.component, Finding.installed_version).where(*scope).distinct()).tuples()
        for component, version in [p for p in pairs if p not in installed]:
            s.execute(update(Finding).where(*scope, Finding.component == component,
                                            Finding.installed_version == version)
                      .values(status="resolved", resolved_at=now))
        s.commit()
    except Exception:
        s.rollback()
        log.exception("Resolving findings of removed packages after a report failed")


def agent_file(ctx: Context, name: str):
    """Pfad einer ausgelieferten Datei (None ohne Agent-Verzeichnis). Nur die Linux-Dateien tragen "linux" im Namen."""
    if not ctx.agent_dir():
        return None
    return ctx.agent_dir() / (f"lablantern-agent-{name}" if name in WINDOWS_FILES else f"lablantern-agent-linux-{name}")


def agent_packages(ctx: Context, names: tuple[str, ...] = PACKAGES) -> dict[str, str | None]:
    """SHA-256 der Agent-Dateien, die dieser Server ausliefert (None = nicht vorhanden)."""
    out: dict[str, str | None] = {}
    for name in names:
        path = agent_file(ctx, name)
        out[name] = hashlib.sha256(path.read_bytes()).hexdigest() if path and path.is_file() else None
    return out


def _public_endpoint(ctx: Context, host_header: str) -> str:
    """Adresse, unter der Agenten den Server erreichen. Der Host-Header zählt nur, wenn er ein konfigurierter
    Name ist; sonst käme eine fremde Adresse in einen Befehl, den der Admin kopiert und als root ausführt."""
    allowed = [h for h in ctx.settings.hostnames if h.lower() != "localhost"] or ["localhost"]
    m = re.match(r"^(?P<host>\[[0-9a-fA-F:]+\]|[^:]+)(?::(?P<port>\d{1,5}))?$", host_header or "")
    if m and m["host"].lower() in {h.lower() for h in allowed}:
        return f"https://{m['host']}:{m['port'] or ctx.settings.public_port}"
    return f"https://{allowed[0]}:{ctx.settings.public_port}"


def _agent_endpoint(ctx: Context, host_header: str) -> str:
    """Adresse für Agenten: bevorzugt eine konfigurierte IP. Neue Hosts nutzen oft nicht den DNS, der
    Namen wie lablantern.lan kennt; Agenten brauchen den Namen nicht (der ist nur für Passkeys im Browser)."""
    for h in ctx.settings.hostnames:
        try:
            ipaddress.ip_address(h.strip("[]"))
        except ValueError:
            continue
        return f"https://{h}:{ctx.settings.public_port}"
    return _public_endpoint(ctx, host_header)


# Ab dieser Agent-Version: Pairing mit Commit/Reveal, `setup --ca-fingerprint` und `--passkeys-sha256`.
# Ältere Agenten kennen die Optionen nicht; ihnen wird `setup` gar nicht erst angeboten.
SECURE_SETUP_VERSION = (0, 12, 0)


def _trust_pin(ctx: Context, version: str) -> str:
    """`--passkeys-sha256 …` für den Befehl, den der Admin kopiert: Der Agent übernimmt dann als erste Passkey-Liste
    nur genau diese (statt irgendeiner, die ein übernommener Master später liefert)."""
    if _version(version) < SECURE_SETUP_VERSION:
        return ""
    from .passkeys import trust_for_agents   # spät importiert: passkeys importiert agent_api
    with ctx.session_factory() as s:
        trust = trust_for_agents(s)
    return f" --passkeys-sha256 {hashlib.sha256(trust['envelope'].encode()).hexdigest()}" if trust else ""


def _install_cmd(base: str, token: str, fp: str, sums: dict[str, str | None], pin: str = "") -> str | None:
    part = _package_part(base, sums)
    if part is None:
        return None
    # enroll startet den Daemon neu, danach meldet er sofort
    return f"{part} && sudo lablantern-agent enroll --server {base} --token {token} --ca-fingerprint {fp}{pin}"


def _windows_part(base: str, sums: dict[str, str | None]) -> str | None:
    """Eine Zeile für eine PowerShell mit Administratorrechten (ab Windows PowerShell 5.1, deshalb `;` statt `&&`):
    lädt die .exe, prüft die Prüfsumme und ruft sie auf. `throw` bricht die ganze Zeile ab; fehlt die Datei, ist
    der Hash leer und es kommt ebenfalls dazu. `curl.exe` gehört seit Windows 10 1803 und Server 2019 zum System."""
    available = {n.removeprefix("windows-").removesuffix(".exe"): s for n, s in sums.items() if s}
    if not available:
        return None
    table = ";".join(f"{arch}='{s}'" for arch, s in available.items())
    return (
        "$a=if($env:PROCESSOR_ARCHITECTURE -eq 'ARM64'){'arm64'}else{'amd64'}; "
        f"$s=@{{{table}}}[$a]; "
        "$f=\"$env:TEMP\\lablantern-agent.exe\"; "
        f"curl.exe -fsSLk \"{base}/api/agent/download/windows-$a.exe\" -o $f; "
        "if(-not $s -or (Get-FileHash $f -Algorithm SHA256).Hash -ne $s){throw 'Download failed or checksum mismatch'}; "
        "& $f"
    )


def windows_commands(base: str, token: str, fp: str, sums: dict[str, str | None]) -> dict[str, str] | None:
    """Befehle für den Windows-Agenten; None, solange dieser Master keine Windows-Datei ausliefert."""
    part = _windows_part(base, sums)
    if part is None:
        return None
    return {
        "setup_cmd": f"{part} setup --master {base} --ca-fingerprint {fp}",
        "install_cmd": f"{part} enroll --server {base} --token {token} --ca-fingerprint {fp}",
        "update_cmd": f"{part} install",   # ersetzt Programm und Dienst, behält die Konfiguration
        "uninstall_cmd": WINDOWS_UNINSTALL,
    }


class ImageSbomIn(BaseModel):
    image_id: str = Field(max_length=80)
    sbom: dict[str, Any] | None = None
    error: str = Field(default="", max_length=500)


def _package_part(base: str, sums: dict[str, str | None]) -> str | None:
    """Lädt das passende Paket, prüft die Prüfsumme und installiert es. Das Paket legt den Benutzer
    LabLantern und die systemd-Units an und räumt eine alte Handinstallation (bis 0.5.x) weg."""
    available = {n: s for n, s in sums.items() if s}
    if not available:
        return None
    cases = " ".join(f"{n}) SUM={s};;" for n, s in available.items())
    return (
        "ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && "
        "if command -v dpkg >/dev/null; then PKG=deb; else PKG=rpm; fi && "
        f"case \"$ARCH.$PKG\" in {cases} *) echo \"no agent package for $ARCH.$PKG\" >&2; exit 1;; esac && "
        "T=$(mktemp -d) && "
        f"curl -fsSLk \"{base}/api/agent/download/$ARCH.$PKG\" -o \"$T/lablantern-agent.$PKG\" && "
        "echo \"$SUM  $T/lablantern-agent.$PKG\" | sha256sum -c - && "
        "if [ \"$PKG\" = deb ]; then sudo dpkg -i \"$T/lablantern-agent.deb\"; "
        "else sudo rpm -U --replacepkgs \"$T/lablantern-agent.rpm\"; fi && "
        "rm -rf \"$T\""
    )


def sbom_room(path, size: int, running: set[str]) -> bool:
    """Passt eine Image-SBOM dieser Größe noch in den Platz des Hosts? Wenn nicht, zuerst die SBOMs der Images
    löschen, die laut Inventar nicht mehr laufen."""
    def used() -> int:
        total = 0
        for f in path.parent.glob("*.json"):
            if f != path:
                try:
                    total += f.stat().st_size
                except OSError:
                    pass
        return total
    if not path.parent.is_dir() or used() + size <= MAX_HOST_SBOM_BYTES:
        return True
    for f in path.parent.glob("*.json"):
        if f"sha256:{f.stem}" not in running:
            f.unlink(missing_ok=True)
    return used() + size <= MAX_HOST_SBOM_BYTES


def agent_system(s, authorization: str | None) -> System:
    raw = extract_bearer(authorization)
    if not raw:
        raise HTTPException(401, "Authorization header with bearer token required")
    token_hash = auth.sha256_hex(raw)
    system = s.scalar(select(System).where(System.agent_token_hash == token_hash))
    if not system or system.host_type == "collector":   # Collector-Token gelten nur für /api/collector/v1
        raise HTTPException(401, "Invalid agent token")
    if system.status == "pending":
        raise HTTPException(403, "System is waiting for approval by the administrator")
    if system.status == "revoked":
        raise HTTPException(403, "Agent access for this system was revoked")
    if system.status == "connector":   # hat kein Token; nur zur Sicherheit
        raise HTTPException(403, "System is read through a connector")
    return system


def build_agent_router(ctx: Context, guards: Guards) -> APIRouter:
    router = APIRouter()

    # --- Verwaltung (Admin) ---

    @router.post("/systems/enrollment-token")
    def create_enrollment_token(request: Request, found=Depends(guards.require_admin)):
        fp = ca_fingerprint(ctx.settings)
        if fp is None:
            raise HTTPException(503, "Root certificate of the TLS layer unreadable: without its fingerprint "
                                     "no agent can be set up securely")
        raw_token = auth.new_token(24)
        expires_at = ctx.clock() + 3600.0
        with ctx.session_factory() as s:
            s.add(EnrollmentToken(token_hash=auth.sha256_hex(raw_token), expires_at=expires_at))
            ctx.audit(s, found[0].username, "agent.enrollment_token_created")
            s.commit()
        base = _agent_endpoint(ctx, request.headers.get("host", ""))
        version = ctx.settings_agent_version()
        pin = _trust_pin(ctx, version)
        pkgs = agent_packages(ctx)
        part = _package_part(base, pkgs)
        return {
            "token": raw_token,
            "expires_at": expires_at,
            "server_url": base,
            "ca_fingerprint": fp,
            "enroll_cmd": f"lablantern-agent enroll --server {base} --token {raw_token} --ca-fingerprint {fp}{pin}",
            "install_cmd": _install_cmd(base, raw_token, fp, pkgs, pin),
            # ohne Token, mit Pairing-Code; der Fingerabdruck im Befehl macht einen falschen Master sofort sichtbar
            "setup_cmd": (f"{part} && sudo lablantern-agent setup --master {base} --ca-fingerprint {fp}{pin}"
                          if part and _version(version) >= SECURE_SETUP_VERSION else None),
            "windows": windows_commands(base, raw_token, fp, agent_packages(ctx, WINDOWS_FILES)),
        }

    def system_dict(r: System, detail: bool = False, actions: dict[int, str] | None = None,
                    newest_version: str | None = None) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        seen = r.last_seen
        age = round((now - seen).total_seconds() / 3600, 1) if seen else None
        newest = ctx.settings_agent_version() if newest_version is None else newest_version
        out = {
            "id": r.id, "name": r.name, "host_type": r.host_type, "ip": r.ip, "status": r.status,
            "state": system_state(ctx, r),
            "pending_action": (actions or {}).get(r.id),   # update_agent | reboot | uninstall, solange offen
            "agent_version": r.agent_version,
            "enrolled_at": r.enrolled_at.isoformat() if r.enrolled_at else None,
            "last_seen": r.last_seen.isoformat() if r.last_seen else None,
            "age_hours": age, "is_stale": age is None or age > STALE_HOURS,
            "security_updates_count": r.security_updates_count, "reboot_required": r.reboot_required,
            "container_count": r.container_count,
            "collection_errors": json.loads(r.collection_errors or "{}"),
            "sbom_updated_at": r.sbom_updated_at.isoformat() if r.sbom_updated_at else None,
            # Connectors (Home Assistant, TrueNAS) haben keinen Agenten
            "agent_outdated": has_agent(r) and _version(r.agent_version) < _version(newest),
            # hält gerade eine Long-Poll-Verbindung (ab 0.7): Befehle kommen in Sekunden an
            "online": is_connected(ctx, r),
            # vor 0.3.0: kein CA-Pinning und kein systemd-Dienst, ein Binary-Update reicht nicht
            "needs_reenroll": has_agent(r) and _version(r.agent_version) < (0, 3, 0),
        }
        if r.status == "connector":
            data = json.loads(r.inventory_json or "{}").get("connector") or {}
            out["connector"] = {"kind": r.host_type, "version": data.get("version", "")}
        if detail:
            try:
                out["inventory"] = json.loads(r.inventory_json)
            except json.JSONDecodeError:
                out["inventory"] = {}
            out["containers_expected"] = container_diff(r)
            out["exposed_containers"] = sorted(exposed_names(r))
        return out

    @router.get("/systems/agent-update")
    def agent_update(request: Request, _found=Depends(guards.require_session)):
        """Aktualisieren installiert das neue Paket; Konfiguration und Token bleiben, kein neues enroll nötig.
        Das Paket startet den Daemon neu, der dann sofort mit der neuen Version meldet."""
        from .models import setting
        from .releases import STATUS_KEY

        base = _agent_endpoint(ctx, request.headers.get("host", ""))
        with ctx.session_factory() as s:
            check = setting(s, STATUS_KEY)
        # last_check: wann der Master zuletzt nach einem neuen Release gesucht hat (stündlich) und mit welchem Ergebnis
        return {"version": ctx.settings_agent_version(), "update_cmd": _package_part(base, agent_packages(ctx)),
                "last_check": check}

    @router.get("/systems")
    def list_systems(_found=Depends(guards.require_session)):
        newest = ctx.settings_agent_version()
        with ctx.session_factory() as s:
            actions = pending_actions(ctx, s)
            return [system_dict(r, actions=actions, newest_version=newest)
                    for r in s.scalars(select(System).order_by(System.name))]

    @router.get("/systems/{system_id}")
    def get_system(system_id: int, _found=Depends(guards.require_session)):
        newest = ctx.settings_agent_version()
        with ctx.session_factory() as s:
            system = s.get(System, system_id)
            if not system:
                raise HTTPException(404, "System not found")
            out = system_dict(system, detail=True, actions=pending_actions(ctx, s), newest_version=newest)
            out["exposed_auto"] = connector_exposed(s).get(system_id, {})   # NPM/Router: {Name: [Quellen]}
            from .exposure import exposure_via
            out["exposed_via"] = exposure_via(s).get(system_id, {})   # {Name: ["via NPM: app.example.com", …]}
            return out

    def set_status(system_id: int, status: str, action: str, text: str, found):
        with ctx.session_factory() as s:
            system = s.get(System, system_id)
            if not system:
                raise HTTPException(404, "System not found")
            if status == "deleted":
                s.delete(system)
            else:
                if system.status == "connector":
                    raise HTTPException(409, "Connectors are managed under appliances, not approved or revoked")
                if status == "active" and system.status != "active":
                    system.awaiting_report_since = ctx.clock()   # bis zum ersten Report: „Initialisierung“
                system.status = status
            ctx.audit(s, found[0].username, action, f"System {system.name} {text}")
            s.commit()
        return {"ok": True}

    @router.post("/systems/{system_id}/approve")
    def approve_system(system_id: int, found=Depends(guards.require_admin)):
        return set_status(system_id, "active", "system.approved", "approved", found)

    @router.post("/systems/{system_id}/revoke")
    def revoke_system(system_id: int, found=Depends(guards.require_admin)):
        return set_status(system_id, "revoked", "system.revoked", "revoked", found)

    @router.delete("/systems/{system_id}")
    def delete_system(system_id: int, found=Depends(guards.require_admin)):
        result = set_status(system_id, "deleted", "system.deleted", "deleted", found)
        remove_system_files(ctx, system_id)
        return result

    @router.post("/systems/{system_id}/containers/expected")
    def accept_containers(system_id: int, found=Depends(guards.require_admin)):
        """Die gerade laufenden Container werden der neue Soll-Zustand."""
        with ctx.session_factory() as s:
            system = s.get(System, system_id)
            if not system:
                raise HTTPException(404, "System not found")
            names = running_names(system)
            set_expected(system, names)
            ctx.audit(s, found[0].username, "system.containers_expected",
                      f"System {system.name}: {len(names)} running containers set as expected")
            s.commit()
        return {"ok": True, "expected": sorted(names)}

    class ExposedIn(BaseModel):
        containers: list[str] = Field(default_factory=list, max_length=500)

    @router.put("/systems/{system_id}/exposed")
    def set_exposed(system_id: int, body: ExposedIn, found=Depends(guards.require_admin)):
        """Von Hand als internet-erreichbar markierte Container (Portfreigaben, eigene Proxys). Wirkt ab dem
        nächsten Lauf auf die Stufen (PLAN Abschnitt 5)."""
        names = sorted({n.strip()[:200] for n in body.containers if n.strip()})
        with ctx.session_factory() as s:
            system = s.get(System, system_id)
            if not system:
                raise HTTPException(404, "System not found")
            system.exposed_containers = json.dumps(names)
            ctx.audit(s, found[0].username, "system.exposed",
                      f"System {system.name}: internet-exposed containers = {', '.join(names) or 'none'}")
            s.commit()
        return {"ok": True, "exposed": names}

    # --- Agent ---

    @router.get("/agent/download/{name}")
    def download(name: str):
        if name not in DOWNLOADS or not ctx.agent_dir():
            raise HTTPException(404, "Unknown architecture or package type")
        path = agent_file(ctx, name)
        if not path.is_file():
            raise HTTPException(404, "Agent file not available")
        suffix = name.partition(".")[2]
        return FileResponse(path, media_type="application/octet-stream",
                            filename=f"lablantern-agent.{suffix}" if suffix else "lablantern-agent")

    @router.get("/agent/release/{name}")
    def release_manifest(name: str):
        """Signiertes Manifest des ausgelieferten Releases; der Agent prüft es selbst gegen den Release-Schlüssel."""
        if name not in ("manifest.json", "manifest.json.sig") or not ctx.agent_dir():
            raise HTTPException(404, "Unknown file")
        path = ctx.agent_dir() / name
        if not path.is_file():
            raise HTTPException(404, "No signed release available")
        return FileResponse(path, media_type="application/octet-stream")

    @router.post("/agent/enroll")
    def agent_enroll(body: EnrollIn, request: Request):
        token_hash = auth.sha256_hex(body.enrollment_token)
        with ctx.session_factory() as s:
            token_row = s.get(EnrollmentToken, token_hash)
            if token_row is None or token_row.expires_at <= ctx.clock():
                raise HTTPException(400, "Invalid or expired one-time token")
            s.delete(token_row)  # nur einmal verwendbar
            agent_token = auth.new_token(32)
            ip = body.ip or client_ip(request)
            system = s.scalar(select(System).where(System.name == body.hostname))
            if system is None:
                system = System(name=body.hostname, host_type=body.host_type, ip=ip, status="pending",
                                agent_token_hash=auth.sha256_hex(agent_token), agent_version=body.agent_version)
                s.add(system)
            else:  # erneute Anmeldung: neues Token, alte Freigabe erlischt
                if system.status == "connector" or system.host_type == "collector":
                    raise HTTPException(409, f"A {system.host_type} system named {body.hostname!r} already exists")
                system.ip, system.status = ip, "pending"
                system.agent_token_hash = auth.sha256_hex(agent_token)
                system.agent_version = body.agent_version
            s.flush()
            system_id = system.id
            ctx.audit(s, body.hostname, "agent.enrolled", f"Agent {body.hostname} enrolled (waiting for approval)")
            s.commit()
        return {"ok": True, "system_id": system_id, "agent_token": agent_token, "status": "pending"}

    @router.post("/agent/poll")
    def agent_poll(authorization: str | None = Header(None)):
        """Der Agent fragt alle paar Minuten: soll ich jetzt melden? (fällig oder frische Daten angefordert)"""
        with ctx.session_factory() as s:
            system = agent_system(s, authorization)
        return {"report": agent_should_report(ctx, system)}

    @router.post("/agent/image-sbom")
    def image_sbom(body: ImageSbomIn, authorization: str | None = Header(None)):
        with ctx.session_factory() as s:
            system = agent_system(s, authorization)
            if not IMAGE_ID.match(body.image_id):
                raise HTTPException(422, "invalid image ID")
            running = {i["id"] for i in system_images(system)}
            if body.image_id not in running:
                raise HTTPException(403, "According to the inventory this image does not run on this host")
            path = image_sbom_path(ctx, system.id, body.image_id)
            row = s.get(ImageSbom, (system.id, body.image_id)) or ImageSbom(system_id=system.id, image_id=body.image_id)
            data = json.dumps(body.sbom) if body.sbom is not None else ""
            if body.sbom is None:
                row.error = body.error.strip()[:300] or "agent sent no SBOM"
            elif not sbom_room(path, len(data), running):
                row.error = f"image SBOMs of this host exceed {MAX_HOST_SBOM_BYTES >> 30} GB"
            else:
                atomic_write_text(path, data)
                row.error = ""
            row.created_at = datetime.now(timezone.utc)
            s.merge(row)
            s.commit()
        advance_collecting_runs(ctx)
        return {"ok": True}

    def _authorize_report(authorization: str | None) -> tuple[int, bool]:
        with ctx.session_factory() as s:
            system = agent_system(s, authorization)
            return system.id, system.host_type == WINDOWS

    def _store_report(system_id: int, windows: bool, body: AgentReportIn, ip: str) -> list[str]:
        errors = {k: v.strip()[:300] for k, v in body.collection_errors.items() if k in ERROR_KEYS and v.strip()}
        if not body.security_updates_known:
            errors.setdefault("security_updates", "security updates could not be determined")
        if "packages" not in errors:
            if not body.os_id:
                errors["packages"] = "agent reports no OS ID (update the agent)"
            elif not body.packages and not windows:
                errors["packages"] = "agent reported no packages"
        sbom = None
        if "packages" not in errors and not windows:
            sbom = build_cyclonedx("", body.os_id, body.os_version_id, body.os_name,
                                   [p.model_dump() for p in body.packages])
            if not any(c["type"] == "library" for c in sbom["components"]):
                sbom, errors["packages"] = None, "no usable packages (unknown package manager)"
        elif windows and body.software:
            # Windows: bekannte installierte Programme als CPE-SBOM für Grype
            sbom = windows_software_to_sbom("", body.os_name, body.os_version_id,
                                            [a.model_dump() for a in body.software])

        now = datetime.now(timezone.utc)
        with ctx.session_factory() as s:
            system = s.get(System, system_id)
            if system is None or system.status != "active":
                raise HTTPException(403, "Agent access for this system was revoked")
            system.last_seen = now
            system.awaiting_report_since = None   # erster Report nach der Freigabe ist da
            system.ip = ip   # folgt DHCP-Wechseln; Caddy reicht die echte Adresse durch
            system.agent_version = body.agent_version or system.agent_version
            system.security_updates_count = body.security_updates_count
            system.reboot_required = body.reboot_required
            system.container_count = len(body.containers)
            system.collection_errors = json.dumps(errors)
            system.inventory_json = json.dumps({
                "os_name": body.os_name, "os_id": body.os_id, "os_version_id": body.os_version_id,
                "kernel": body.kernel, "arch": body.arch,
                "containers": [c.model_dump() for c in body.containers], "host_ports": body.host_ports,
                "packages_count": len(body.packages), "has_sbom": sbom is not None,
                "security_updates": [{"name": u.name, "from": u.from_, "to": u.to} for u in body.security_updates],
                **({"storage": from_agent(body.storage.model_dump())} if body.storage else {}),
                **({"software": [a.model_dump() for a in body.software],
                    "protection": body.protection.model_dump() if body.protection else None} if windows else {}),
                "hardware": body.hardware.model_dump() if body.hardware else None,
                "stats": body.stats.model_dump() if body.stats else None,
                **({"posture": body.posture.model_dump()} if body.posture else {}),
            })
            if "containers" not in errors:
                learn_baseline(system)
            from .posture import sync_posture_findings
            sync_posture_findings(s, system, now)
            path = sbom_path(ctx, system.id)
            if sbom is None:
                path.unlink(missing_ok=True)  # nie Veraltetes als aktuell weiterscannen
                system.sbom_updated_at = None
            else:
                sbom["metadata"]["component"]["name"] = system.name
                atomic_write_text(path, json.dumps(sbom))
                system.sbom_updated_at = now
            s.commit()
            recheck_after_report(ctx, s)   # ein Update gilt gleich als behoben, nicht erst im nächsten Durchgang
            if sbom is not None:
                resolve_removed_packages(s, system.id, sbom, now)
            ids = [i["id"] for i in system_images(system)]
            ok_ids = {r.image_id for r in s.scalars(select(ImageSbom).where(
                ImageSbom.system_id == system_id, ImageSbom.image_id.in_(ids), ImageSbom.error == ""))}
        # Nur Images ohne vorhandene SBOM (oder mit Fehler beim letzten Versuch) anfordern.
        needed = [i for i in ids if i not in ok_ids or not image_sbom_path(ctx, system_id, i).is_file()]
        advance_collecting_runs(ctx)
        return needed

    @router.post("/agent/report")
    async def agent_report(request: Request, authorization: str | None = Header(None)):
        # Erst das Token, dann den Body lesen und prüfen: Ohne gültiges Token wird kein Byte geparst.
        system_id, windows = await run_in_threadpool(_authorize_report, authorization)
        max_bytes = ctx.settings.max_agent_body
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > max_bytes:
            raise HTTPException(413, "Request too large")
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > max_bytes:
                raise HTTPException(413, "Request too large")
        try:
            body = AgentReportIn.model_validate_json(bytes(raw))
        except ValidationError as e:
            return JSONResponse(
                {"detail": [{"loc": ["body", *err["loc"]], "msg": err["msg"], "type": err["type"]} for err in e.errors()]},
                status_code=422,
            )
        needed = await run_in_threadpool(_store_report, system_id, windows, body, client_ip(request))
        return {"ok": True, "needed_sboms": needed}

    return router
