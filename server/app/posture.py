"""Deterministische Sicherheits-Härtungsprüfungen für Linux-Hosts und Container (Firewall, SSH, Auto-Updates,
privileged, docker.sock, network_mode: host). Bewertet zusammen mit der Internet-Erreichbarkeit."""
import json
from datetime import datetime

from .connectors import sync_cert_findings
from .containers import HOST, exposed_targets
from .exposure import connector_exposed
from .models import System


def evaluate_posture(system: System, auto_exposed: set[str]) -> list[dict]:
    """Erzeugt Soll-Funde für sync_cert_findings(..., source='posture')."""
    if system.status != "active" or system.host_type == "windows":
        return []
    try:
        inv = json.loads(system.inventory_json or "{}")
    except (TypeError, ValueError):
        return []

    exposed = exposed_targets(system, auto_exposed)
    host_exposed = "host" in exposed
    desired: list[dict] = []

    # --- Container posture ---
    for c in inv.get("containers") or []:
        if c.get("state") != "running":
            continue
        name = (c.get("name") or c.get("id") or "container")[:120]
        image = c.get("image") or name
        target_image = f"image:{image}"[:300]
        is_exposed = target_image in exposed or name in auto_exposed or name in (json.loads(system.exposed_containers or "[]") or [])

        if c.get("docker_socket"):
            sev = "kritisch" if is_exposed else "hoch"
            desired.append({
                "target": f"posture:container:{name}:docker_sock"[:300],
                "cve_id": "LL-POSTURE-DOCKER-SOCK",
                "severity": sev,
                "component": name,
                "installed_version": "docker.sock mounted",
                "fixed_version": "remove socket mount or use read-only socket proxy",
                "internet_exposed": is_exposed,
                "title": (f"Container '{name}' mounts the container runtime socket"
                          + (" and is internet-exposed (compromise grants root on host)" if is_exposed else " (root-equivalent access on host)"))[:500],
            })

        if c.get("privileged"):
            sev = "hoch" if is_exposed else "mittel"
            desired.append({
                "target": f"posture:container:{name}:privileged"[:300],
                "cve_id": "LL-POSTURE-PRIVILEGED",
                "severity": sev,
                "component": name,
                "installed_version": "privileged",
                "fixed_version": "drop privileged mode and grant specific capabilities",
                "internet_exposed": is_exposed,
                "title": (f"Container '{name}' runs in --privileged mode"
                          + (" and is internet-exposed" if is_exposed else ""))[:500],
            })

        if (c.get("network_mode") or "").lower() == "host" and is_exposed:
            desired.append({
                "target": f"posture:container:{name}:host_net"[:300],
                "cve_id": "LL-POSTURE-HOST-NET",
                "severity": "mittel",
                "component": name,
                "installed_version": "network_mode: host",
                "fixed_version": "use a dedicated bridge network and publish only needed ports",
                "internet_exposed": True,
                "title": f"Internet-exposed container '{name}' shares the host network namespace"[:500],
            })

    # --- Linux host posture ---
    posture = inv.get("posture")
    if isinstance(posture, dict):
        fw = posture.get("firewall")
        tool = posture.get("firewall_tool") or "firewall"
        if fw == "off":
            desired.append({
                "target": "posture:host:firewall",
                "cve_id": "LL-POSTURE-FIREWALL-OFF",
                "severity": "hoch" if host_exposed else "mittel",
                "component": tool,
                "installed_version": "inactive",
                "fixed_version": f"enable {tool}",
                "internet_exposed": host_exposed,
                "title": (f"Host firewall ({tool}) is inactive"
                          + (" on an internet-exposed host" if host_exposed else ""))[:500],
            })
        if posture.get("ssh_permit_root") == "yes":
            desired.append({
                "target": "posture:host:ssh_root",
                "cve_id": "LL-POSTURE-SSH-ROOT",
                "severity": "hoch" if host_exposed else "mittel",
                "component": "openssh-server",
                "installed_version": "PermitRootLogin yes",
                "fixed_version": "PermitRootLogin prohibit-password or no",
                "internet_exposed": host_exposed,
                "title": ("SSH allows direct root login with password (PermitRootLogin yes)"
                          + (" on an internet-exposed host" if host_exposed else ""))[:500],
            })
        if posture.get("ssh_password_auth") == "yes" and host_exposed:
            desired.append({
                "target": "posture:host:ssh_password",
                "cve_id": "LL-POSTURE-SSH-PASS",
                "severity": "hoch",
                "component": "openssh-server",
                "installed_version": "PasswordAuthentication yes",
                "fixed_version": "PasswordAuthentication no (use SSH keys)",
                "internet_exposed": True,
                "title": "SSH allows password authentication on an internet-exposed host",
            })
        if posture.get("auto_updates") == "off":
            desired.append({
                "target": "posture:host:auto_updates",
                "cve_id": "LL-POSTURE-AUTO-UPDATES",
                "severity": "info",
                "component": "unattended-upgrades",
                "installed_version": "disabled",
                "fixed_version": "enable automatic security updates",
                "internet_exposed": host_exposed,
                "title": "Automatic security updates are disabled on this host",
            })

    return desired


def sync_posture_findings(s, system: System, now: datetime, auto_map: dict | None = None) -> None:
    auto = auto_map if auto_map is not None else connector_exposed(s)
    desired = evaluate_posture(system, set(auto.get(system.id, {})))
    sync_cert_findings(s, system.id, desired, now, source="posture")
