"""Shared OS package-manager constants and kernel/compose remediation helpers.

Kept as a zero-dependency leaf module so core modules (coverage, recommend,
findgroups, actions) do not depend on earlywarning.py.
"""
import re

# Portainer legt Stacks in seinem eigenen Volume ab; den Pfad gibt es auf dem Host nicht
PORTAINER_DIR = re.compile(r"^/data/compose/\d+$")

PACKAGE_MANAGERS = {
    "ubuntu": "apt", "debian": "apt", "raspbian": "apt",
    "fedora": "dnf", "rhel": "dnf", "rocky": "dnf", "almalinux": "dnf", "centos": "dnf",
    "alpine": "apk",
}

UPGRADE = {   # (Paket, Betriebssystem, Kernel)
    "apt": (
        "sudo apt update && sudo apt install --only-upgrade {pkgs}",
        "sudo apt update && sudo apt full-upgrade",
        "sudo apt update && sudo apt full-upgrade && sudo reboot",
    ),
    "dnf": (
        "sudo dnf upgrade --refresh {pkgs}",
        "sudo dnf upgrade --refresh",
        "sudo dnf upgrade --refresh kernel && sudo reboot",
    ),
    "apk": ("apk upgrade {pkgs}", "apk upgrade", "apk upgrade && reboot"),
}


def purge_kernels(versions) -> str:
    """apt-Befehl, der alle Pakete der genannten Kernel-Versionen entfernt (z. B. 6.8.0-146). autoremove reicht
    nicht: apt behält neben dem laufenden absichtlich den vorherigen Kernel als Rückfallebene."""
    patterns = " ".join(f"'*{v}*'" for v in sorted(versions))
    return "sudo apt-get purge $(dpkg-query -W -f='${Package}\\n' " + patterns + ")"
