from tests.test_agent_api import activate


def test_posture_findings_created_and_escalated_by_exposure(admin):
    env, client, h = admin
    sid, auth = activate(env, client, h, hostname="host-p")
    report = {
        "agent_version": "0.23.0",
        "os_name": "Debian 12",
        "os_id": "debian",
        "os_version_id": "12",
        "kernel": "6.1.0-1",
        "arch": "amd64",
        "packages": [{"name": "openssl", "version": "3.0.1", "type": "deb"}],
        "containers": [
            {"id": "c1", "name": "proxy-app", "image": "nginx:1.27", "state": "running",
             "privileged": True, "docker_socket": True, "network_mode": "host"},
        ],
        "posture": {
            "firewall": "off", "firewall_tool": "ufw",
            "ssh_permit_root": "yes", "ssh_password_auth": "yes",
            "auto_updates": "off",
        },
    }
    assert client.post("/api/agent/report", headers=auth, json=report).status_code == 200
    f1 = {f["cve_id"]: f["severity"] for f in client.get("/api/findings", params={"source": "posture"}).json()}
    assert f1["LL-POSTURE-DOCKER-SOCK"] == "hoch"
    assert f1["LL-POSTURE-PRIVILEGED"] == "mittel"
    assert f1["LL-POSTURE-FIREWALL-OFF"] == "mittel"
    assert f1["LL-POSTURE-SSH-ROOT"] == "mittel"
    assert f1["LL-POSTURE-AUTO-UPDATES"] == "info"
    assert "LL-POSTURE-SSH-PASS" not in f1   # only raised when exposed
    assert "LL-POSTURE-HOST-NET" not in f1

    # Mark both host and container as internet-exposed, then report again -> severities escalate
    assert client.put(f"/api/systems/{sid}/exposed", headers=h, json={"containers": ["(host)", "proxy-app"]}).status_code == 200
    assert client.post("/api/agent/report", headers=auth, json=report).status_code == 200
    f2 = {f["cve_id"]: f["severity"] for f in client.get("/api/findings", params={"source": "posture"}).json()}
    assert f2["LL-POSTURE-DOCKER-SOCK"] == "kritisch"
    assert f2["LL-POSTURE-PRIVILEGED"] == "hoch"
    assert f2["LL-POSTURE-HOST-NET"] == "mittel"
    assert f2["LL-POSTURE-FIREWALL-OFF"] == "hoch"
    assert f2["LL-POSTURE-SSH-ROOT"] == "hoch"
    assert f2["LL-POSTURE-SSH-PASS"] == "hoch"

    # Harden host & container -> posture findings resolve automatically
    hardened = {
        **report,
        "containers": [{"id": "c1", "name": "proxy-app", "image": "nginx:1.27", "state": "running"}],
        "posture": {"firewall": "on", "firewall_tool": "ufw", "ssh_permit_root": "no", "ssh_password_auth": "no", "auto_updates": "on"},
    }
    assert client.post("/api/agent/report", headers=auth, json=hardened).status_code == 200
    assert client.get("/api/findings", params={"source": "posture"}).json() == []
