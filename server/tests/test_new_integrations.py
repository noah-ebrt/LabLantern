import json

from app.adguard import adguard_findings
from app.caddy import parse_caddy_servers
from app.pihole import pihole_findings
from app.sbom import windows_cpe_for, windows_software_to_sbom
from app.scanrun import claim_job, enqueue_scan_run
from app.tailscale import map_devices
from app.models import System


def test_caddy_parses_reverse_proxy_routes_and_api_crud(admin, monkeypatch):
    env, client, h = admin
    servers = {
        "srv0": {
            "routes": [
                {
                    "match": [{"host": ["app.example.com"]}],
                    "handle": [{
                        "handler": "subroute",
                        "routes": [{"handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "webapp:8080"}]}]}],
                    }],
                },
                {
                    "match": [{"host": ["api.example.com"]}],
                    "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "192.0.2.10:9000"}]}],
                },
            ]
        }
    }
    routes = parse_caddy_servers(servers)
    assert len(routes) == 2
    assert routes[0]["domains"] == ["app.example.com"] and routes[0]["forward_host"] == "webapp" and routes[0]["forward_port"] == 8080
    assert routes[1]["forward_host"] == "192.0.2.10" and routes[1]["forward_port"] == 9000

    assert client.put("/api/settings/caddy", headers=h, json={"url": "http://192.0.2.5:2019", "token": "secret-tok"}).status_code == 200
    read = client.get("/api/settings/caddy").json()
    assert read["config"]["url"] == "http://192.0.2.5:2019" and read["token"]["set"] is True
    assert client.delete("/api/settings/caddy", headers=h).status_code == 200


def test_tailscale_maps_funnel_devices_and_api_crud(admin):
    env, client, h = admin
    sys_a = System(id=1, name="host-a", ip="192.0.2.10", status="active")
    devices = [
        {"name": "host-a.tailnet.ts.net", "hostname": "host-a", "addresses": ["100.64.0.1"], "funnelEnabled": True},
        {"name": "host-b.tailnet.ts.net", "hostname": "host-b", "addresses": ["100.64.0.2"], "funnelEnabled": False},
        {"name": "orphan.tailnet.ts.net", "hostname": "orphan", "addresses": ["100.64.0.3"], "funnelEnabled": True},
    ]
    exposed, via, unmatched = map_devices(devices, [sys_a])
    assert exposed == {1: ["(host)"]}
    assert via[1]["(host)"] == ["host-a.tailnet.ts.net"]
    assert len(unmatched) == 1 and "orphan" in unmatched[0]["what"]

    assert client.put("/api/settings/tailscale", headers=h, json={"tailnet": "-", "token": "tskey-api-12345678"}).status_code == 200
    assert client.get("/api/settings/tailscale").json()["token"]["set"] is True
    assert client.delete("/api/settings/tailscale", headers=h).status_code == 200


def test_adguard_and_pihole_findings():
    ag = adguard_findings({"version": "0.107.50", "latest": "0.107.52", "protection_enabled": False})
    assert {f["cve_id"] for f in ag} == {"LL-UPDATE", "LL-CONFIG"}
    assert next(f for f in ag if f["cve_id"] == "LL-UPDATE")["severity"] == "hoch"

    ph = pihole_findings({
        "version": "6.0.1", "blocking": False,
        "updates": [{"component": "Pi-hole Core", "installed": "6.0.1", "latest": "6.0.2"}],
    })
    assert {f["cve_id"] for f in ph} == {"LL-UPDATE", "LL-CONFIG"}
    assert next(f for f in ph if f["cve_id"] == "LL-UPDATE")["severity"] == "hoch"


def test_windows_software_cpe_sbom_and_scan_inclusion(admin):
    env, client, h = admin
    assert windows_cpe_for("7-Zip 24.08 (x64)", "24.08") == "cpe:2.3:a:7-zip:7-zip:24.08:*:*:*:*:*:*:*"
    assert windows_cpe_for("Google Chrome", "130.0.6723.58") == "cpe:2.3:a:google:chrome:130.0.6723.58:*:*:*:*:*:*:*"
    assert windows_cpe_for("Custom Internal Tool", "1.0") is None

    sbom = windows_software_to_sbom("host-w", "Windows 11", "11-24h2", [
        {"name": "Google Chrome", "version": "130.0.6723.58"},
        {"name": "Unknown App", "version": "2.0"},
    ])
    assert sbom is not None and len(sbom["components"]) == 2
    assert sbom["components"][1]["cpe"].startswith("cpe:2.3:a:google:chrome:")

    # Enroll & report Windows host with recognized software -> SBOM created & included in scan job
    token = client.post("/api/systems/enrollment-token", headers=h).json()["token"]
    e = env.new_client().post("/api/agent/enroll", json={
        "enrollment_token": token, "hostname": "host-win-cve", "ip": "192.0.2.30",
        "host_type": "windows", "agent_version": "0.23.0",
    }).json()
    assert client.post(f"/api/systems/{e['system_id']}/approve", headers=h).status_code == 200
    bearer = {"Authorization": f"Bearer {e['agent_token']}"}
    r = env.new_client().post("/api/agent/report", headers=bearer, json={
        "agent_version": "0.23.0", "os_name": "Windows 11 Pro", "os_id": "windows", "os_version_id": "11-24h2",
        "kernel": "10.0.26100", "arch": "amd64", "packages": [], "containers": [],
        "software": [{"name": "7-Zip 24.08", "version": "24.08", "publisher": "Igor Pavlov"}],
    })
    assert r.status_code == 200
    sbom_file = env.data_dir / "sboms" / f"{e['system_id']}.json"
    assert sbom_file.is_file()
    saved = json.loads(sbom_file.read_text())
    assert any("7-zip" in c.get("cpe", "") for c in saved["components"])

    enqueue_scan_run(env.app.state.ctx, "manual")
    job = claim_job(env.app.state.ctx)
    assert [x["id"] for x in job["systems"]] == [e["system_id"]]
