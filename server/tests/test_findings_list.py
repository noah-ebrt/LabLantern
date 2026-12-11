from app.models import Finding
from tests.test_agent_api import activate


def test_findings_are_listed_critical_first_and_searchable(admin):
    env, client, h = admin
    sid, _ = activate(env, client, h)
    with env.app.state.ctx.session_factory() as s:
        s.add_all([
            Finding(system_id=sid, cve_id="CVE-1", severity="hoch", component="openssl", cvss_score=10.0),
            Finding(system_id=sid, cve_id="CVE-2", severity="kritisch", component="log4j", cvss_score=5.0, kev=True),
            Finding(system_id=sid, cve_id="CVE-3", severity="info", component="bash", cvss_score=9.9),
            Finding(system_id=sid, cve_id="CVE-4", severity="kritisch", component="zlib", cvss_score=9.0),
        ])
        s.commit()
    r = client.get("/api/findings")
    assert [f["cve_id"] for f in r.json()] == ["CVE-2", "CVE-4", "CVE-1", "CVE-3"]   # Stufe vor CVSS
    assert r.headers["X-Total-Count"] == "4"
    r = client.get("/api/findings", params={"q": "SSL"})
    assert [f["cve_id"] for f in r.json()] == ["CVE-1"] and r.headers["X-Total-Count"] == "1"


def test_findings_filter_and_sort_by_epss(admin):
    env, client, h = admin
    sid, _ = activate(env, client, h)
    with env.app.state.ctx.session_factory() as s:
        s.add_all([
            Finding(system_id=sid, cve_id="CVE-LOW", severity="kritisch", component="pkg-a", cvss_score=9.5, epss_score=0.05),
            Finding(system_id=sid, cve_id="CVE-MID", severity="mittel", component="pkg-b", cvss_score=6.0, epss_score=0.45),
            Finding(system_id=sid, cve_id="CVE-HI", severity="hoch", component="pkg-c", cvss_score=7.5, epss_score=0.82),
        ])
        s.commit()
    r = client.get("/api/findings", params={"min_epss": 0.4})
    assert {f["cve_id"] for f in r.json()} == {"CVE-MID", "CVE-HI"}
    r = client.get("/api/findings", params={"sort": "epss"})
    assert [f["cve_id"] for f in r.json()] == ["CVE-HI", "CVE-MID", "CVE-LOW"]
    r = client.get("/api/findings", params={"sort": "cvss"})
    assert [f["cve_id"] for f in r.json()] == ["CVE-LOW", "CVE-HI", "CVE-MID"]
