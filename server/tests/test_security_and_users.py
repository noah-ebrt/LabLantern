import pyotp
from starlette.testclient import TestClient

from tests.conftest import PASSWORD


def _login(env, username: str, password: str, totp_secret: str):
    c = TestClient(env.app, base_url="https://testserver")
    r = c.post("/api/login", json={
        "username": username,
        "password": password,
        "totp_code": pyotp.TOTP(totp_secret).at(int(env.clock())),
    })
    assert r.status_code == 200, r.text
    return c, {"X-CSRF-Token": r.json()["csrf_token"]}


def test_audit_log_lists_and_filters_events(admin):
    env, client, h = admin
    r = client.get("/api/audit")
    assert r.status_code == 200
    assert int(r.headers["X-Total-Count"]) >= 1
    assert any(e["action"] in ("login", "setup.completed") for e in r.json())

    r2 = client.get("/api/audit", params={"q": "login"})
    assert r2.status_code == 200 and all("login" in (e["action"] + e["detail"]).lower() for e in r2.json())


def test_account_sessions_password_and_totp_rotation(admin):
    env, client, h = admin
    # List active sessions
    s1 = client.get("/api/account/sessions").json()
    assert len(s1) == 1 and s1[0]["current"] is True

    # Open a second session via a separate login after advancing clock slightly so TOTP step advances
    env.clock.advance(31)
    with env.app.state.ctx.session_factory() as s:
        from sqlalchemy import select
        from app.models import AdminUser
        u = s.scalar(select(AdminUser).limit(1))
        secret = env.app.state.ctx.secrets.get(f"totp.{u.id}")
        uname = u.username
    c2, _h2 = _login(env, uname, PASSWORD, secret)
    assert len(client.get("/api/account/sessions").json()) == 2

    # Revoke other sessions
    rev = client.post("/api/account/sessions/revoke-others", headers=h)
    assert rev.status_code == 200 and rev.json()["revoked"] == 1
    assert c2.get("/api/overview").status_code == 401

    # Change password
    assert client.post("/api/account/password", headers=h, json={
        "current_password": "wrong-password-1234", "new_password": "new-password-5678",
    }).status_code == 401
    assert client.post("/api/account/password", headers=h, json={
        "current_password": PASSWORD, "new_password": "new-password-5678",
    }).status_code == 200

    # Rotate TOTP
    prep = client.post("/api/account/totp/prepare", headers=h, json={"current_password": "new-password-5678"})
    assert prep.status_code == 200 and "qr_svg" in prep.json()
    new_secret = prep.json()["totp_secret"]
    code = pyotp.TOTP(new_secret).at(int(env.clock()))
    assert client.post("/api/account/totp/confirm", headers=h, json={"totp_code": code}).status_code == 200

    # Login works with new password and new TOTP (after next step)
    env.clock.advance(31)
    c3, _ = _login(env, uname, "new-password-5678", new_secret)
    assert c3.get("/api/overview").status_code == 200


def test_viewer_role_enforces_read_only_and_protects_last_admin(admin):
    env, client, h = admin
    users = client.get("/api/users").json()
    assert len(users) == 1 and users[0]["role"] == "admin"
    admin_id = users[0]["id"]

    # Cannot demote or delete the sole admin
    assert client.patch(f"/api/users/{admin_id}", headers=h, json={"role": "viewer"}).status_code == 409
    assert client.delete(f"/api/users/{admin_id}", headers=h).status_code == 409

    # Create a read-only viewer
    cr = client.post("/api/users", headers=h, json={
        "username": "wallboard", "password": "viewer-password-123", "role": "viewer",
    })
    assert cr.status_code == 200 and cr.json()["role"] == "viewer" and "totp_secret" in cr.json()
    viewer_id = cr.json()["id"]
    viewer_secret = cr.json()["totp_secret"]

    # Viewer can log in and read dashboards, but cannot mutate or access admin-only endpoints
    vc, vh = _login(env, "wallboard", "viewer-password-123", viewer_secret)
    assert vc.get("/api/state").json()["role"] == "viewer"
    assert vc.get("/api/overview").status_code == 200
    assert vc.get("/api/findings").status_code == 200
    assert vc.get("/api/runs").status_code == 200
    assert vc.post("/api/runs/trigger", headers=vh).status_code == 403
    assert vc.get("/api/audit").status_code == 403
    assert vc.get("/api/users").status_code == 403

    # Admin can promote viewer, then demote back, then delete
    assert client.patch(f"/api/users/{viewer_id}", headers=h, json={"role": "admin"}).status_code == 200
    assert client.patch(f"/api/users/{viewer_id}", headers=h, json={"role": "viewer"}).status_code == 200
    assert client.delete(f"/api/users/{viewer_id}", headers=h).status_code == 200
