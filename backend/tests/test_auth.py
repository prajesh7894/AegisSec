from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.rate_limit import login_attempt_tracker
from app.db.session import Base, get_db
from app.main import create_app
from app.models.user import User


def _build_test_client(tmp_path: Path):
    db_file = tmp_path / "auth.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app), TestingSession


@pytest.mark.parametrize(
    "weak_password",
    [
        "short1A",
        "alllowercase123",
        "ALLUPPERCASE123",
        "NoDigitsHereAtAll",
    ],
)
def test_register_rejects_weak_passwords(tmp_path: Path, weak_password: str) -> None:
    client, _ = _build_test_client(tmp_path)
    res = client.post(
        "/api/auth/register",
        json={"email": "weak@example.com", "full_name": "Weak User", "password": weak_password},
    )
    assert res.status_code == 422


def test_refresh_rotation_and_logout_revocation(tmp_path: Path) -> None:
    login_attempt_tracker.failures.clear()
    login_attempt_tracker.locked_until.clear()
    client, _ = _build_test_client(tmp_path)

    assert (
        client.post(
            "/api/auth/register",
            json={"email": "sec@example.com", "full_name": "Sec User", "password": "StrongPass123!"},
        ).status_code
        == 201
    )

    login = client.post("/api/auth/login", json={"email": "sec@example.com", "password": "StrongPass123!"})
    assert login.status_code == 200
    tokens = login.json()
    access_1 = tokens["access_token"]
    refresh_1 = tokens["refresh_token"]

    # Rotate refresh token
    refreshed = client.post("/api/auth/refresh", json={"refresh_token": refresh_1})
    assert refreshed.status_code == 200
    access_2 = refreshed.json()["access_token"]
    refresh_2 = refreshed.json()["refresh_token"]

    # Old refresh token can no longer be replayed
    replay = client.post("/api/auth/refresh", json={"refresh_token": refresh_1})
    assert replay.status_code == 401

    # Logout revokes active access_2 & refresh_2
    logout_res = client.post(
        "/api/auth/logout",
        json={"refresh_token": refresh_2},
        headers={"Authorization": f"Bearer {access_2}"},
    )
    assert logout_res.status_code == 204

    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_2}"}).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": refresh_2}).status_code == 401
    # Original access_1 still valid only if not revoked; logout revoked access_2
    assert access_1 != access_2


def test_change_password_and_activity_feed(tmp_path: Path) -> None:
    login_attempt_tracker.failures.clear()
    login_attempt_tracker.locked_until.clear()
    client, _ = _build_test_client(tmp_path)

    client.post(
        "/api/auth/register",
        json={"email": "rotate@example.com", "full_name": "Rotate User", "password": "InitialPass123!"},
    )
    login = client.post("/api/auth/login", json={"email": "rotate@example.com", "password": "InitialPass123!"})
    access_old = login.json()["access_token"]

    # Wrong current password rejected
    bad = client.post(
        "/api/auth/change-password",
        json={"current_password": "WrongPassword123!", "new_password": "UpdatedPass123!"},
        headers={"Authorization": f"Bearer {access_old}"},
    )
    assert bad.status_code == 400

    # Valid password change returns fresh tokens & revokes old token
    ok = client.post(
        "/api/auth/change-password",
        json={"current_password": "InitialPass123!", "new_password": "UpdatedPass123!"},
        headers={"Authorization": f"Bearer {access_old}"},
    )
    assert ok.status_code == 200
    access_new = ok.json()["access_token"]

    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_old}"}).status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_new}"}).status_code == 200

    # Activity feed records auth lifecycle events
    activity = client.get("/api/auth/activity", headers={"Authorization": f"Bearer {access_new}"})
    assert activity.status_code == 200
    actions = {item["action"] for item in activity.json()}
    assert {"user.registered", "user.login", "user.password_changed"}.issubset(actions)

    # New password works for login
    new_login = client.post("/api/auth/login", json={"email": "rotate@example.com", "password": "UpdatedPass123!"})
    assert new_login.status_code == 200


def test_login_lockout_and_disabled_user(tmp_path: Path) -> None:
    login_attempt_tracker.failures.clear()
    login_attempt_tracker.locked_until.clear()
    client, SessionLocal = _build_test_client(tmp_path)

    client.post(
        "/api/auth/register",
        json={"email": "lock@example.com", "full_name": "Lock User", "password": "ValidPass123!"},
    )

    for attempt in range(4):
        res = client.post("/api/auth/login", json={"email": "lock@example.com", "password": f"WrongPass{attempt}"})
        assert res.status_code == 401

    locked = client.post("/api/auth/login", json={"email": "lock@example.com", "password": "WrongPass5"})
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers

    # Even right password is blocked while lockout active
    blocked_even_right = client.post("/api/auth/login", json={"email": "lock@example.com", "password": "ValidPass123!"})
    assert blocked_even_right.status_code == 429

    # Disabled user cannot log in once lockout clears
    login_attempt_tracker.failures.clear()
    login_attempt_tracker.locked_until.clear()
    db = SessionLocal()
    user = db.query(User).filter(User.email == "lock@example.com").first()
    user.is_active = False
    db.commit()
    db.close()

    disabled = client.post("/api/auth/login", json={"email": "lock@example.com", "password": "ValidPass123!"})
    assert disabled.status_code == 403
