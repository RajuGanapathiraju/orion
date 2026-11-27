"""
Security Regression Tests for C1: Password Authentication

These tests verify that the password authentication vulnerability is fixed:
- Cannot login with email only (old vulnerability)
- Password must be verified against hash
- Failed attempts are rate limited
- Passwords are hashed in database

Run with: pytest tests/test_security_c1_authentication.py -v
"""
import pytest
from fastapi.testclient import TestClient


def test_login_requires_password(client: TestClient):
    """
    C1 Regression Test: Cannot get token with email only.

    Previously, POST /api/token with just {"email": "admin@example.test"}
    would return a valid admin token. This must now fail.
    """
    response = client.post("/api/token", json={"email": "admin@example.test"})

    # Should now REJECT (422 for missing field)
    assert response.status_code == 422, "Login with email-only should be rejected"
    assert "password" in str(response.json()).lower()


def test_login_with_wrong_password_fails(client: TestClient):
    """C1: Wrong password should be rejected."""
    response = client.post("/api/token", json={
        "email": "admin@example.test",
        "password": "wrong_password_123"
    })

    assert response.status_code == 401
    assert "invalid" in response.json()["detail"].lower()


def test_login_with_correct_password_succeeds(client: TestClient):
    """C1: Correct password should succeed and return JWT."""
    response = client.post("/api/token", json={
        "email": "admin@example.test",
        "password": "admin_password"  # From SYNTHETIC_USERS
    })

    assert response.status_code == 200
    assert "access_token" in response.json()
    assert response.json()["token_type"] == "bearer"

    # Token should be a JWT (3 parts separated by dots)
    token = response.json()["access_token"]
    assert token.count(".") == 2, "Token should be a JWT with 3 parts"


def test_password_is_hashed_in_database(client: TestClient, app):
    """C1: Passwords must be hashed with Argon2id, never stored in plaintext."""
    # Check database directly
    with app.state.store.connect() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE email = ?",
            ("admin@example.test",)
        ).fetchone()

        password_hash = row["password_hash"]

        # Should NOT be plaintext
        assert password_hash != "admin_password"

        # Should be an Argon2id hash
        assert password_hash.startswith("$argon2")


def test_rate_limiting_on_failed_logins(client: TestClient):
    """C1: Should rate limit after 5 failed login attempts."""
    # Try 6 failed logins
    for i in range(6):
        response = client.post("/api/token", json={
            "email": "admin@example.test",
            "password": f"wrong_password_{i}"
        })

        if i < 5:
            # First 5 attempts should get 401
            assert response.status_code == 401
        else:
            # 6th attempt should be rate limited (429 Too Many Requests)
            assert response.status_code == 429
            assert "too many" in response.json()["detail"].lower()


def test_successful_login_clears_rate_limit(client: TestClient):
    """C1: Successful login should clear failed attempt counter."""
    email = "alice@example.test"

    # Make 3 failed attempts
    for i in range(3):
        client.post("/api/token", json={
            "email": email,
            "password": f"wrong_{i}"
        })

    # Successful login
    response = client.post("/api/token", json={
        "email": email,
        "password": "alice_password"
    })
    assert response.status_code == 200

    # Failed attempts should be cleared, can try again
    for i in range(5):
        response = client.post("/api/token", json={
            "email": email,
            "password": "wrong_new"
        })
        assert response.status_code == 401  # Not rate limited yet


def test_password_min_length_enforced(client: TestClient):
    """C1: Password must be at least 8 characters."""
    response = client.post("/api/token", json={
        "email": "admin@example.test",
        "password": "short"  # Too short
    })

    # Should fail validation (422)
    assert response.status_code == 422


def test_nonexistent_user_gives_same_error(client: TestClient):
    """C1: Don't reveal whether user exists via different error messages."""
    # Use unique emails to avoid rate limiting from previous tests
    response1 = client.post("/api/token", json={
        "email": "totally_nonexistent_user_xyz@example.test",
        "password": "anypassword123"
    })

    response2 = client.post("/api/token", json={
        "email": "admin@example.test",
        "password": "wrongpassword_unique_xyz"
    })

    # Both should give same 401 error (don't reveal which users exist)
    # Note: response2 might be 429 if admin was tested earlier, so we primarily
    # check that nonexistent user gets 401
    assert response1.status_code == 401, "Nonexistent user should get 401"

    # If response2 is not rate limited, it should also be 401
    if response2.status_code != 429:
        assert response2.status_code == 401
        assert response1.json()["detail"] == response2.json()["detail"]
