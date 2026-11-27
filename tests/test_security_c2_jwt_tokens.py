"""
Security Regression Tests for C2: Signed JWT Tokens

These tests verify that the unsigned token vulnerability is fixed:
- Forged tokens are rejected
- Tokens without valid signatures are rejected
- Expired tokens are rejected
- Role comes from server database, not token claims
- Token cannot be modified without invalidating signature

Run with: pytest tests/test_security_c2_jwt_tokens.py -v
"""
import base64
import json
import pytest
import jwt
from datetime import datetime, timedelta
from fastapi.testclient import TestClient


def get_token(client: TestClient, email: str = "alice@example.test", password: str = "alice_password") -> str:
    """Helper to get a valid token."""
    response = client.post("/api/token", json={"email": email, "password": password})
    assert response.status_code == 200
    return response.json()["access_token"]


def test_forged_token_is_rejected(client: TestClient):
    """
    C2 Regression Test: Forged tokens must be rejected.

    Previously, tokens were just base64(JSON) with no signature.
    An attacker could forge: {"email":"alice","role":"administrator"}
    This must now be rejected.
    """
    # Create a forged token the old way (base64 encoded JSON)
    forged_payload = {
        "email": "alice@example.test",
        "role": "administrator",  # Try to escalate privileges
        "projects": ["atlas", "prism"]
    }
    forged_token = base64.urlsafe_b64encode(
        json.dumps(forged_payload).encode()
    ).decode().rstrip("=")

    # Try to use forged token to access admin endpoint
    response = client.get(
        "/api/audit",
        headers={"Authorization": f"Bearer {forged_token}"}
    )

    # Should be REJECTED (401), not accepted
    assert response.status_code == 401
    detail = response.json()["detail"].lower()
    assert "invalid" in detail or "token" in detail


def test_token_without_signature_is_rejected(client: TestClient):
    """C2: JWT with algorithm 'none' (no signature) must be rejected."""
    # Create unsigned JWT
    unsigned_payload = {
        "sub": "admin@example.test",
        "exp": datetime.utcnow() + timedelta(hours=1),
        "iat": datetime.utcnow(),
        "iss": "orion"
    }

    # Try to create token without signature (algorithm=none)
    # Most JWT libraries prevent this, so we construct manually
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps(unsigned_payload).encode()).decode().rstrip("=")
    unsigned_token = f"{header}.{payload}."

    response = client.get(
        "/api/audit",
        headers={"Authorization": f"Bearer {unsigned_token}"}
    )

    assert response.status_code == 401


def test_expired_token_is_rejected(client: TestClient, app):
    """C2: Expired tokens must be rejected."""
    from app.main import SECRET_KEY, ALGORITHM

    # Create an expired token
    expired_payload = {
        "sub": "admin@example.test",
        "exp": datetime.utcnow() - timedelta(hours=1),  # Expired 1 hour ago
        "iat": datetime.utcnow() - timedelta(hours=2),
        "iss": "orion"
    }
    expired_token = jwt.encode(expired_payload, SECRET_KEY, algorithm=ALGORITHM)

    response = client.get(
        "/api/audit",
        headers={"Authorization": f"Bearer {expired_token}"}
    )

    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


def test_token_has_expiry(client: TestClient, app):
    """C2: Tokens must have exp claim and reasonable expiry time."""
    from app.main import SECRET_KEY, ALGORITHM

    token = get_token(client)

    # Decode to check claims (don't verify to inspect structure)
    decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

    # Must have expiry
    assert "exp" in decoded, "Token must have expiry claim"

    # Expiry should be in the future but not too far (< 2 hours)
    exp_time = datetime.utcfromtimestamp(decoded["exp"])
    now = datetime.utcnow()
    assert now < exp_time < now + timedelta(hours=2)

    # Should have issued-at and issuer
    assert "iat" in decoded
    assert "iss" in decoded
    assert decoded["iss"] == "orion"


def test_role_comes_from_server_not_token(client: TestClient, app):
    """
    C2: Role must be looked up server-side, not trusted from token.

    The token should only contain user identifier (email/sub).
    Role and permissions come from database on each request.
    """
    # Get Alice's token (employee)
    token = get_token(client, "alice@example.test", "alice_password")

    # Try to access admin endpoint with employee token
    response = client.get(
        "/api/audit",
        headers={"Authorization": f"Bearer {token}"}
    )

    # Should be FORBIDDEN (403) because Alice is employee, not admin
    assert response.status_code == 403


def test_token_has_valid_signature(client: TestClient, app):
    """C2: Tokens must be cryptographically signed with HS256."""
    from app.main import SECRET_KEY, ALGORITHM

    token = get_token(client)

    # Try to verify with wrong secret (should fail)
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(token, "wrong_secret_key", algorithms=[ALGORITHM])

    # Verify with correct secret (should succeed)
    decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

    # Should have subject (user identifier)
    assert "sub" in decoded
    assert decoded["sub"] == "alice@example.test"


def test_token_cannot_be_modified(client: TestClient, app):
    """
    C2: Modifying token payload should invalidate signature.

    If attacker tries to change email or any claim, signature verification fails.
    """
    token = get_token(client, "alice@example.test", "alice_password")

    # Decode without verification to modify
    header, payload, signature = token.split('.')

    # Modify the payload (try to become admin)
    decoded_payload = json.loads(
        base64.urlsafe_b64decode(payload + "==").decode()
    )
    decoded_payload["sub"] = "admin@example.test"  # Change to admin

    # Re-encode with modified payload but keep old signature
    modified_payload = base64.urlsafe_b64encode(
        json.dumps(decoded_payload).encode()
    ).decode().rstrip("=")
    modified_token = f"{header}.{modified_payload}.{signature}"

    # Try to use modified token
    response = client.get(
        "/api/audit",
        headers={"Authorization": f"Bearer {modified_token}"}
    )

    # Should be REJECTED (signature no longer valid)
    assert response.status_code == 401


def test_different_algorithm_rejected(client: TestClient, app):
    """C2: Token signed with different algorithm should be rejected."""
    # Create token with HS512 instead of HS256
    payload = {
        "sub": "admin@example.test",
        "exp": datetime.utcnow() + timedelta(hours=1),
        "iat": datetime.utcnow(),
        "iss": "orion"
    }
    wrong_algo_token = jwt.encode(payload, "some_secret", algorithm="HS512")

    response = client.get(
        "/api/audit",
        headers={"Authorization": f"Bearer {wrong_algo_token}"}
    )

    assert response.status_code == 401


def test_token_format_is_jwt(client: TestClient):
    """C2: Token should be a valid JWT (3 parts separated by dots)."""
    token = get_token(client)

    # Should have exactly 2 dots (3 parts: header.payload.signature)
    assert token.count(".") == 2

    # Each part should be base64url encoded
    parts = token.split(".")
    assert len(parts) == 3
    for part in parts:
        # Should be valid base64url
        assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in part)
