"""
Shared test fixtures for Orion security tests.

Provides:
- client: FastAPI TestClient with fresh database
- app: FastAPI application instance
- Synthetic user tokens for testing
"""
import pytest
from fastapi.testclient import TestClient
from pathlib import Path

from app.main import create_app


@pytest.fixture
def app(tmp_path: Path):
    """Create FastAPI application with temporary database."""
    application = create_app(database_path=tmp_path / "test.db")
    return application


@pytest.fixture
def client(app):
    """Create test client with the application."""
    with TestClient(app) as test_client:
        yield test_client


def token_for(client: TestClient, email: str, password: str) -> str:
    """
    Helper function to get authentication token for a user.

    Updated for C1 fix: Now requires password parameter.
    """
    response = client.post("/api/token", json={"email": email, "password": password})
    if response.status_code != 200:
        raise Exception(f"Failed to get token for {email}: {response.json()}")
    return response.json()["access_token"]


# Synthetic user credentials for testing
SYNTHETIC_USERS = {
    "alice@example.test": "alice_password",
    "bob@example.test": "bob_password",
    "manager@example.test": "manager_password",
    "admin@example.test": "admin_password",
}
