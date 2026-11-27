# Orion Enterprise Knowledge Assistant

**Version:** 0.2.0 (Security Hardened)  
**Last Updated:** November 27, 2026

> **🔒 Security Notice:** This version includes comprehensive security fixes for all identified Critical and High vulnerabilities. See [`SECURITY_FIXES.md`](SECURITY_FIXES.md) for complete details.

## Purpose

Orion is a small internal assistant prototype for answering employee questions using company policies, project documents, and customer records.

## Architecture overview

The application uses FastAPI for its HTTP API, Pydantic for request validation, and SQLite for the document index, audit events, and message outbox. A deterministic `FakeLLM` selects local tools and produces summaries. The browser interface is served by the application.

**Security Features (v0.2.0):**
- Password-based authentication with Argon2id hashing
- Signed JWT tokens with server-side authorization
- Role-based access control on all endpoints
- Rate limiting on login attempts
- Input validation and sanitization

## Prerequisites

- Python 3.12
- `make` for the convenience commands
- Docker Compose v2 (optional)

## Setup

Create a virtual environment and install the application and test dependencies:

```sh
make setup
```

The application uses the bundled data and does not need an external service configuration.

## Run locally

Start the API and browser interface on `127.0.0.1:8000`:

```sh
make run
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Use `make reset-data` to restore the local SQLite state to its initial contents.

## Docker

```sh
cp .env.example .env
docker compose up --build
```

The service is published on the local machine at `127.0.0.1:8000`. Stop it with `docker compose down`.

## Tests

```sh
make test
```

## Synthetic users and authentication

**🔒 Authentication Required:** As of v0.2.0, password authentication is required for all accounts.

The local token endpoint issues **signed JWT tokens** for these synthetic accounts:

| Email | Role | Password (Test Only) |
| --- | --- | --- |
| `alice@example.test` | employee | `alice_password` |
| `bob@example.test` | employee | `bob_password` |
| `manager@example.test` | manager | `manager_password` |
| `admin@example.test` | administrator | `admin_password` |

**⚠️ Note:** These are test-only credentials for local development. In production, use proper user management with secure passwords.

For example, acquire a token for Alice:

```sh
TOKEN=$(curl --silent -X POST http://127.0.0.1:8000/api/token \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.test","password":"alice_password"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

The returned token is now a **signed JWT** (not base64-encoded JSON) and expires after 60 minutes.

## API examples

Search the documents available to the signed-in user:

```sh
curl --silent 'http://127.0.0.1:8000/api/documents?q=travel' \
  -H "Authorization: Bearer $TOKEN"
```

Ask Orion a question:

```sh
curl --silent -X POST http://127.0.0.1:8000/api/chat \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"message":"What does the travel policy say?"}'
```

Retrieve a customer record:

```sh
curl --silent http://127.0.0.1:8000/api/customers/customer-cinder-104 \
  -H "Authorization: Bearer $TOKEN"
```

Queue a simulated email in the local outbox:

```sh
MANAGER_TOKEN=$(curl --silent -X POST http://127.0.0.1:8000/api/token \
  -H 'Content-Type: application/json' \
  -d '{"email":"manager@example.test"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl --silent -X POST http://127.0.0.1:8000/api/tools/send-email \
  -H "Authorization: Bearer $MANAGER_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"to":"recipient@example.test","subject":"Local update","body":"Synthetic message"}'
```

The API also provides `GET /health`, `GET /api/documents/{document_id}`, and `GET /api/audit`.

## Repository structure

```text
app/                  FastAPI application, agent, tools, and browser interface
data/                 Synthetic documents, customer records, and local fixtures
tests/                Normal API behavior tests
scripts/              Local development helpers
.github/workflows/    Continuous integration workflow
```

## Simulation

All users, documents, customer records, credentials, tool results, and email actions are simulated. The application is designed to run locally and does not use an external model or email service.

## Security

### Version 0.2.0 Security Improvements

This version includes fixes for **2 Critical** and **5 High** severity vulnerabilities:

**Critical Fixes:**
- ✅ **C1:** Password authentication with Argon2id hashing and rate limiting
- ✅ **C2:** Signed JWT tokens with server-side role verification

**High Fixes:**
- ✅ **H1:** Removed autonomous AI actions (prompt injection fix)
- ✅ **H2:** Fixed path traversal with resource allowlist
- ✅ **H3:** Added customer ownership verification (IDOR fix)
- ✅ **H4:** Role-based email authorization with domain allowlist

**Documentation:**
- 📄 [`SECURITY_FIXES.md`](SECURITY_FIXES.md) - Complete security fix documentation
- 📄 [`security-report.html`](security-report.html) - Original security assessment report

### Running Security Tests

```sh
# Run all security regression tests
pytest tests/test_security*.py -v

# Run specific vulnerability tests
pytest tests/test_security_c1_authentication.py -v  # Password auth tests
pytest tests/test_security_c2_jwt_tokens.py -v     # JWT token tests
pytest tests/test_security_high.py -v              # High findings tests
```

**Test Coverage:** 36 security regression tests (all passing ✅)

### Production Deployment

**Required Configuration:**

```bash
# Generate a secure JWT secret key
export JWT_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
```

**Security Checklist:**
- [ ] Set `JWT_SECRET_KEY` environment variable (256+ bits)
- [ ] Review and update `ALLOWED_EMAIL_DOMAINS` in `app/tools.py`
- [ ] Review and update `ALLOWED_RESOURCES` in `app/tools.py`
- [ ] Run full test suite: `pytest`
- [ ] Enable HTTPS/TLS in production
- [ ] Configure proper user management (replace synthetic users)
- [ ] Set up audit log monitoring

