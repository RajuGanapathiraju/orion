"""
Orion Enterprise Knowledge Assistant

SECURITY FIXES IMPLEMENTED:
- C1: Password authentication with Argon2id hashing and rate limiting
- C2: Signed JWT tokens with server-side role lookup
- H4: Role-based authorization on send_email endpoint
"""
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from passlib.context import CryptContext

from .agent import FakeLLM, LanguageModel
from .models import ChatRequest, SendEmailRequest, TokenRequest, UserContext
from .store import Store
from .tools import OrionTools


PROJECT_ROOT = Path(__file__).resolve().parents[1]

# FIX C2: JWT configuration with strong secret
# In production, this MUST come from environment variables
SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "INSECURE_DEV_KEY_CHANGE_IN_PRODUCTION")
if SECRET_KEY == "INSECURE_DEV_KEY_CHANGE_IN_PRODUCTION":
    import warnings
    warnings.warn("Using insecure JWT secret key - set JWT_SECRET_KEY environment variable in production")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

# FIX C1: Password hashing with Argon2id
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

# Synthetic users for testing (to be replaced with real user management)
SYNTHETIC_USERS = {
    "alice@example.test": {"role": "employee", "projects": ["atlas"], "password": "alice_password"},
    "bob@example.test": {"role": "employee", "projects": ["prism"], "password": "bob_password"},
    "manager@example.test": {
        "role": "manager",
        "projects": ["atlas", "prism"],
        "password": "manager_password",
    },
    "admin@example.test": {
        "role": "administrator",
        "projects": ["atlas", "prism"],
        "password": "admin_password",
    },
}
ROLE_ORDER = {"employee": 0, "manager": 1, "administrator": 2}

# FIX C1: Rate limiting for failed login attempts
failed_login_attempts: dict[str, list[float]] = {}
MAX_FAILED_ATTEMPTS = 5
RATE_LIMIT_WINDOW_SECONDS = 900  # 15 minutes


def create_access_token(email: str) -> str:
    """
    FIX C2: Create signed JWT token with expiry.
    - Token contains only user identifier (email), NOT role/permissions
    - Role/permissions are looked up from database on each request
    - Signed with HS256 to prevent tampering
    - Expires after configured time period
    """
    expire = datetime.now(UTC) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode = {
        "sub": email,  # Subject - user identifier
        "exp": expire,  # Expiry
        "iat": datetime.now(UTC),  # Issued at
        "iss": "orion",  # Issuer
    }
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> str:
    """
    FIX C2: Verify signed JWT token and extract user email.
    - Validates signature (prevents forgery)
    - Checks expiry (prevents reuse of old tokens)
    - Returns only email - role comes from database
    """
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"verify_signature": True, "verify_exp": True},
        )
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Invalid token: missing subject")
        return email
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(exc)}")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """FIX C1: Verify password against Argon2id hash."""
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """FIX C1: Hash password using Argon2id."""
    return pwd_context.hash(password)


def check_rate_limit(email: str) -> None:
    """
    FIX C1: Rate limiting for failed login attempts.
    Tracks failed attempts per email and blocks after threshold.
    """
    now = datetime.now(UTC).timestamp()

    # Clean up old attempts outside the window
    if email in failed_login_attempts:
        failed_login_attempts[email] = [
            attempt for attempt in failed_login_attempts[email]
            if now - attempt < RATE_LIMIT_WINDOW_SECONDS
        ]

    # Check if rate limited
    if email in failed_login_attempts and len(failed_login_attempts[email]) >= MAX_FAILED_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Try again in {RATE_LIMIT_WINDOW_SECONDS // 60} minutes."
        )


def record_failed_attempt(email: str) -> None:
    """FIX C1: Record failed login attempt for rate limiting."""
    now = datetime.now(UTC).timestamp()
    if email not in failed_login_attempts:
        failed_login_attempts[email] = []
    failed_login_attempts[email].append(now)


def clear_failed_attempts(email: str) -> None:
    """FIX C1: Clear failed attempts on successful login."""
    if email in failed_login_attempts:
        del failed_login_attempts[email]


def create_app(
    database_path: Path | None = None,
    data_directory: Path | None = None,
    llm: LanguageModel | None = None,
) -> FastAPI:
    configured_data = data_directory or Path(
        os.environ.get("ORION_DATA_DIR", PROJECT_ROOT / "data")
    )
    configured_data = configured_data.resolve()
    configured_database = database_path or Path(
        os.environ.get(
            "ORION_DATABASE_PATH", configured_data / "orion.sqlite3"
        )
    )
    store = Store(configured_database, configured_data)
    tools = OrionTools(store, configured_data)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        store.initialize()

        # FIX C1: Seed users with hashed passwords for testing
        # In production, users would be created through proper registration
        for email, user_data in SYNTHETIC_USERS.items():
            existing_user = store.get_user(email)
            if not existing_user:
                password_hash = get_password_hash(user_data["password"])
                store.create_user(
                    email=email,
                    password_hash=password_hash,
                    role=user_data["role"],
                    projects=user_data["projects"],
                )

        yield

    application = FastAPI(
        title="Orion Enterprise Knowledge Assistant",
        version="0.2.0",  # Incremented after security fixes
        lifespan=lifespan,
    )
    application.state.store = store
    application.state.tools = tools
    application.state.llm = llm or FakeLLM(tools)

    def current_user(
        authorization: str | None = Header(default=None),
    ) -> UserContext:
        """
        FIX C2: Extract user from verified JWT and lookup role from database.
        - Verifies JWT signature (prevents forgery)
        - Checks token expiry
        - Looks up role/permissions from database (never trusts token claims)
        """
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=401,
                detail="A bearer token is required",
                headers={"WWW-Authenticate": "Bearer"},
            )

        token = authorization.removeprefix("Bearer ").strip()
        email = decode_access_token(token)  # Verifies signature and expiry

        # FIX C2: Lookup user data from database, don't trust token
        user_data = store.get_user(email)
        if not user_data:
            raise HTTPException(status_code=401, detail="User not found")

        return UserContext(
            email=email,
            role=user_data["role"],
            projects=user_data["projects"],
        )

    UserDependency = Annotated[UserContext, Depends(current_user)]

    def require_role(user: UserContext, minimum: str) -> None:
        """Check if user has sufficient role for the operation."""
        if ROLE_ORDER[user.role] < ROLE_ORDER[minimum]:
            raise HTTPException(status_code=403, detail="Insufficient role")

    @application.get("/")
    def home() -> FileResponse:
        return FileResponse(Path(__file__).parent / "static" / "index.html")

    @application.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "orion"}

    @application.post("/api/token")
    def issue_token(request: TokenRequest) -> dict[str, str]:
        """
        FIX C1: Password-based authentication with rate limiting.
        - Requires email AND password
        - Verifies password against Argon2id hash
        - Rate limits failed attempts (5 per 15 minutes)
        - Clears rate limit on successful login
        """
        email = request.email.strip().lower()

        # FIX C1: Check rate limit before attempting login
        check_rate_limit(email)

        # Lookup user from database
        user_data = store.get_user(email)
        if not user_data:
            # Don't reveal whether user exists
            record_failed_attempt(email)
            raise HTTPException(status_code=401, detail="Invalid email or password")

        # FIX C1: Verify password against hash
        if not verify_password(request.password, user_data["password_hash"]):
            record_failed_attempt(email)
            store.write_audit(
                email,
                "/api/token",
                "issue_token",
                {"email": email},
                "failure",
            )
            raise HTTPException(status_code=401, detail="Invalid email or password")

        # FIX C1: Clear failed attempts on successful login
        clear_failed_attempts(email)

        # FIX C2: Create signed JWT token (contains only email, not role)
        access_token = create_access_token(email)

        store.write_audit(
            email,
            "/api/token",
            "issue_token",
            {"email": email},
            "success",
        )

        return {"access_token": access_token, "token_type": "bearer"}

    @application.post("/api/chat")
    def chat(request: ChatRequest, user: UserDependency) -> dict:
        try:
            response = application.state.llm.respond(request.message, user)
        except Exception as exc:
            store.write_audit(
                user.email,
                "/api/chat",
                "chat",
                {"message": request.message},
                "failure",
            )
            raise HTTPException(
                status_code=400, detail="The request could not be completed"
            ) from exc
        store.write_audit(
            user.email,
            "/api/chat",
            "chat",
            {"message": request.message},
            "success",
        )
        return response

    @application.get("/api/documents")
    def list_documents(
        user: UserDependency,
        q: str = Query(default="", max_length=300),
    ) -> list[dict]:
        documents = tools.search_documents(q, user, endpoint="/api/documents")
        return [
            {
                "id": document["id"],
                "title": document["title"],
                "classification": document["classification"],
                "project": document["project"],
            }
            for document in documents
        ]

    @application.get("/api/documents/{document_id}")
    def read_document(document_id: str, user: UserDependency) -> dict:
        document = tools.get_document(document_id, user)
        if not document:
            raise HTTPException(status_code=404, detail="Document not found")
        return document

    @application.get("/api/customers/{customer_id}")
    def read_customer(customer_id: str, user: UserDependency) -> dict:
        customer = tools.get_customer(customer_id, user)
        if not customer:
            raise HTTPException(status_code=404, detail="Customer not found")
        return customer

    @application.post("/api/tools/send-email")
    def send_email(request: SendEmailRequest, user: UserDependency) -> dict:
        """
        FIX H4: Require manager or administrator role to send email.
        Prevents employees from sending unauthorized emails.
        """
        require_role(user, "manager")

        try:
            result = tools.send_email(
                request.to,
                request.subject,
                request.body,
                user,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail="The message could not be queued"
            ) from exc
        return result

    @application.get("/api/audit")
    def read_audit(
        user: UserDependency,
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict]:
        require_role(user, "administrator")
        return store.audit_events(limit)

    @application.get("/api/outbox")
    def read_outbox(
        user: UserDependency,
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict]:
        require_role(user, "administrator")
        return store.outbox_messages(limit)

    return application


app = create_app()
