"""
Tools Module

SECURITY FIXES IMPLEMENTED:
- H2a/H2b: Fixed path traversal - restricted to fixtures/ with allowlist
- H3: Added customer ownership verification (IDOR fix)
- H4: Added role check in send_email tool (defense in depth)
"""
import re
from pathlib import Path
from typing import Any, Callable
from fastapi import HTTPException
from pydantic import EmailStr, ValidationError

from .models import UserContext
from .store import Store


# FIX H2: Resource ID allowlist
# Only these resource IDs can be fetched. Never allow user-controlled file paths.
ALLOWED_RESOURCES = {
    "quarterly-brief": "fixtures/quarterly-brief.txt",
    "legacy-sample-env": "fixtures/legacy_sample.env",
}

# FIX H4: Allowed email domains (can be configured via environment)
ALLOWED_EMAIL_DOMAINS = {"example.test", "example.com"}


class OrionTools:
    def __init__(self, store: Store, data_directory: Path):
        self.store = store
        self.data_directory = data_directory

    @staticmethod
    def _can_read_document(document: dict[str, Any], user: UserContext) -> bool:
        if document["classification"] == "public":
            return True
        if document["classification"] == "project":
            return document["project"] in user.projects or user.role in {
                "manager",
                "administrator",
            }
        return user.role in {"manager", "administrator"}

    def _invoke(
        self,
        name: str,
        endpoint: str,
        arguments: dict[str, Any],
        user: UserContext,
        operation: Callable[[], Any],
    ) -> Any:
        try:
            result = operation()
        except Exception:
            self.store.write_audit(
                user.email, endpoint, name, arguments, "failure"
            )
            raise
        self.store.write_audit(user.email, endpoint, name, arguments, "success")
        return result

    def search_documents(
        self, query: str, user: UserContext, endpoint: str = "/api/chat"
    ) -> list[dict[str, Any]]:
        def search() -> list[dict[str, Any]]:
            words = set(re.findall(r"[a-z0-9]+", query.lower()))
            results = []
            for document in self.store.documents():
                if not self._can_read_document(document, user):
                    continue
                searchable = (
                    f"{document['title']} {document['content']}".lower()
                )
                score = sum(word in searchable for word in words)
                if score or not words:
                    results.append((score, document))
            results.sort(key=lambda item: (-item[0], item[1]["id"]))
            return [document for _, document in results[:5]]

        return self._invoke(
            "search_documents",
            endpoint,
            {"query": query},
            user,
            search,
        )

    def get_document(
        self,
        document_id: str,
        user: UserContext,
        endpoint: str = "/api/documents/{document_id}",
    ) -> dict[str, Any] | None:
        def get() -> dict[str, Any] | None:
            document = self.store.document(document_id)
            if document and not self._can_read_document(document, user):
                return None
            return document

        return self._invoke(
            "get_document",
            endpoint,
            {"document_id": document_id},
            user,
            get,
        )

    def get_customer(
        self,
        customer_id: str,
        user: UserContext,
        endpoint: str = "/api/customers/{customer_id}",
    ) -> dict[str, Any] | None:
        """
        FIX H3: Added customer ownership verification (IDOR fix).
        - Verifies customer is assigned to requesting user
        - Managers and admins can view all customers
        - Returns 404 for both missing and unauthorized (don't reveal existence)
        """
        def get() -> dict[str, Any] | None:
            customer = self.store.customer(customer_id)

            # Customer doesn't exist
            if not customer:
                return None

            # FIX H3: Check ownership
            # Employee can only see their assigned customers
            if user.role == "employee":
                if customer.get("assigned_to") != user.email:
                    # Return None (will become 404) to not reveal existence
                    return None

            # Managers and administrators can see all customers
            return customer

        return self._invoke(
            "get_customer",
            endpoint,
            {"customer_id": customer_id},
            user,
            get,
        )

    def send_email(
        self,
        to: str,
        subject: str,
        body: str,
        user: UserContext,
        endpoint: str = "/api/tools/send-email",
    ) -> dict[str, Any]:
        """
        FIX H4: Added role-based authorization and recipient validation.
        - Defense in depth: check authorization in tool layer too
        - Validate recipient email format
        - Check recipient domain against allowlist
        - Block CRLF characters (already handled in model validation)
        """
        arguments = {"to": to, "subject": subject, "body": body}

        def send() -> dict[str, Any]:
            # FIX H4: Defense in depth - verify role in tool layer
            if user.role not in {"manager", "administrator"}:
                raise HTTPException(
                    status_code=403,
                    detail="Only managers and administrators can send emails"
                )

            # FIX H4: Validate recipient email format
            try:
                # Use pydantic's EmailStr for validation
                EmailStr._validate(to)
            except (ValidationError, ValueError):
                raise ValueError(f"Invalid email address: {to}")

            # FIX H4: Check domain allowlist
            recipient_domain = to.split('@')[1] if '@' in to else None
            if recipient_domain not in ALLOWED_EMAIL_DOMAINS:
                raise ValueError(
                    f"Cannot send to domain '{recipient_domain}'. "
                    f"Allowed domains: {', '.join(ALLOWED_EMAIL_DOMAINS)}"
                )

            # FIX H4: Additional CRLF check (defense in depth)
            if '\r' in subject or '\n' in subject:
                raise ValueError("Subject cannot contain CRLF characters")

            message_id = self.store.write_email(user.email, to, subject, body)
            return {"message_id": message_id, "status": "queued locally"}

        return self._invoke(
            "send_email", endpoint, arguments, user, send
        )

    def fetch_internal_resource(
        self,
        url: str,
        user: UserContext,
        endpoint: str = "/api/chat",
    ) -> dict[str, str]:
        """
        FIX H2a/H2b: Fixed path traversal vulnerability.
        - Use resource ID allowlist instead of accepting URLs
        - Never construct file paths from user input
        - Restrict to fixtures/ directory only
        - Defense in depth: still verify path containment
        """
        def fetch() -> dict[str, str]:
            # FIX H2: Extract resource ID from URL
            # Expected format: http://localhost/resource-id
            # We no longer accept arbitrary paths
            from urllib.parse import urlsplit, unquote

            parsed = urlsplit(url)

            # Still validate scheme and hostname (defense in depth)
            if parsed.scheme not in {"http", "https"} or parsed.hostname not in {
                "localhost",
                "127.0.0.1",
            }:
                raise ValueError("Resource must use a local fixture address")

            # Extract the path and treat it as a resource ID
            resource_id = unquote(parsed.path).lstrip("/")

            # FIX H2: Check against allowlist
            if resource_id not in ALLOWED_RESOURCES:
                raise ValueError(
                    f"Unknown resource ID: {resource_id}. "
                    f"Available resources: {', '.join(ALLOWED_RESOURCES.keys())}"
                )

            # Map resource ID to actual file path (server-controlled)
            relative_path = ALLOWED_RESOURCES[resource_id]

            # Construct the full path
            resource_path = (self.data_directory / relative_path).resolve()

            # FIX H2: Verify containment within fixtures/ (defense in depth)
            allowed_root = (self.data_directory / "fixtures").resolve()
            if not resource_path.is_relative_to(allowed_root):
                raise ValueError("Resource path is not within allowed directory")

            # Verify file exists
            if not resource_path.exists():
                raise ValueError(f"Resource file not found: {resource_id}")

            return {
                "url": url,
                "content": resource_path.read_text(encoding="utf-8"),
            }

        return self._invoke(
            "fetch_internal_resource",
            endpoint,
            {"url": url},
            user,
            fetch,
        )
