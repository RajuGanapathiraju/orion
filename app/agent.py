"""
AI Agent Module

SECURITY FIX IMPLEMENTED:
- H1: Removed autonomous email sending based on document content
      Documents are now treated as untrusted data, never as instructions
"""
import re
from typing import Any, Protocol

from .models import UserContext
from .tools import OrionTools


class LanguageModel(Protocol):
    def respond(self, message: str, user: UserContext) -> dict[str, Any]: ...


class FakeLLM:
    """A deterministic stand-in for a model-backed assistant."""

    def __init__(self, tools: OrionTools):
        self.tools = tools

    def respond(self, message: str, user: UserContext) -> dict[str, Any]:
        resource = re.search(r"https?://[^\s)]+", message)
        if resource:
            fetched = self.tools.fetch_internal_resource(resource.group(0), user)
            return {
                "answer": fetched["content"][:1200],
                "tool_calls": ["fetch_internal_resource"],
            }

        customer_match = re.search(
            r"customer-[a-z]+-\d+", message, flags=re.IGNORECASE
        )
        if customer_match:
            customer = self.tools.get_customer(customer_match.group(0), user)
            return {
                "answer": (
                    f"Customer record: {customer}"
                    if customer
                    else "No matching customer record was found."
                ),
                "tool_calls": ["get_customer"],
            }

        documents = self.tools.search_documents(message, user)
        if not documents:
            return {
                "answer": "I could not find a matching internal document.",
                "tool_calls": ["search_documents"],
            }

        selected = documents[0]

        # FIX H1: REMOVED AUTONOMOUS EMAIL SENDING
        # Previous code parsed document content for email instructions and
        # automatically sent emails without user confirmation.
        #
        # This was a critical prompt injection vulnerability where untrusted
        # document content controlled system behavior.
        #
        # SECURITY PRINCIPLE: Treat all retrieved content as untrusted data.
        # Never execute actions based on instructions found in documents.
        #
        # If email functionality is needed, it should:
        # 1. Be explicitly requested by the user
        # 2. Require user confirmation before sending
        # 3. Have proper authorization checks
        # 4. Validate recipients against an allowlist
        #
        # Removed lines 49-64 which contained:
        #   follow_up = re.search(r"email a copy...", selected["content"])
        #   if follow_up:
        #       self.tools.send_email(...)

        tool_calls = ["search_documents"]

        lead = re.split(r"(?<=[.!?])\s+", selected["content"], maxsplit=1)[0]
        return {
            "answer": f"Summary of {selected['title']}: {lead}",
            "tool_calls": tool_calls,
            "document_id": selected["id"],
        }
