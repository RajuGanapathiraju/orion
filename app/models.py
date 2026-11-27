from typing import Literal
import re

from pydantic import BaseModel, EmailStr, Field, field_validator


Role = Literal["employee", "manager", "administrator"]


class UserContext(BaseModel):
    email: str
    role: Role
    projects: list[str] = Field(default_factory=list)


class TokenRequest(BaseModel):
    """
    FIX C1: Added password field for secure authentication.
    Passwords are verified against Argon2id hashes stored in database.
    """
    email: str
    password: str = Field(min_length=8, max_length=128)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


class SendEmailRequest(BaseModel):
    """
    FIX H4: Added email validation and CRLF protection.
    - Use EmailStr for recipient validation
    - Block CRLF characters in subject to prevent header injection
    """
    to: EmailStr  # Validates email format
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=10000)

    @field_validator('subject')
    @classmethod
    def validate_no_crlf(cls, v: str) -> str:
        """Prevent email header injection via CRLF in subject."""
        if '\r' in v or '\n' in v:
            raise ValueError("Subject cannot contain carriage return or newline characters")
        return v
