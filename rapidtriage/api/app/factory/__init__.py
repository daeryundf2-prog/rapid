"""The FastAPI application of the local console and API."""

from __future__ import annotations

from .application import create_app
from .console import console_content_security_policy
from .middleware import SECURITY_HEADERS, SecurityHeaders

__all__ = [
    "SECURITY_HEADERS",
    "SecurityHeaders",
    "console_content_security_policy",
    "create_app",
]
