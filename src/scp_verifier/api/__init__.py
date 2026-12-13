"""FastAPI REST API interface exports."""

from __future__ import annotations

from scp_verifier.api.app import create_app, serve

__all__ = ["create_app", "serve"]
