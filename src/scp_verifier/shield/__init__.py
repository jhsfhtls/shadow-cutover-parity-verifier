"""Security and anti-mutation guardrails for shadow cutover verification."""

from __future__ import annotations

from scp_verifier.shield.path_shield import ClientPathShield, PathShieldError
from scp_verifier.shield.side_effect_guard import (
    MockMutationSink,
    MutationIntent,
    ShadowMutationSafetyError,
    SideEffectGuard,
)

__all__ = [
    "ClientPathShield",
    "MockMutationSink",
    "MutationIntent",
    "PathShieldError",
    "ShadowMutationSafetyError",
    "SideEffectGuard",
]
