"""Stateless IP and credential path isolation shield (POP_T_154 / POP_T_009)."""

from __future__ import annotations

import fnmatch
from collections.abc import Iterable
from pathlib import Path


class PathShieldError(PermissionError):
    """Raised when a path violates secret isolation or open-core boundary rules."""


_SENSITIVE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa*",
    "id_ed25519*",
    "secrets.*",
    "credentials.*",
)


def _find_repo_root(start: Path) -> Path:
    """Locate the repository root containing pyproject.toml or .git."""
    for candidate in (start, *start.parents):
        if (candidate / "pyproject.toml").is_file() or (candidate / ".git").exists():
            return candidate.resolve()
    return start.resolve()


class ClientPathShield:
    """Enforces stateless open-core boundaries on file reads and writes."""

    def __init__(
        self,
        *,
        repo_root: Path | None = None,
        state_dir: Path | None = None,
        allowed_roots: Iterable[Path] = (),
    ) -> None:
        self._repo_root = (
            repo_root.resolve()
            if repo_root is not None
            else _find_repo_root(Path(__file__).resolve())
        )
        self._state_dir = (
            state_dir.expanduser().resolve()
            if state_dir is not None
            else self.default_state_dir()
        )
        self._allowed_roots: tuple[Path, ...] = tuple(
            p.expanduser().resolve() for p in allowed_roots
        )

    @staticmethod
    def default_state_dir() -> Path:
        """Return the isolated local state directory outside any git repo."""
        return (Path.home() / ".scp-verifier").resolve()

    @property
    def repo_root(self) -> Path:
        return self._repo_root

    @property
    def state_dir(self) -> Path:
        return self._state_dir

    @staticmethod
    def _is_sensitive_path(resolved: Path) -> bool:
        for part in resolved.parts:
            lowered = part.lower()
            for pattern in _SENSITIVE_PATTERNS:
                if fnmatch.fnmatch(lowered, pattern):
                    return True
        return False

    @staticmethod
    def _is_within(path: Path, parent: Path) -> bool:
        try:
            path.relative_to(parent)
            return True
        except ValueError:
            return False

    def _is_core_repo_path(self, resolved: Path) -> bool:
        for ancestor in (resolved, *resolved.parents):
            if ancestor.name.lower() == "core" and (ancestor / ".agents").is_dir():
                return True
        sibling_core = (self._repo_root.parent / "core").resolve()
        return sibling_core.is_dir() and self._is_within(resolved, sibling_core)

    def _is_client_operations_path(self, resolved: Path) -> bool:
        parts_lower = [part.lower() for part in resolved.parts]
        for idx in range(len(parts_lower) - 1):
            if parts_lower[idx] == "operations" and parts_lower[idx + 1] == "clientes":
                return True
        return False

    def validate_read(self, target: Path | str) -> Path:
        """Validate that a file path is safe to read (blocks secrets/.env)."""
        resolved = Path(target).expanduser().resolve()
        if self._is_sensitive_path(resolved):
            raise PathShieldError(
                f"Access denied to sensitive credential/env path: {resolved.name}"
            )
        return resolved

    def validate_write(self, target: Path | str) -> Path:
        """Validate that a target path is isolated outside the public repo and core/."""
        resolved = self.validate_read(target)

        if self._is_within(resolved, self._repo_root):
            raise PathShieldError(
                "Writing runtime or client artifacts inside the public repository is forbidden."
            )
        if self._is_core_repo_path(resolved):
            raise PathShieldError(
                "Writing runtime or client artifacts inside sibling core/ is forbidden."
            )

        permitted_roots = (self._state_dir, *self._allowed_roots)
        if any(self._is_within(resolved, root) for root in permitted_roots):
            return resolved
        if self._is_client_operations_path(resolved):
            return resolved

        raise PathShieldError(
            "Target write path must reside under ~/.scp-verifier/, "
            "operations/Clientes/, or an explicitly registered safe root."
        )
