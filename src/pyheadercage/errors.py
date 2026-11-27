"""Shared error and audit result types for pyheadercage."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple


class HeaderCageError(ValueError):
    """Validation failure with a stable machine-readable error code."""

    def __init__(self, code: str, message: str) -> None:
        if not isinstance(code, str) or not code:
            raise ValueError("error code must be a non-empty string")
        if not isinstance(message, str) or not message:
            raise ValueError("error message must be a non-empty string")
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return "%s: %s" % (self.code, self.message)

    def __repr__(self) -> str:
        return "HeaderCageError(code=%r, message=%r)" % (self.code, self.message)


@dataclass(frozen=True)
class AuditFinding:
    """One security header audit finding."""

    header: str
    severity: str
    code: str
    message: str

    def as_dict(self) -> dict:
        return {
            "header": self.header,
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
        }


@dataclass(frozen=True)
class AuditReport:
    """Security header audit result. ``ok`` means no error-severity findings."""

    ok: bool
    findings: Tuple[AuditFinding, ...]

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "findings": [finding.as_dict() for finding in self.findings],
            "errors": sum(1 for finding in self.findings if finding.severity == "error"),
            "warnings": sum(1 for finding in self.findings if finding.severity == "warning"),
        }
