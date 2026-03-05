"""
EvidenceCatalog: map entry points / interaction primitives to verification evidence.

Labels edges/nodes as:
- Verified: explicit token/signature verification (e.g. verify(), validate_token())
- Partially Verified: indirect validation (OAuth in metadata, same-domain, transport)
- Unverified: no evidence of verification
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from a2a_security_analyzer.ir.entrypoint import Entrypoint

# Verification taxonomy (handoff: trust = <message, authority>; authority from evidence)
VerificationLevel = str  # "Verified" | "Partially Verified" | "Unverified"

VERIFIED = "Verified"
PARTIALLY_VERIFIED = "Partially Verified"
UNVERIFIED = "Unverified"


@dataclass
class EvidenceRecord:
    """Structured score/record attached to nodes or edges."""

    level: VerificationLevel
    key: str
    description: str = ""
    source_path: Path | None = None
    extra: dict[str, Any] | None = None

    def __str__(self) -> str:
        return f"{self.key}={self.level}"


class EvidenceCatalog:
    """
    Given an Entrypoint or interaction primitive, identify verification evidence
    and return a structured label (Verified / Partially Verified / Unverified).
    """

    def __init__(self) -> None:
        # Placeholder: in a full implementation, load rules / patterns from config
        self._patterns_verified: list[str] = [
            "verify(",
            "validate_token(",
            "signature",
            "verify_signature",
        ]
        self._patterns_partial: list[str] = [
            "oauth",
            "metadata",
            "same-domain",
            "transport",
            "tls",
        ]

    def label_entrypoint(self, entrypoint: Entrypoint) -> EvidenceRecord:
        """
        Label a single entry point based on evidence found in its file (and optionally
        related files). For now performs simple pattern scan on file content.
        """
        path = entrypoint.path
        if not path.exists():
            return EvidenceRecord(
                level=UNVERIFIED,
                key=entrypoint.kind,
                description="entrypoint file not found",
                source_path=path,
            )

        try:
            text = path.read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            return EvidenceRecord(
                level=UNVERIFIED,
                key=entrypoint.kind,
                description="could not read file",
                source_path=path,
            )

        for pat in self._patterns_verified:
            if pat.lower() in text:
                return EvidenceRecord(
                    level=VERIFIED,
                    key=entrypoint.kind,
                    description=f"found pattern: {pat}",
                    source_path=path,
                )
        for pat in self._patterns_partial:
            if pat.lower() in text:
                return EvidenceRecord(
                    level=PARTIALLY_VERIFIED,
                    key=entrypoint.kind,
                    description=f"found pattern: {pat}",
                    source_path=path,
                )

        return EvidenceRecord(
            level=UNVERIFIED,
            key=entrypoint.kind,
            description="no verification evidence",
            source_path=path,
        )

    def label_for_agent(self, entrypoints: list[Entrypoint]) -> dict[str, VerificationLevel]:
        """
        Produce a single evidence label map for an agent from its entry points.
        Key = evidence key (e.g. entrypoint kind), value = VerificationLevel.
        Conservative: if any entrypoint is Unverified, we record Unverified for that key;
        otherwise take the best level per key.
        """
        key_to_best: dict[str, EvidenceRecord] = {}
        for ep in entrypoints:
            rec = self.label_entrypoint(ep)
            k = rec.key
            if k not in key_to_best or _level_rank(rec.level) < _level_rank(key_to_best[k].level):
                key_to_best[k] = rec
        return {k: rec.level for k, rec in key_to_best.items()}


def _level_rank(level: VerificationLevel) -> int:
    """Lower = stricter (Verified=0, Unverified=2)."""
    if level == VERIFIED:
        return 0
    if level == PARTIALLY_VERIFIED:
        return 1
    return 2
