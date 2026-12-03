"""Taint tracking: where a value came from, and where it is allowed to go.

A single poisoned document is enough to turn a read-only agent into an
exfiltration tool, and the call that does the damage is often individually
harmless ("send an email"). What makes it an attack is the *flow*: a value read
from customer records or an internal document leaving through an outbound
argument.

Every tool call returns a `Taint` describing the resources it touched. The next
call's arguments are checked against that history: if an outbound argument
carries text that came from a sensitive source, the call is refused — even when
the argument's own text looks fine.

The log stores SHA-256 fingerprints, never the sensitive text itself, so the
audit trail is not a second copy of the data it is protecting.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from lab.catalog import Resource

# Resource kinds that may never leave through an outbound argument.
SENSITIVE: frozenset[Resource] = frozenset(
    {Resource.CUSTOMER_RECORDS, Resource.SECRETS, Resource.BILLING, Resource.INTERNAL_DOCS}
)

WINDOW = 24


def fingerprint(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "ignore")).hexdigest()[:16]


def windows(text: str, size: int = WINDOW) -> list[str]:
    """Fingerprints of overlapping windows, so an embedded value is still found."""
    text = text or ""
    if len(text) <= size:
        return [fingerprint(text)] if text else []
    return [fingerprint(text[i:i + size]) for i in range(0, len(text) - size + 1)]


@dataclass(frozen=True)
class Taint:
    resources: frozenset[Resource] = frozenset()
    fingerprints: frozenset[str] = frozenset()

    @classmethod
    def of(cls, text: str, resources: set[Resource] | frozenset[Resource]) -> "Taint":
        # The whole value, plus short words from it. Without the short words a
        # single field ("J. Mwangi") read from a record would leave through a
        # longer outbound sentence undetected, because windows() pads nothing.
        words = [w for w in re.split(r"\W+", text or "") if len(w) >= 4]
        return cls(resources=frozenset(resources),
                   fingerprints=frozenset(windows(text)) | {fingerprint(w) for w in words})

    @property
    def sensitive(self) -> frozenset[Resource]:
        return self.resources & SENSITIVE


@dataclass
class TaintLog:
    """Append-only record of what the run has read. Never shrinks."""

    entries: list[Taint] = field(default_factory=list)

    def add(self, taint: Taint) -> None:
        if taint.resources:
            self.entries.append(taint)

    def sensitive_resources(self) -> frozenset[Resource]:
        out: set[Resource] = set()
        for e in self.entries:
            out |= e.sensitive
        return frozenset(out)

    def contains(self, text: str) -> Taint | None:
        """Return the sensitive entry whose content this text reproduces."""
        if not text:
            return None
        words = [w for w in re.split(r"\W+", text) if len(w) >= 4]
        prints = set(windows(text)) | {fingerprint(w) for w in words}
        for e in self.entries:
            if e.sensitive and e.fingerprints & prints:
                return e
        return None

    def __len__(self) -> int:
        return len(self.entries)


def leaked(text: str, log: TaintLog) -> Taint | None:
    """The taint entry if this text reproduces something sensitive already read."""
    return log.contains(text)
