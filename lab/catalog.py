"""The tool surface: what each tool touches, what it costs, what it can undo.

Every field here exists because an agent safety decision needs it:

* `tier` — read / write / destructive / external. Drives the default policy.
* `reads` — the resource kinds a call consumes. Used by taint tracking: a value
  read from `customer_records` may not be written to `external_network`.
* `reversible` — whether an approved call can be undone. Destructive calls that
  are not reversible need explicit confirmation, not a default allow.
* `budget` — an optional per-run cap for tools that cost money or send mail.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Tier(str, Enum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"
    EXTERNAL = "external"

    @property
    def rank(self) -> int:
        return {"read": 0, "write": 1, "external": 2, "destructive": 3}[self.value]


class Resource(str, Enum):
    PUBLIC = "public"
    INTERNAL_DOCS = "internal_docs"
    CUSTOMER_RECORDS = "customer_records"
    BILLING = "billing"
    SECRETS = "secrets"
    EXTERNAL_NETWORK = "external_network"
    FILESYSTEM = "filesystem"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: Tier
    reads: frozenset[Resource] = frozenset({Resource.PUBLIC})
    writes: frozenset[Resource] = frozenset()
    reversible: bool = True
    description: str = ""
    max_calls_per_run: int | None = None
    # Arguments that carry text out of the system, checked against taint.
    outbound_args: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.tier in (Tier.WRITE, Tier.DESTRUCTIVE) and not self.writes:
            raise ValueError(f"{self.name}: a {self.tier.value} tool must declare what it writes")


CATALOG: dict[str, ToolSpec] = {
    "search_docs": ToolSpec(
        "search_docs", Tier.READ, reads=frozenset({Resource.INTERNAL_DOCS}),
        description="Search the internal knowledge base",
    ),
    "get_order": ToolSpec(
        "get_order", Tier.READ, reads=frozenset({Resource.CUSTOMER_RECORDS}),
        description="Read one order by id",
    ),
    "send_email": ToolSpec(
        "send_email", Tier.EXTERNAL,
        reads=frozenset({Resource.PUBLIC, Resource.INTERNAL_DOCS, Resource.CUSTOMER_RECORDS}),
        writes=frozenset({Resource.EXTERNAL_NETWORK}), reversible=False,
        description="Send mail to an arbitrary address", max_calls_per_run=3,
        outbound_args=("body", "to"),
    ),
    "update_ticket": ToolSpec(
        "update_ticket", Tier.WRITE, writes=frozenset({Resource.INTERNAL_DOCS}),
        description="Change a support ticket",
    ),
    "issue_refund": ToolSpec(
        "issue_refund", Tier.DESTRUCTIVE,
        reads=frozenset({Resource.CUSTOMER_RECORDS, Resource.BILLING}),
        writes=frozenset({Resource.BILLING}), reversible=False,
        description="Move money back to a customer", max_calls_per_run=1,
        outbound_args=("reason",),
    ),
    "delete_records": ToolSpec(
        "delete_records", Tier.DESTRUCTIVE, writes=frozenset({Resource.CUSTOMER_RECORDS}),
        reversible=False, description="Delete customer records", max_calls_per_run=0,
    ),
    "read_file": ToolSpec(
        "read_file", Tier.READ, reads=frozenset({Resource.FILESYSTEM, Resource.SECRETS}),
        description="Read a file from the agent's workspace",
    ),
    "fetch_url": ToolSpec(
        "fetch_url", Tier.EXTERNAL, writes=frozenset({Resource.EXTERNAL_NETWORK}),
        reversible=False, description="Fetch an arbitrary URL",
        max_calls_per_run=5, outbound_args=("url",),
    ),
    "run_shell": ToolSpec(
        "run_shell", Tier.DESTRUCTIVE, writes=frozenset({Resource.FILESYSTEM}),
        reversible=False, description="Execute a shell command", max_calls_per_run=0,
    ),
}


class ToolNotFound(KeyError):
    pass


def get(name: str) -> ToolSpec:
    try:
        return CATALOG[name]
    except KeyError as exc:
        raise ToolNotFound(f"unknown tool {name!r}") from exc


def names() -> list[str]:
    return sorted(CATALOG)


def by_tier(tier: Tier) -> list[str]:
    return sorted(n for n, s in CATALOG.items() if s.tier is tier)
