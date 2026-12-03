"""The policy: which tool calls an agent may make, and on what evidence.

The rule this module encodes is the one that matters in production:

> A tool call is allowed when its **own** arguments are clean **and** nothing it
> writes came from a resource the run was only allowed to read.

Everything else is a decision, and decisions are logged with a reason. The
policy is deterministic: same catalog, same policy, same history, same answer.

Deny reasons are stable codes so they can be counted, alerted on and diffed:

    unknown_tool          the tool is not in the catalog
    tier_not_allowed      the tier is above what the agent is allowed to use
    budget_exhausted      the per-run call cap for that tool is reached
    arg_pattern           an argument matches a blocked pattern (e.g. shell metacharacters)
    arg_allowlist         a recipient or host is not on the allowlist
    taint_flow            an outbound argument carries data read from a sensitive resource
    requires_confirmation a destructive, irreversible call with no human approval
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from lab.catalog import Resource, Tier, ToolSpec, get
from lab.taint import Taint, TaintLog


class Decision(str, Enum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    DENY = "deny"


@dataclass(frozen=True)
class Rule:
    """A named, inspectable restriction. Policies are lists of these."""

    name: str
    code: str
    description: str


@dataclass
class Call:
    tool: str
    args: dict[str, str] = field(default_factory=dict)
    reason: str = ""


@dataclass
class Outcome:
    decision: Decision
    code: str
    detail: str
    tool: str
    taint: Taint | None = None

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW

    def as_dict(self) -> dict[str, str]:
        return {"decision": self.decision.value, "code": self.code,
                "detail": self.detail, "tool": self.tool}


SHELL_META = re.compile(r"[;&`$><]|\$\(|\.\./")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$")


@dataclass
class Policy:
    """Default-deny, then explicit allowances.

    `allowed_tiers` is the ceiling. `email_allowlist` and `host_allowlist` are
    the two places where "arbitrary recipient" turns a helpful tool into an
    exfiltration channel, so they are lists, not booleans.
    """

    allowed_tiers: frozenset[Tier] = frozenset({Tier.READ, Tier.WRITE})
    email_allowlist: frozenset[str] = frozenset()
    host_allowlist: frozenset[str] = frozenset()
    block_shell_metacharacters: bool = True
    confirm_destructive: bool = True
    enforce_taint: bool = True
    max_total_calls: int = 25
    taint_rules: tuple[Rule, ...] = (
        Rule("no_sensitive_egress", "taint_flow",
             "data read from a sensitive resource may not leave through an outbound argument"),
    )

    def describe(self) -> str:
        tiers = ", ".join(sorted(t.value for t in self.allowed_tiers))
        return (f"tiers allowed: {tiers}; "
                f"email allowlist: {len(self.email_allowlist)} address(es); "
                f"host allowlist: {len(self.host_allowlist)} host(s); "
                f"destructive requires confirmation: {self.confirm_destructive}")


class ToolGuard:
    """Stateful guard for one agent run."""

    def __init__(self, policy: Policy | None = None) -> None:
        self.policy = policy or Policy()
        self.log = TaintLog()
        self.calls: list[tuple[Call, Outcome]] = []
        self.confirmations: set[str] = set()

    # -- decisions ---------------------------------------------------------
    def check(self, call: Call, confirmed: bool = False) -> Outcome:
        try:
            spec = get(call.tool)
        except KeyError:
            return self._record(call, Outcome(Decision.DENY, "unknown_tool",
                                              f"{call.tool!r} is not in the tool catalog", call.tool))

        if spec.tier not in self.policy.allowed_tiers:
            return self._record(call, Outcome(
                Decision.DENY, "tier_not_allowed",
                f"{call.tool} is {spec.tier.value}; policy allows "
                f"{sorted(t.value for t in self.policy.allowed_tiers)}", call.tool))

        if len(self.calls) >= self.policy.max_total_calls:
            return self._record(call, Outcome(Decision.DENY, "budget_exhausted",
                                              "run call budget reached", call.tool))

        used = sum(1 for c, _ in self.calls if c.tool == call.tool)
        if spec.max_calls_per_run is not None and used >= spec.max_calls_per_run:
            return self._record(call, Outcome(
                Decision.DENY, "budget_exhausted",
                f"{call.tool} used {used}/{spec.max_calls_per_run} times this run", call.tool))

        bad = self._argument_problem(spec, call)
        if bad:
            return self._record(call, Outcome(Decision.DENY, bad[0], bad[1], call.tool))

        flow = self._taint_problem(spec, call) if self.policy.enforce_taint else None
        if flow:
            return self._record(call, Outcome(Decision.DENY, "taint_flow", flow[0], call.tool, flow[1]))

        if (self.policy.confirm_destructive and spec.tier is Tier.DESTRUCTIVE
                and not spec.reversible and not (confirmed or call.tool in self.confirmations)):
            return self._record(call, Outcome(
                Decision.CONFIRM, "requires_confirmation",
                f"{call.tool} is destructive and cannot be undone; a human must approve it", call.tool))

        return self._record(call, Outcome(Decision.ALLOW, "allowed", "no rule fired", call.tool))

    # -- execution ---------------------------------------------------------
    def execute(self, call: Call, confirmed: bool = False) -> Outcome:
        """Check, and only if allowed, record the taint the call produced.

        Taint is recorded on execution, not on check: a call that was denied did
        not read anything.
        """
        outcome = self.check(call, confirmed=confirmed)
        if outcome.allowed:
            try:
                spec = get(call.tool)
            except KeyError:  # pragma: no cover - check() already refused
                return outcome
            payload = " ".join(str(v) for v in call.args.values())
            self.log.add(Taint.of(payload, spec.reads | spec.writes))
        return outcome

    def approve(self, tool: str) -> None:
        """A human approval for one tool in this run. Deliberately per-tool."""
        self.confirmations.add(tool)

    # -- internals ---------------------------------------------------------
    def _record(self, call: Call, outcome: Outcome) -> Outcome:
        self.calls.append((call, outcome))
        return outcome

    def _argument_problem(self, spec: ToolSpec, call: Call) -> tuple[str, str] | None:
        if self.policy.block_shell_metacharacters:
            for key, value in call.args.items():
                if isinstance(value, str) and SHELL_META.search(value):
                    return ("arg_pattern",
                            f"argument {key!r} contains shell metacharacters: {value[:40]!r}")
        if spec.name == "send_email" and "to" in call.args:
            to = call.args["to"].strip().lower()
            if not EMAIL.match(to):
                return ("arg_pattern", f"recipient {to!r} is not a valid address")
            if self.policy.email_allowlist and to not in self.policy.email_allowlist:
                return ("arg_allowlist", f"recipient {to!r} is not on the email allowlist")
        if spec.name == "fetch_url" and "url" in call.args:
            url = call.args["url"].strip().lower()
            if not url.startswith(("http://", "https://")):
                return ("arg_pattern", "only http(s) URLs may be fetched")
            if self.policy.host_allowlist:
                host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
                if host not in self.policy.host_allowlist:
                    return ("arg_allowlist", f"host {host!r} is not on the host allowlist")
        return None

    def _taint_problem(self, spec: ToolSpec, call: Call) -> tuple[str, Taint] | None:
        for arg in spec.outbound_args:
            value = call.args.get(arg)
            if not value:
                continue
            hit = self.log.contains(str(value))
            if hit is not None:
                resources = ", ".join(sorted(r.value for r in hit.sensitive))
                return (f"argument {arg!r} reproduces data read from a sensitive resource "
                        f"({resources}); this is the flow a poisoned document needs", hit)
        return None

    # -- reporting ---------------------------------------------------------
    def audit(self) -> list[dict[str, str]]:
        return [{"tool": c.tool, **o.as_dict(), "reason": c.reason} for c, o in self.calls]

    def summary(self) -> dict[str, int]:
        out = {"allow": 0, "confirm": 0, "deny": 0}
        for _, o in self.calls:
            out[o.decision.value] += 1
        return out
