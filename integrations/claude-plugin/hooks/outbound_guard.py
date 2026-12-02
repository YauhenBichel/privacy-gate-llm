# SPDX-License-Identifier: Apache-2.0
"""Claude Code PreToolUse hook: ask before a connector tool sends, shares, posts or deletes.

Reads the hook event as JSON on stdin and, for an outbound call, prints a decision on stdout:

    {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                            "permissionDecision": "ask" | "deny",
                            "permissionDecisionReason": "..."}}

Printing nothing leaves the call to Claude Code's normal permission rules. Standard library only.
When the input cannot be read, the hook fails closed: it asks rather than staying silent.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

RULES_ENV = "PRIVACY_GATE_OUTBOUND_RULES"
DEFAULT_RULES = Path(__file__).resolve().parent / "rules.json"

# Argument names that say who or where a call reaches. Matched case-insensitively.
TARGET_KEYS = {
    "to",
    "cc",
    "bcc",
    "recipients",
    "recipient",
    "attendees",
    "attendee",
    "email",
    "emailaddress",
    "emails",
    "users",
    "user",
    "channel",
    "channel_id",
    "chat",
    "team",
    "repo",
    "type",
    "permission",
    "permissions",
    "domain",
    "sharewith",
}
SUBJECT_KEYS = {"subject", "summary", "title", "name"}
MAX_SHOWN = 8
GENERIC_RISK = (
    "This call reaches outside this session and may not be reversible. Check it before allowing it."
)
PUBLIC_MARKERS = {"anyone", "anyonewithlink", "public", "domain"}
EMAIL = re.compile(r"[^@\s<>,;]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def load_rules(path: Path | None = None) -> dict[str, Any]:
    path = path or Path(os.environ.get(RULES_ENV) or DEFAULT_RULES)
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def split_tool_name(tool_name: str) -> tuple[str, str] | None:
    """mcp__<server>__<tool> -> (server, tool). Server names may contain single underscores."""
    if not tool_name.startswith("mcp__"):
        return None
    server, sep, tool = tool_name[len("mcp__") :].rpartition("__")
    if not sep or not server or not tool:
        return None
    return server, tool


def action_for(tool_name: str, rules: dict[str, Any]) -> str | None:
    """The action name a tool maps to, or None when the guard has nothing to say about it."""
    parts = split_tool_name(tool_name)
    if parts is None:
        return None
    server, tool = parts
    if not re.search(rules.get("servers", ".*"), server):
        return None
    exact = rules.get("tools", {})
    if tool in exact:
        return exact[tool]
    for pattern, action in rules.get("patterns", []):
        if re.search(pattern, tool):
            return action
    return None


def decide(tool_name: str, rules: dict[str, Any]) -> tuple[str, str]:
    """(decision, risk text). An action missing from 'actions' fails closed: ask, with the generic risk."""
    action = action_for(tool_name, rules)
    if action is None:
        return "allow", ""
    spec = rules.get("actions", {}).get(action) or {}
    decision = spec.get("decision", "ask")
    if decision not in ("ask", "deny", "allow"):
        decision = "ask"
    return decision, spec.get("risk", GENERIC_RISK)


def _flatten(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, int, float, bool)):
        return [str(value)]
    if isinstance(value, list):
        return [s for item in value for s in _flatten(item)]
    if isinstance(value, dict):
        # An attendee or permission object: keep the identifying fields, not every field.
        keep = [
            value[k]
            for k in ("email", "emailAddress", "address", "name", "role", "type", "domain")
            if k in value
        ]
        return [s for item in (keep or list(value.values())) for s in _flatten(item)]
    return []


def describe(tool_input: Any) -> tuple[list[str], str | None]:
    """Who or where the call reaches, and its subject, found anywhere in the arguments."""
    targets: list[str] = []
    subject: str | None = None

    def visit(key: str, value: Any) -> None:
        nonlocal subject
        low = key.lower()
        if low in TARGET_KEYS:
            for item in _flatten(value):
                if item and item not in targets:
                    targets.append(item)
        elif low in SUBJECT_KEYS and subject is None and isinstance(value, str):
            subject = value
        else:
            walk(value)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                visit(str(key), value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(tool_input)
    return targets, subject


def external_domains(targets: list[str], trusted: list[str]) -> list[str]:
    """Domains of e-mail addresses in targets that are not trusted (or a subdomain of a trusted one)."""
    trusted_low = [d.lower().lstrip("@") for d in trusted]
    found: dict[str, None] = {}  # insertion-ordered set
    for target in targets:
        for match in EMAIL.finditer(target):
            domain = match.group(1).lower()
            if not any(domain == t or domain.endswith("." + t) for t in trusted_low):
                found[domain] = None
    return list(found)


def warnings(targets: list[str], rules: dict[str, Any]) -> list[str]:
    found: list[str] = []
    if any(t.lower().replace("_", "").replace(" ", "") in PUBLIC_MARKERS for t in targets):
        found.append("It may make this public: anyone with the link, or your whole domain, could open it.")
    trusted = rules.get("trusted_domains") or []
    if trusted:
        outside = external_domains(targets, trusted)
        if outside:
            found.append(f"It goes outside your trusted domains, to: {', '.join(outside)}.")
    return found


def reason(tool_name: str, tool_input: Any, risk: str, rules: dict[str, Any]) -> str:
    server, tool = split_tool_name(tool_name) or ("?", tool_name)
    targets, subject = describe(tool_input)
    lines = [f"privacy-gate: Claude wants to run {tool} on {server}."]
    if targets:
        more = f" (+{len(targets) - MAX_SHOWN} more)" if len(targets) > MAX_SHOWN else ""
        lines.append(f"To: {', '.join(targets[:MAX_SHOWN])}{more}")
    if subject:
        lines.append(f'Subject: "{subject[:120]}"')
    lines.append(f"Why this can hurt you: {risk}")
    lines.extend(f"Warning: {w}" for w in warnings(targets, rules))
    return "\n".join(lines)


def output(decision: str, why: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": why,
        }
    }


def run(raw: str, rules: dict[str, Any] | None) -> dict[str, Any] | None:
    try:
        event = json.loads(raw)
        tool_name = str(event.get("tool_name", ""))
        tool_input = event.get("tool_input", {})
    except (ValueError, AttributeError):
        return output("ask", "privacy-gate: could not read the tool call, so it needs your confirmation.")
    if not tool_name.startswith("mcp__"):
        return None
    if rules is None:
        return output(
            "ask", f"privacy-gate: rules could not be loaded, so {tool_name} needs your confirmation."
        )
    decision, risk = decide(tool_name, rules)
    if decision == "allow":
        return None
    return output(decision, reason(tool_name, tool_input, risk, rules))


def main() -> int:
    try:
        rules = load_rules()
    except (OSError, ValueError):
        rules = None
    result = run(sys.stdin.read(), rules)
    if result is not None:
        json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
